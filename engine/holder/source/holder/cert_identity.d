/**
 * Outbound BNC client-certificate identities (ZNC `cert` parity), holder side.
 *
 * The holder is the only process that ever holds cleartext credential bytes:
 * it mints the EC keypair + self-signed leaf (`issueCertificate`), seals the
 * private material into an AES-256-GCM envelope bound to
 * owner/network/generation (`rewrapCertificate` rotates the wrapping key),
 * and installs a sealed identity into a verified upstream `SSL_CTX`
 * (`useCertificate`, called only from `holder.dial` after PKI/hostname or
 * exact-pin verification and before any client-identity bytes are sent).
 *
 * Sealed envelopes may leave the holder (Mongo `bnc_certificates` store,
 * engine IPC); the wrapping keys in `IRCFIBER_HOLDER_CERT_KEYRING` never do.
 * Error messages carry only stable machine codes (plus at most the
 * caller-supplied generation): never envelope bytes, key material, or
 * fingerprints. Cleartext key buffers are burned after use.
 */
module holder.cert_identity;

import core.stdc.config : c_long;
import std.base64 : Base64;
import std.datetime : Clock;
import std.file : getSize, read;
import std.json : JSONType, JSONValue, parseJSON;
import std.process : environment;

import deimos.openssl.asn1 : ASN1_INTEGER_set, MBSTRING_ASC;
import deimos.openssl.crypto : OPENSSL_cleanse;
import deimos.openssl.err : ERR_clear_error;
import deimos.openssl.evp : d2i_AutoPrivateKey, ENGINE, EVP_CIPHER_CTX_ctrl,
    EVP_CIPHER_CTX_free, EVP_CIPHER_CTX_new, EVP_CTRL_GCM_GET_TAG,
    EVP_CTRL_GCM_SET_IVLEN, EVP_CTRL_GCM_SET_TAG, EVP_DecryptFinal_ex,
    EVP_DecryptInit_ex, EVP_DecryptUpdate, EVP_EncryptFinal_ex,
    EVP_EncryptInit_ex, EVP_EncryptUpdate, EVP_PKEY_CTX_free,
    EVP_PKEY_CTX_new_id, EVP_PKEY_EC, EVP_PKEY_free, EVP_PKEY_keygen,
    EVP_PKEY_keygen_init, EVP_aes_256_gcm, EVP_sha256, EVP_PKEY, EVP_PKEY_CTX,
    EVP_CIPHER_CTX, i2d_PrivateKey;
import deimos.openssl.obj_mac : NID_X9_62_prime256v1;
import deimos.openssl.rand : RAND_bytes;
import deimos.openssl.ssl : SSL_CTX, SSL_CTX_check_private_key,
    SSL_CTX_use_PrivateKey, SSL_CTX_use_certificate;
import deimos.openssl.x509 : ASN1_INTEGER, X509, X509_NAME,
    X509_NAME_add_entry_by_txt, X509_digest, X509_free, X509_get_serialNumber,
    X509_get_subject_name, X509_getm_notAfter, X509_getm_notBefore,
    X509_gmtime_adj, X509_new, X509_set_issuer_name, X509_set_pubkey,
    X509_set_subject_name, X509_set_version, X509_sign, d2i_X509, i2d_X509;

/// Capability number HolderIPC advertises in `HELLO`/`STATUS`.
enum certIdentityVersion = 1;

/// Holder-only wrapping-keyring path. JSON:
/// `{"active":"v1","keys":{"v1":"<64 hex AES-256>",...}}`.
enum ENV_KEYRING = "IRCFIBER_HOLDER_CERT_KEYRING";

/// Machine-readable failure codes. Messages never carry secrets.
final class CertIdentityException : Exception {
    /// One of `bad_binding`, `keyring_unavailable`, `unknown_key`,
    /// `envelope_rejected`, `binding_mismatch`, `credential_expired`,
    /// `install_failed`, `unavailable`.
    string code;
    this(string code, string file = __FILE__, size_t line = __LINE__) {
        super(code, file, line);
        this.code = code;
    }
}

/// Public result: sealed envelope plus the metadata that may leave the
/// credential boundary (UI status, engine records, NickServ registration).
struct IssuedCertificate {
    /// Engine-created opaque generation, passed straight through.
    string generation;
    /// Lowercase 64-hex SHA-256 over the DER leaf.
    string fingerprint;
    /// Leaf `notAfter` as unix milliseconds.
    long expiresMs;
    /// Opaque Base64 AES-256-GCM envelope with all private bytes.
    string envelope;
}

// ── Limits ──────────────────────────────────────────────────────────────────

private enum MAX_BINDING = 128;
private enum MAX_KEYRING_FILE = 64 * 1024;
private enum MAX_KEYRING_KEYS = 16;
private enum MAX_VERSION_NAME = 64;
private enum MAX_ENVELOPE_CHARS = 32 * 1024;
private enum MAX_DER_BYTES = 8 * 1024;
/// Leaf lifetime: 825 days, matching the longest widely accepted span.
private enum CERT_LIFETIME_SECS = 825L * 86_400L;
private enum NONCE_BYTES = 12;
private enum TAG_BYTES = 16;
private enum ubyte[3] ENVELOPE_MAGIC = ['I', 'B', '1'];
private enum ubyte ENVELOPE_VERSION = 0x01;

// ── Small helpers ───────────────────────────────────────────────────────────

private long nowMs() @trusted {
    return Clock.currTime.toUnixTime!long * 1000;
}

private void burn(ubyte[] buf) nothrow @trusted {
    // OPENSSL_cleanse is designed for exactly this: unlike memset it cannot
    // be dead-store eliminated, so the live buffer is really zeroed. Best
    // effort only beyond that (GC copies may linger).
    if (buf is null || buf.length == 0) return;
    OPENSSL_cleanse(buf.ptr, buf.length);
}

private string toHex(const(ubyte)[] bytes) @safe pure {
    enum digits = "0123456789abcdef";
    char[] hex = new char[bytes.length * 2];
    foreach (i, b; bytes) {
        hex[2 * i] = digits[b >> 4];
        hex[2 * i + 1] = digits[b & 15];
    }
    return hex.idup;
}

private bool isHexChar(char c) @safe pure nothrow @nogc {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

private ubyte hexVal(char c) @safe pure {
    if (c >= '0' && c <= '9') return cast(ubyte)(c - '0');
    if (c >= 'a' && c <= 'f') return cast(ubyte)(c - 'a' + 10);
    return cast(ubyte)(c - 'A' + 10);
}

private bool isVersionName(string v) @safe pure nothrow {
    if (v.length == 0 || v.length > MAX_VERSION_NAME) return false;
    foreach (c; v) {
        const ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

private void checkBinding(string field, string value) {
    if (value.length == 0 || value.length > MAX_BINDING)
        throw new CertIdentityException("bad_binding");
    foreach (c; value)
        if (c < 0x20 || c == 0x7F)
            throw new CertIdentityException("bad_binding");
}

private void randBytes(ubyte[] buf) @trusted {
    if (buf.length == 0) return;
    ERR_clear_error();
    if (RAND_bytes(buf.ptr, cast(int) buf.length) != 1) {
        ERR_clear_error();
        throw new CertIdentityException("unavailable");
    }
}

// ── Keyring ─────────────────────────────────────────────────────────────────

private struct Keyring {
    string active;
    ubyte[][string] keys;
}

private void burnKeyring(ref Keyring kr) @trusted {
    foreach (k; kr.keys.byValue)
        burn(k);
    kr = Keyring.init;
}

private Keyring loadKeyring() @trusted {
    try {
        const path = environment.get(ENV_KEYRING, "");
        if (path.length == 0 || path.length > 4096)
            throw new CertIdentityException("keyring_unavailable");
        if (getSize(path) > MAX_KEYRING_FILE)
            throw new CertIdentityException("keyring_unavailable");
        auto raw = cast(ubyte[]) read(path);
        scope (exit) burn(raw);
        auto j = parseJSON(cast(const(char)[]) raw);
        // The parser's own copies of the keys, which nothing else refers to.
        scope (exit)
            if (j.type == JSONType.object)
                if (auto keys = "keys" in j.object)
                    if (keys.type == JSONType.object)
                        foreach (_, val; keys.object)
                            if (val.type == JSONType.string) burn(cast(ubyte[]) val.str);
        if (j.type != JSONType.object || ("active" !in j.object) || ("keys" !in j.object))
            throw new CertIdentityException("keyring_unavailable");
        if (j["active"].type != JSONType.string || j["keys"].type != JSONType.object)
            throw new CertIdentityException("keyring_unavailable");
        Keyring kr;
        scope (failure) burnKeyring(kr);
        kr.active = j["active"].str;
        if (!isVersionName(kr.active))
            throw new CertIdentityException("keyring_unavailable");
        if (j["keys"].object.length == 0 || j["keys"].object.length > MAX_KEYRING_KEYS)
            throw new CertIdentityException("keyring_unavailable");
        foreach (name, val; j["keys"].object) {
            if (!isVersionName(name) || val.type != JSONType.string)
                throw new CertIdentityException("keyring_unavailable");
            const hex = val.str;
            if (hex.length != 64)
                throw new CertIdentityException("keyring_unavailable");
            foreach (c; hex)
                if (!isHexChar(c))
                    throw new CertIdentityException("keyring_unavailable");
            ubyte[] key = new ubyte[32];
            kr.keys[name] = key;
            foreach (i; 0 .. 32)
                key[i] = cast(ubyte)((hexVal(hex[2 * i]) << 4) | hexVal(hex[2 * i + 1]));
        }
        if ((kr.active in kr.keys) is null)
            throw new CertIdentityException("keyring_unavailable");
        return kr;
    } catch (CertIdentityException e) {
        throw e;
    } catch (Exception) {
        throw new CertIdentityException("keyring_unavailable");
    }
}

/// True only when a usable wrapping key is actually available, so cap
/// advertisement matches issuance availability. Never throws.
bool certificateCapable() nothrow {
    try {
        Keyring kr = loadKeyring();
        burnKeyring(kr);
        return true;
    } catch (Exception) {
        return false;
    }
}

// ── AES-256-GCM envelope ────────────────────────────────────────────────────
// Binary: magic "IB1" | 0x01 | verLen u8 | ver | nonce12 | ciphertext | tag16.

private ubyte[] gcmSeal(const(ubyte)[] key, string ver, const(ubyte)[] plaintext) @trusted {
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (c is null)
        throw new CertIdentityException("unavailable");
    scope (exit) EVP_CIPHER_CTX_free(c);
    scope (failure) ERR_clear_error();
    ubyte[NONCE_BYTES] nonce;
    randBytes(nonce[]);
    if (EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), null, null, null) != 1)
        throw new CertIdentityException("unavailable");
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, NONCE_BYTES, null) != 1)
        throw new CertIdentityException("unavailable");
    if (EVP_EncryptInit_ex(c, null, null, key.ptr, nonce.ptr) != 1)
        throw new CertIdentityException("unavailable");
    const aad = cast(const(ubyte)[]) ("IB1\x01" ~ ver);
    int outl;
    if (aad.length != 0 && EVP_EncryptUpdate(c, null, &outl, aad.ptr, cast(int) aad.length) != 1)
        throw new CertIdentityException("unavailable");
    ubyte[] ct = new ubyte[plaintext.length + 16];
    int len1;
    if (EVP_EncryptUpdate(c, ct.ptr, &len1, plaintext.ptr, cast(int) plaintext.length) != 1)
        throw new CertIdentityException("unavailable");
    int len2;
    if (EVP_EncryptFinal_ex(c, ct.ptr + len1, &len2) != 1)
        throw new CertIdentityException("unavailable");
    ubyte[TAG_BYTES] tag;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, TAG_BYTES, tag.ptr) != 1)
        throw new CertIdentityException("unavailable");
    ubyte[] out_ = ENVELOPE_MAGIC.dup ~ [ENVELOPE_VERSION, cast(ubyte) ver.length]
        ~ cast(ubyte[]) ver ~ nonce[] ~ ct[0 .. len1 + len2] ~ tag[];
    burn(ct);
    return out_;
}

private ubyte[] gcmOpen(const(ubyte)[] key, string ver, const(ubyte)[] bin) @trusted {
    if (bin.length < ENVELOPE_MAGIC.length + 1 + 1 + 1 + NONCE_BYTES + TAG_BYTES)
        throw new CertIdentityException("envelope_rejected");
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (c is null)
        throw new CertIdentityException("unavailable");
    scope (exit) EVP_CIPHER_CTX_free(c);
    scope (failure) ERR_clear_error();
    if (EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), null, null, null) != 1)
        throw new CertIdentityException("unavailable");
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, NONCE_BYTES, null) != 1)
        throw new CertIdentityException("unavailable");
    const size_t hdr = ENVELOPE_MAGIC.length + 2 + ver.length;
    const(ubyte)[] nonce = bin[hdr .. hdr + NONCE_BYTES];
    const(ubyte)[] ct = bin[hdr + NONCE_BYTES .. $ - TAG_BYTES];
    const(ubyte)[] tag = bin[$ - TAG_BYTES .. $];
    if (EVP_DecryptInit_ex(c, null, null, key.ptr, nonce.ptr) != 1)
        throw new CertIdentityException("unavailable");
    const aad = cast(const(ubyte)[]) ("IB1\x01" ~ ver);
    int outl;
    if (aad.length != 0 && EVP_DecryptUpdate(c, null, &outl, aad.ptr, cast(int) aad.length) != 1)
        throw new CertIdentityException("envelope_rejected");
    ubyte[] plain = new ubyte[ct.length + 16];
    scope (failure) burn(plain);
    int len1;
    if (ct.length != 0) {
        if (EVP_DecryptUpdate(c, plain.ptr, &len1, ct.ptr, cast(int) ct.length) != 1)
            throw new CertIdentityException("envelope_rejected");
    } else {
        len1 = 0;
    }
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, TAG_BYTES, cast(void*) tag.ptr) != 1)
        throw new CertIdentityException("envelope_rejected");
    int len2;
    if (EVP_DecryptFinal_ex(c, plain.ptr + len1, &len2) != 1)
        throw new CertIdentityException("envelope_rejected");
    return plain[0 .. len1 + len2];
}

private ubyte[] openEnvelope(ref Keyring kr, string envelope) @trusted {
    if (envelope.length == 0 || envelope.length > MAX_ENVELOPE_CHARS)
        throw new CertIdentityException("envelope_rejected");
    ubyte[] bin;
    try {
        bin = Base64.decode(envelope);
    } catch (Exception) {
        throw new CertIdentityException("envelope_rejected");
    }
    scope (exit) burn(bin);
    if (bin.length < ENVELOPE_MAGIC.length + 2 + 1 + NONCE_BYTES + TAG_BYTES)
        throw new CertIdentityException("envelope_rejected");
    if (bin[0 .. 3] != ENVELOPE_MAGIC[] || bin[3] != ENVELOPE_VERSION)
        throw new CertIdentityException("envelope_rejected");
    const verLen = bin[4];
    if (verLen == 0 || verLen > MAX_VERSION_NAME)
        throw new CertIdentityException("envelope_rejected");
    if (bin.length < ENVELOPE_MAGIC.length + 2 + verLen + NONCE_BYTES + TAG_BYTES)
        throw new CertIdentityException("envelope_rejected");
    const ver = cast(string) bin[5 .. 5 + verLen].idup;
    if (!isVersionName(ver))
        throw new CertIdentityException("envelope_rejected");
    auto key = ver in kr.keys;
    if (key is null)
        throw new CertIdentityException("unknown_key");
    return gcmOpen(*key, ver, bin);
}

// Bind the immutable identifiers inside the authenticated payload. They
// cannot contain NUL. Keep DER in one explicitly cleansed buffer, not in
// immutable JSON strings or multiple base64 copies of the private key.
private struct IdentityPayload {
    ubyte[] keyDer;
    ubyte[] certDer;
    long expiresMs;
}

private ubyte[] encodePayload(string owner, string network, string generation,
        long expiresMs, const(ubyte)[] key, const(ubyte)[] cert) {
    import std.bitmanip : nativeToBigEndian;
    const binding = owner ~ '\0' ~ network ~ '\0' ~ generation ~ '\0';
    auto plain = new ubyte[binding.length + 10 + key.length + cert.length];
    plain[0 .. binding.length] = cast(const(ubyte)[])binding;
    auto rest = plain[binding.length .. $];
    rest[0 .. 8] = nativeToBigEndian(expiresMs)[];
    rest[8 .. 10] = nativeToBigEndian(cast(ushort)key.length)[];
    rest[10 .. 10 + key.length] = key[];
    rest[10 + key.length .. $] = cert[];
    return plain;
}

private IdentityPayload parsePayload(string owner, string network, string generation, ubyte[] plain) {
    import std.bitmanip : bigEndianToNative;
    const binding = owner ~ '\0' ~ network ~ '\0' ~ generation ~ '\0';
    if (plain.length < binding.length + 10 || plain[0 .. binding.length] != cast(const(ubyte)[])binding)
        throw new CertIdentityException("binding_mismatch");
    auto rest = plain[binding.length .. $];
    const expiresMs = bigEndianToNative!long(rest[0 .. 8]);
    const keyLen = bigEndianToNative!ushort(rest[8 .. 10]);
    if (expiresMs <= 0 || !keyLen || keyLen > MAX_DER_BYTES || rest.length <= 10 + keyLen
            || rest.length - 10 - keyLen > MAX_DER_BYTES)
        throw new CertIdentityException("envelope_rejected");
    return IdentityPayload(rest[10 .. 10 + keyLen], rest[10 + keyLen .. $], expiresMs);
}

// ── Minting ─────────────────────────────────────────────────────────────────

// The legacy deimos macro forces PARAMGEN even on a KEYGEN context.
// Use OpenSSL 3's exported setter, which validates the actual operation.
private extern(C) int EVP_PKEY_CTX_set_ec_paramgen_curve_nid(EVP_PKEY_CTX*, int);

private EVP_PKEY* generateKey() @trusted {
    ERR_clear_error();
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, null);
    if (pctx is null)
        throw new CertIdentityException("unavailable");
    scope (exit) EVP_PKEY_CTX_free(pctx);
    scope (failure) ERR_clear_error();
    if (EVP_PKEY_keygen_init(pctx) != 1)
        throw new CertIdentityException("unavailable");
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0)
        throw new CertIdentityException("unavailable");
    EVP_PKEY* pkey = null;
    if (EVP_PKEY_keygen(pctx, &pkey) != 1 || pkey is null)
        throw new CertIdentityException("unavailable");
    return pkey;
}

private struct Minted {
    ubyte[] keyDer;
    ubyte[] certDer;
    string fingerprint;
}

private Minted mintSelfSigned(long lifetimeSecs) @trusted {
    EVP_PKEY* pkey = generateKey();
    scope (exit) EVP_PKEY_free(pkey);
    scope (failure) ERR_clear_error();
    X509* x = X509_new();
    if (x is null)
        throw new CertIdentityException("unavailable");
    scope (exit) X509_free(x);
    if (X509_set_version(x, 2) != 1)
        throw new CertIdentityException("unavailable");
    ubyte[8] serialRaw;
    randBytes(serialRaw[]);
    long serial = 0;
    foreach (b; serialRaw)
        serial = (serial << 8) | b;
    serial &= long.max;
    if (serial == 0)
        serial = 1;
    if (ASN1_INTEGER_set(X509_get_serialNumber(x), serial) != 1)
        throw new CertIdentityException("unavailable");
    // Generic subject: the fingerprint is the identity. Owner/network stay
    // in the sealed envelope, never in bytes presented to the IRC network.
    X509_NAME* subj = X509_get_subject_name(x);
    if (subj is null)
        throw new CertIdentityException("unavailable");
    static immutable cn = "ircfiber-bnc";
    if (X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
            cast(const(ubyte)*) cn.ptr, cast(int) cn.length, -1, 0) != 1)
        throw new CertIdentityException("unavailable");
    if (X509_set_subject_name(x, subj) != 1)
        throw new CertIdentityException("unavailable");
    if (X509_set_issuer_name(x, subj) != 1)
        throw new CertIdentityException("unavailable");
    if (X509_set_pubkey(x, pkey) != 1)
        throw new CertIdentityException("unavailable");
    if (X509_gmtime_adj(X509_getm_notBefore(x), 0) is null)
        throw new CertIdentityException("unavailable");
    if (X509_gmtime_adj(X509_getm_notAfter(x), cast(c_long) lifetimeSecs) is null)
        throw new CertIdentityException("unavailable");
    if (X509_sign(x, pkey, EVP_sha256()) <= 0)
        throw new CertIdentityException("unavailable");
    Minted m;
    int keyLen = i2d_PrivateKey(pkey, null);
    if (keyLen <= 0 || keyLen > MAX_DER_BYTES)
        throw new CertIdentityException("unavailable");
    m.keyDer = new ubyte[keyLen];
    ubyte* kp = m.keyDer.ptr;
    if (i2d_PrivateKey(pkey, &kp) != keyLen) {
        burn(m.keyDer);
        throw new CertIdentityException("unavailable");
    }
    int certLen = i2d_X509(x, null);
    if (certLen <= 0 || certLen > MAX_DER_BYTES) {
        burn(m.keyDer);
        throw new CertIdentityException("unavailable");
    }
    m.certDer = new ubyte[certLen];
    ubyte* cp = m.certDer.ptr;
    if (i2d_X509(x, &cp) != certLen) {
        burn(m.keyDer);
        burn(m.certDer);
        throw new CertIdentityException("unavailable");
    }
    ubyte[32] md;
    uint mdLen;
    if (X509_digest(x, EVP_sha256(), md.ptr, &mdLen) != 1 || mdLen != md.length) {
        burn(m.keyDer);
        burn(m.certDer);
        throw new CertIdentityException("unavailable");
    }
    m.fingerprint = toHex(md[]);
    return m;
}

private IssuedCertificate issueWithLifetime(string owner, string network,
        string generation, long lifetimeSecs) @trusted {
    checkBinding("owner", owner);
    checkBinding("network", network);
    checkBinding("generation", generation);
    Keyring kr = loadKeyring();
    scope (exit) burnKeyring(kr);
    Minted m = mintSelfSigned(lifetimeSecs);
    scope (exit) {
        burn(m.keyDer);
        burn(m.certDer);
    }
    const expiresMs = nowMs() + lifetimeSecs * 1000;
    auto plain = encodePayload(owner, network, generation, expiresMs, m.keyDer, m.certDer);
    scope (exit) burn(plain);
    auto key = kr.active in kr.keys;
    if (key is null)
        throw new CertIdentityException("keyring_unavailable");
    ubyte[] sealed_ = gcmSeal(*key, kr.active, plain);
    scope (exit) burn(sealed_);
    IssuedCertificate result;
    result.generation = generation;
    result.fingerprint = m.fingerprint;
    result.expiresMs = expiresMs;
    result.envelope = Base64.encode(sealed_);
    return result;
}

/**
 * Mint a fresh client identity for (`owner`, `network`, `generation`) and
 * seal it under the keyring's active wrapping key. The generation is an
 * opaque engine-created UUID passed straight through.
 */
IssuedCertificate issueCertificate(string owner, string network, string generation) {
    return issueWithLifetime(owner, network, generation, CERT_LIFETIME_SECS);
}

/**
 * Re-seal an existing envelope under the active wrapping key without
 * changing the identity: same generation, fingerprint and expiry. Used for
 * key rotation and for recovery after a lost wrapping key (as long as the
 * envelope's version is still in the keyring). Expiry does not block
 * rewrapping; it blocks `useCertificate`.
 */
IssuedCertificate rewrapCertificate(string owner, string network,
        string generation, string envelope) {
    checkBinding("owner", owner);
    checkBinding("network", network);
    checkBinding("generation", generation);
    Keyring kr = loadKeyring();
    scope (exit) burnKeyring(kr);
    auto plain = openEnvelope(kr, envelope);
    scope (exit) burn(plain);
    auto p = parsePayload(owner, network, generation, plain);
    auto key = kr.active in kr.keys;
    if (key is null)
        throw new CertIdentityException("keyring_unavailable");
    ubyte[] sealed_ = gcmSeal(*key, kr.active, plain);
    scope (exit) burn(sealed_);
    IssuedCertificate result;
    result.generation = generation;
    import std.digest.sha : sha256Of;
    result.fingerprint = toHex(sha256Of(p.certDer)[]);
    result.expiresMs = p.expiresMs;
    result.envelope = Base64.encode(sealed_);
    return result;
}

/**
 * Install a sealed identity into `ctx` after verifying the envelope, the
 * owner/network/generation binding and expiry. The caller must have
 * verified PKI/hostname or an exact pin on this `ctx` first and must call
 * this only for the tag's own (`userId`, `networkId`, generation).
 * Throws `CertIdentityException` (fail closed) on any refusal.
 */
void useCertificate(SSL_CTX* ctx, string owner, string network,
        string generation, string envelope) {
    if (ctx is null)
        throw new CertIdentityException("install_failed");
    checkBinding("owner", owner);
    checkBinding("network", network);
    checkBinding("generation", generation);
    Keyring kr = loadKeyring();
    scope (exit) burnKeyring(kr);
    auto plain = openEnvelope(kr, envelope);
    scope (exit) burn(plain);
    auto p = parsePayload(owner, network, generation, plain);
    if (nowMs() >= p.expiresMs)
        throw new CertIdentityException("credential_expired");
    useDecoded(ctx, p.keyDer, p.certDer);
}

private void useDecoded(SSL_CTX* ctx, const(ubyte)[] keyDer, const(ubyte)[] certDer) @trusted {
    scope (failure) ERR_clear_error();
    const(ubyte)* cp = certDer.ptr;
    X509* x = d2i_X509(null, &cp, cast(c_long) certDer.length);
    if (x is null)
        throw new CertIdentityException("envelope_rejected");
    scope (exit) X509_free(x);
    const(ubyte)* kp = keyDer.ptr;
    EVP_PKEY* k = d2i_AutoPrivateKey(null, &kp, cast(c_long) keyDer.length);
    if (k is null)
        throw new CertIdentityException("envelope_rejected");
    scope (exit) EVP_PKEY_free(k);
    if (SSL_CTX_use_certificate(ctx, x) != 1)
        throw new CertIdentityException("install_failed");
    if (SSL_CTX_use_PrivateKey(ctx, k) != 1)
        throw new CertIdentityException("install_failed");
    if (SSL_CTX_check_private_key(ctx) != 1)
        throw new CertIdentityException("install_failed");
}

// ── Harness coverage ────────────────────────────────────────────────────────
// Called from `holder.dial_fallback_test` (HolderDialHarness only): real
// issuance, cert/key match, rewrap/recovery across rotation, and safe
// refusal for unknown keys, missing keyrings, tampering, wrong bindings
// and expiry. Uses fresh ephemeral keyring files in a private temp dir and
// restores the environment afterwards.

version (HolderDialHarness) {

import deimos.openssl.ssl : SSL_CTX_free, SSL_CTX_new, TLS_method;

void testCertificateIdentity() {
    import std.conv : to;
    import std.exception : collectException;
    import std.file : tempDir, rmdirRecurse, write;
    import std.path : buildPath;

    const owner = "test-owner-1";
    const network = "test-network-1";
    const generation = "11111111-2222-3333-4444-555555555555";

    string saved = environment.get(ENV_KEYRING, "");
    scope (exit) {
        if (saved.length)
            environment[ENV_KEYRING] = saved;
        else
            environment.remove(ENV_KEYRING);
    }
    import std.uuid : randomUUID;
    import core.sys.posix.sys.stat : mkdir;
    import std.string : toStringz;
    import std.conv : octal;
    const dir = buildPath(tempDir(), "holder-cert-ident-" ~ randomUUID().toString());
    if (mkdir(dir.toStringz, octal!700)) throw new Exception("private fixture directory unavailable");
    scope (exit) rmdirRecurse(dir);

    string freshHex() {
        ubyte[32] b;
        randBytes(b[]);
        scope (exit) burn(b[]);
        return toHex(b[]);
    }

    void writeKeyring(string path, string active, string[string] keys) {
        JSONValue o;
        o["active"] = JSONValue(active);
        JSONValue ks;
        foreach (k, v; keys)
            ks[k] = JSONValue(v);
        o["keys"] = JSONValue(ks);
        write(path, o.toString());
    }

    SSL_CTX* freshCtx() {
        SSL_CTX* ctx = SSL_CTX_new(TLS_method());
        assert(ctx !is null, "SSL_CTX_new failed");
        return ctx;
    }

    // 1) Valid keyring: capable, issuance works.
    const k1 = freshHex();
    const kr1 = buildPath(dir, "keyring1.json");
    writeKeyring(kr1, "v1", ["v1": k1]);
    environment[ENV_KEYRING] = kr1;
    assert(certificateCapable(), "capable with a valid keyring");
    IssuedCertificate a = issueCertificate(owner, network, generation);
    assert(a.generation == generation, "generation passes through");
    assert(a.fingerprint.length == 64, "fingerprint is SHA-256 hex");
    foreach (c; a.fingerprint)
        assert((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'), "fingerprint is lowercase hex");
    assert(a.expiresMs > nowMs(), "expiry is in the future");
    assert(a.envelope.length > 0, "envelope is non-empty");

    // 2) Install: matching cert/key accepted.
    {
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        useCertificate(ctx, owner, network, generation, a.envelope);
    }

    // 3) Rotation: rewrap under v2, same public metadata, new envelope.
    const k2 = freshHex();
    const kr2 = buildPath(dir, "keyring2.json");
    writeKeyring(kr2, "v2", ["v1": k1, "v2": k2]);
    environment[ENV_KEYRING] = kr2;
    IssuedCertificate b = rewrapCertificate(owner, network, generation, a.envelope);
    assert(b.generation == generation, "rewrap keeps generation");
    assert(b.fingerprint == a.fingerprint, "rewrap keeps fingerprint");
    assert(b.expiresMs == a.expiresMs, "rewrap keeps expiry");
    assert(b.envelope != a.envelope, "rewrap mints a fresh envelope");
    {
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        useCertificate(ctx, owner, network, generation, b.envelope);
    }
    // Recovery: the pre-rotation envelope still opens while v1 is retained.
    {
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        useCertificate(ctx, owner, network, generation, a.envelope);
    }

    // 4) Lost wrapping key: old envelope refused, rotated one works.
    const kr3 = buildPath(dir, "keyring3.json");
    writeKeyring(kr3, "v2", ["v2": k2]);
    environment[ENV_KEYRING] = kr3;
    {
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        useCertificate(ctx, owner, network, generation, b.envelope);
        auto e = collectException!CertIdentityException(
            useCertificate(ctx, owner, network, generation, a.envelope));
        assert(e !is null && e.code == "unknown_key", "unknown wrapping key refused");
    }

    // 5) Tampering and structural damage refused.
    {
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        ubyte[] bin = Base64.decode(b.envelope);
        assert(bin.length > 30, "envelope has a ciphertext region");
        bin[20] ^= 0x01;
        const tampered = Base64.encode(bin).idup;
        auto e = collectException!CertIdentityException(
            useCertificate(ctx, owner, network, generation, tampered));
        assert(e !is null && e.code == "envelope_rejected", "tampered envelope refused");
        auto e2 = collectException!CertIdentityException(
            useCertificate(ctx, owner, network, generation, b.envelope[0 .. $ - 4]));
        assert(e2 !is null, "truncated envelope refused");
        ubyte[] bad = Base64.decode(b.envelope);
        bad[0 .. 3] = [cast(ubyte) 'X', cast(ubyte) 'X', cast(ubyte) '1'];
        auto e3 = collectException!CertIdentityException(
            useCertificate(ctx, owner, network, generation, Base64.encode(bad)));
        assert(e3 !is null && e3.code == "envelope_rejected", "bad magic refused");
    }

    // 6) Wrong owner/network/generation refused on both paths.
    {
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        auto e = collectException!CertIdentityException(
            useCertificate(ctx, "someone-else", network, generation, b.envelope));
        assert(e !is null && e.code == "binding_mismatch", "wrong owner refused");
        auto e2 = collectException!CertIdentityException(
            useCertificate(ctx, owner, network, "other-generation", b.envelope));
        assert(e2 !is null && e2.code == "binding_mismatch", "wrong generation refused");
        auto e3 = collectException!CertIdentityException(
            rewrapCertificate(owner, "other-network", generation, b.envelope));
        assert(e3 !is null && e3.code == "binding_mismatch", "rewrap wrong network refused");
    }

    // 7) Missing keyring: incapable, issuance and use fail closed.
    environment[ENV_KEYRING] = buildPath(dir, "does-not-exist.json");
    assert(!certificateCapable(), "incapable without a keyring file");
    {
        auto e = collectException!CertIdentityException(
            issueCertificate(owner, network, generation));
        assert(e !is null && e.code == "keyring_unavailable", "issue without keyring refused");
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        auto e2 = collectException!CertIdentityException(
            useCertificate(ctx, owner, network, generation, b.envelope));
        assert(e2 !is null && e2.code == "keyring_unavailable", "use without keyring refused");
    }
    environment.remove(ENV_KEYRING);
    assert(!certificateCapable(), "incapable without keyring env");

    // 8) Expiry blocks use but not rewrap (rotation path for stale keys).
    environment[ENV_KEYRING] = kr3;
    IssuedCertificate stale = issueWithLifetime(owner, network, "stale-generation-1", -3600);
    {
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        auto e = collectException!CertIdentityException(
            useCertificate(ctx, owner, network, "stale-generation-1", stale.envelope));
        assert(e !is null && e.code == "credential_expired", "expired identity refused");
        IssuedCertificate r = rewrapCertificate(owner, network, "stale-generation-1", stale.envelope);
        assert(r.fingerprint == stale.fingerprint, "stale identity still rewraps");
    }

    // 9) Bad inputs refused without touching crypto.
    {
        auto e = collectException!CertIdentityException(issueCertificate("", network, generation));
        assert(e !is null && e.code == "bad_binding", "empty owner refused");
        SSL_CTX* ctx = freshCtx();
        scope (exit) SSL_CTX_free(ctx);
        auto e2 = collectException!CertIdentityException(
            useCertificate(null, owner, network, generation, b.envelope));
        assert(e2 !is null, "null context refused");
    }
}

}
