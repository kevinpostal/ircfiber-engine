/// Engine broker for outbound client-certificate (`cert`) lifecycle.
///
/// Consumes one dedicated control action and performs the sealed-store
/// mutation, calling back into this engine's holder for `generate` and
/// `rewrap` only. The broker never dials, starts, wakes or stops a network;
/// after `activate`/`revoke` it asks the connection manager to reload the
/// active selection for an already-running client only.
///
/// Safe action contract (ControlMessage, action `bncCertificate`):
///   config.requestId        UUID string; result key suffix
///   config.operation        `generate` | `activate` | `revoke` |
///                           `discard` | `rewrap`
///   config.generation       UUID string; required for every operation
///                           except `generate` (which mints one and must
///                           receive none), identifies the slot for the rest
///   config.expectedRevision long; CAS guard, must equal stored revision
///                           (0 for the first `generate`)
///   config.deadlineMs       long unix ms; now past it is rejected
///
/// Result: sanitized JSON `{ok: bool, code?: string}` written once to the
/// ephemeral Redis key `bnc:cert:result:` + requestId (TTL 30 s). `code` is
/// one safe machine code, never a credential or diagnostic:
///   `invalid`          malformed config/IDs, unknown operation, stale or
///                      missing generation, holder metadata mismatch
///   `expired`          deadline passed before execution
///   `denied`           ownership, assignment or destination-eligibility
///                      refusal (includes disabled/plaintext destinations)
///   `unavailable`      no holder client or holder not certificate-capable
///   `conflict`         lost CAS race; re-read status and retry
///   `store_unavailable` sealed store unreachable (fail closed)
///   `holder_error`     holder issuance/rewrap failure (nothing stored)
///
/// `revoke` and `discard` are unconditional local sealed-store clears: they
/// skip destination eligibility and never touch the holder, so a stranded
/// identity is destroyed even with the keyring/IPC gone. No credential bytes
/// (envelope, fingerprint, generation) are logged, published or placed in
/// any general control event — only the sanitized ack above.
module ircfiber.engine.bnc_certificates;

import std.datetime : Clock;
import std.uuid : UUID, parseUUID, randomUUID;
import vibe.core.log;
import vibe.data.json : Json;

import ircfiber.db.bnc_certificates;
import ircfiber.engine.bootstrap : EngineContext;
import ircfiber.holder_client : HolderClient;
import ircfiber.redis.protocol : ControlMessage;

private enum GENERATE = "generate";
private enum ACTIVATE = "activate";
private enum REVOKE = "revoke";
private enum DISCARD = "discard";
private enum REWRAP = "rewrap";

/// Dispatches one `bncCertificate` control message and writes its sanitized
/// ack. Never throws: every refusal is an ack code, never an exception to
/// the control consumer.
void handleCertificateControl(ref EngineContext ctx, ref ControlMessage msg) {
    string requestId;
    string code;
    try {
        requestId = extractRequestId(msg);
        code = processCertificateControl(ctx, msg);
    } catch (Exception e) {
        // Unaddressable (no usable requestId) or unexpected: log the shape,
        // never the payload, and ack only when there is a key to write to.
        logWarn("bncCertificate rejected before dispatch");
        if (!requestId.length) return;
        code = "invalid";
    }
    writeCertificateAck(ctx, requestId, code);
}

private string extractRequestId(ref ControlMessage msg) {
    if (msg.config.type != Json.Type.object)
        throw new Exception("control requires object config");
    const req = msg.config["requestId"];
    if (req.type != Json.Type.string || !isCertId(req.get!string))
        throw new Exception("control requires UUID requestId");
    return req.get!string;
}

private long fieldLong(Json j, string name) {
    // vibe stores every JSON integer as int_ (a long); anything else is a
    // malformed control field, never a coercible default.
    const v = j[name];
    if (v.type == Json.Type.int_) return v.get!long;
    throw new Exception("control requires long " ~ name);
}

private string fieldStr(Json j, string name) {
    const v = j[name];
    if (v.type != Json.Type.string) throw new Exception("control requires string " ~ name);
    return v.get!string;
}

private long nowMs() @trusted {
    return (Clock.currStdTime - 621_355_968_000_000_000L) / 10_000;
}

private bool holderCertificateCapable(HolderClient holder) {
    return holder !is null && holder.certificateCapable();
}

private struct IssuedIdentity {
    bool ok;
    string generation;
    string fingerprint;
    long expiresMs;
    string envelope;
}

/// Holder issuance/rewrap. Empty `envelope` mints fresh; nonempty rewraps.
/// Returns `ok == false` on any failure; never throws, never logs secrets.
private IssuedIdentity holderIssueIdentity(HolderClient holder, string owner,
        string network, string generation, string envelope = "") {
    try {
        auto issued = holder.issueCertificate(owner, network, generation, envelope);
        IssuedIdentity id;
        id.generation = issued["generation"].get!string;
        id.fingerprint = issued["fingerprint"].get!string;
        id.expiresMs = issued["expiresMs"].get!long;
        id.envelope = issued["envelope"].get!string;
        id.ok = id.generation == generation && isCanonicalCertFingerprint(id.fingerprint)
            && id.expiresMs > nowMs() && id.envelope.length != 0 && id.envelope.length <= MAX_ENVELOPE_CHARS;
        return id;
    } catch (Exception) { return IssuedIdentity.init; }
}

private void refreshActiveSelection(ref EngineContext ctx, UUID networkId) {
    if (ctx.connManager !is null) ctx.connManager.refreshCertificate(networkId);
}

private void writeCertificateAck(ref EngineContext ctx, string requestId, string code) {
    auto ack = Json.emptyObject;
    ack["ok"] = Json(code.length == 0);
    if (code.length) ack["code"] = Json(code);
    try ctx.redis.getDb().setEX(bncCertificateResultKey(requestId),
        CERT_RESULT_TTL_SECONDS, ack.toString());
    catch (Exception e)
        logWarn("bncCertificate ack write failed for %s: %s", requestId, e.msg);
}

/// Executes the operation. Returns null on success, else a safe ack code.
private string processCertificateControl(ref EngineContext ctx, ControlMessage msg) {
    UUID ownerId, networkId;
    try {
        ownerId = parseUUID(msg.userId[]);
        networkId = parseUUID(msg.networkId[]);
    } catch (Exception) return "invalid";
    if (ownerId == UUID.init || networkId == UUID.init || ownerId.toString() != msg.userId
            || networkId.toString() != msg.networkId) return "invalid";

    string operation;
    string generation;
    long expectedRevision;
    long deadlineMs;
    try {
        operation = fieldStr(msg.config, "operation");
        expectedRevision = fieldLong(msg.config, "expectedRevision");
        deadlineMs = fieldLong(msg.config, "deadlineMs");
        if (operation != GENERATE) {
            generation = fieldStr(msg.config, "generation");
            if (!isCertId(generation)) return "invalid";
        } else if (msg.config["generation"].type == Json.Type.string
                && msg.config["generation"].get!string.length) {
            // Generations are minted by the engine, never supplied.
            return "invalid";
        }
        if (expectedRevision < 0 || deadlineMs <= 0) return "invalid";
    } catch (Exception) return "invalid";
    if (operation != GENERATE && operation != ACTIVATE && operation != REVOKE
            && operation != DISCARD && operation != REWRAP)
        return "invalid";

    if (nowMs() > deadlineMs) return "expired";

    // Canonical ownership first: the row's immutable owner decides, never
    // the queued userId on its own.
    import ircfiber.db.network : NetworkRepository;
    NetworkRepository.NetworkWithUser row;
    try {
        if (ctx.networkRepo is null) return "store_unavailable";
        row = ctx.networkRepo.findByIdWithUser(networkId);
    } catch (Exception) return "store_unavailable";
    if (row.config.id != networkId || !row.isOwnedBy(ownerId)) return "denied";

    // Engine side of canonical admission: only the currently assigned engine
    // with no routing move in flight may mutate. Disabled/paused networks are
    // never awakened here — this path never starts or dials a socket.
    import ircfiber.irc.dial_guard : ownsNetworkForDial;
    try {
        if (!ownsNetworkForDial(ctx.redis, ctx.localServer.serverId, msg.networkId))
            return "denied";
    } catch (Exception) return "denied";

    const ownerStr = ownerId.toString();
    const networkStr = networkId.toString();

    // Unconditional local clears: no eligibility gate, no holder, no dial.
    // A stranded identity is destroyed even with the keyring/IPC gone.
    if (operation == REVOKE || operation == DISCARD) {
        try {
            if (operation == REVOKE)
                revokeCertificate(ownerStr, networkStr, expectedRevision, generation);
            else
                discardPendingCertificate(ownerStr, networkStr, expectedRevision, generation);
        } catch (CertMissingException) return "invalid";
        catch (CertInvalidException) return "invalid";
        catch (CertConflictException) return "conflict";
        catch (CertStoreException) return "store_unavailable";
        catch (Exception) return "store_unavailable";
        if (operation == REVOKE) refreshActiveSelection(ctx, networkId);
        return null;
    }

    // Everything else arms an identity: the destination must be approved.
    if (!certificateDestinationEligible(row.config)) return "denied";

    // Pre-read the revision before allocating: multiple issuers must not mint
    // a generation after losing the CAS — the loser discards, never stores.
    // Checked before holder capability so a stale request is denied even
    // when no eligible holder is attached.
    long storedRevision;
    try storedRevision = certificateStatus(ownerStr, networkStr)["revision"].get!long;
    catch (CertStoreException) return "store_unavailable";
    catch (Exception) return "store_unavailable";
    if (storedRevision != expectedRevision) return "conflict";

    // Issuance may yield to an assignment, deletion or endpoint change.
    string recheck() {
        if (nowMs() >= deadlineMs) return "expired";
        auto current = ctx.networkRepo.findByIdWithUser(networkId);
        if (!current.isOwnedBy(ownerId) || !certificateDestinationEligible(current.config)
                || !ownsNetworkForDial(ctx.redis, ctx.localServer.serverId, msg.networkId)) return "denied";
        return null;
    }
    if (operation == GENERATE) {
        if (!holderCertificateCapable(ctx.holder)) return "unavailable";
        const minted = randomUUID().toString();
        auto issued = holderIssueIdentity(ctx.holder, ownerStr, networkStr, minted);
        if (!issued.ok) return "holder_error";
        if (auto refusal = recheck()) return refusal;
        try storePendingCertificate(ownerStr, networkStr, expectedRevision,
                issued.generation, issued.fingerprint, issued.expiresMs, issued.envelope);
        catch (CertConflictException) return "conflict";
        catch (CertMissingException) return "conflict";
        catch (CertStoreException) return "store_unavailable";
        catch (Exception) return "store_unavailable";
        return null;
    }
    if (operation == ACTIVATE) {
        // Fail fast on a superseded generation before any holder work; the
        // CAS below re-validates atomically.
        SealedCertificate pending;
        try {
            pending = loadPendingSealedCertificate(ownerStr, networkStr);
            if (!pending.found || pending.generation != generation || pending.expiresMs <= nowMs()) return "invalid";
        } catch (CertStoreException) return "store_unavailable";
        catch (Exception) return "store_unavailable";
        if (!holderCertificateCapable(ctx.holder)) return "unavailable";
        // Check that this holder still has the wrapping key and the public
        // identity agrees before replacing a working generation.
        auto proof = holderIssueIdentity(ctx.holder, ownerStr, networkStr, generation, pending.envelope);
        if (!proof.ok || proof.fingerprint != pending.fingerprint || proof.expiresMs != pending.expiresMs)
            return "holder_error";
        if (auto refusal = recheck()) return refusal;
        try activateCertificate(ownerStr, networkStr, expectedRevision, generation);
        catch (CertMissingException) return "invalid";
        catch (CertInvalidException) return "invalid";
        catch (CertConflictException) return "conflict";
        catch (CertStoreException) return "store_unavailable";
        catch (Exception) return "store_unavailable";
        refreshActiveSelection(ctx, networkId);
        return null;
    }
    // REWRAP: rotate only the holder key; the returned public metadata must
    // match the stored slot exactly or nothing is written.
    SealedCertificate stored;
    try {
        stored = loadActiveSealedCertificate(ownerStr, networkStr);
        if (!stored.found || stored.generation != generation)
            stored = loadPendingSealedCertificate(ownerStr, networkStr);
    } catch (CertStoreException) return "store_unavailable";
    catch (Exception) return "store_unavailable";
    if (!stored.found || stored.generation != generation) return "invalid";
    if (!holderCertificateCapable(ctx.holder)) return "unavailable";
    auto rewrapped = holderIssueIdentity(ctx.holder, ownerStr, networkStr,
        generation, stored.envelope);
    if (!rewrapped.ok) return "holder_error";
    if (rewrapped.fingerprint != stored.fingerprint
            || rewrapped.expiresMs != stored.expiresMs)
        return "invalid";
    if (auto refusal = recheck()) return refusal;
    try rewrapCertificateEnvelope(ownerStr, networkStr, expectedRevision, generation,
            stored.fingerprint, stored.expiresMs, rewrapped.envelope);
    catch (CertMissingException) return "invalid";
    catch (CertInvalidException) return "invalid";
    catch (CertConflictException) return "conflict";
    catch (CertStoreException) return "store_unavailable";
    catch (Exception) return "store_unavailable";
    return null;
}
