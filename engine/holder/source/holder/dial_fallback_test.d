/**
 * Real-socket regression harness for direct per-address fallback, strict
 * native IPv6 and authenticated source-pool enforcement (dub:
 * `dub run :holder --config=dial-fallback-test` from `engine/engine`).
 *
 * One TLS hostname resolves (through the real resolver cache) to `::1`
 * then `127.0.0.1` on one port; loopback listeners play the upstream ircd
 * on each address. The client side is the production `dialUpstream`; the
 * TLS servers present a freshly minted CA-signed certificate and accept
 * only the original SNI hostname. Needs the `openssl` CLI and IPv6
 * loopback: either missing is a FAIL (exit 2), never a skipped pass.
 */
module holder.dial_fallback_test;

version (HolderDialHarness):

import core.time : Duration, MonoTime, msecs, seconds;
import std.algorithm : canFind, count;
import std.conv : to;
import std.file : mkdirRecurse, rmdirRecurse, tempDir, write;
import std.path : buildPath;
import std.process : environment, execute;
import std.random : uniform;
import std.socket : AddressFamily, Internet6Address, TcpSocket;
import std.stdio : stderr, writeln;
import std.array : replicate;
import std.string : indexOf, replace, strip, toLower;
import std.uuid : randomUUID;
import vibe.core.core : exitEventLoop, runEventLoop, runTask, setTimer, sleep;
import vibe.core.net : TCPConnection, TCPListener, WaitForDataStatus, connectTCP, listenTCP;
import vibe.core.stream : IOMode;
import vibe.stream.operations : readLine;
import vibe.stream.tls : TLSPeerValidationData, TLSPeerValidationMode, TLSContext, TLSContextKind, TLSStream,
    createTLSContext, createTLSStream;
import vibe.data.json : Json, parseJsonString;
import holder.cert_identity : issueCertificate, testCertificateIdentity;
import holder.ipc : HolderConfig, HolderServer, certIpcTokenFromEnv, connectHolderAddr, parseHolderAddr,
    runHolderMetaRegressions;
import ircfiber.holder_client : HolderClient, ClientDialRequest = DialRequest, DialFailedException;
import holder.dial : DialFailed, DialOutcome, ResolvedAddr, createTLSStreamWithTimeout, dialUpstream,
    seedResolvedAddresses, dnsCacheStats, DNS_CACHE_MAX_ENTRIES, resolveAllAddresses, DnsLookupOutcome;
import holder.protocol : DialRequest, EventLine, ConnectedLine, parseFirstLine, DETACH_BUFFER_BYTES;

private enum HOST = "fallback.harness.test";
private enum BLOCKED_HOST = "blocked.harness.test";

private void removeHarnessDirectory(string path) nothrow {
    try { rmdirRecurse(path); } catch (Exception) {}
}

/// What a loopback listener does with each accepted connection.
private enum Upstream {
    /// Accepts TCP, then closes ~100 ms later without a TLS byte (the
    /// production EOF-before-ServerHello shape).
    closesBeforeTls,
    /// Accepts TCP and never answers; holds until the client closes.
    silent,
    /// Speaks plaintext IRC on a TLS port; holds until the client closes.
    plaintext,
    /// Completes TLS (SNI-checked) and one application line round trip.
    tls,
    /// STARTTLS: one NOTICE, `670` to `STARTTLS`, then closes.
    starttlsThenCloses,
    /// STARTTLS: one NOTICE, `670`, TLS, application round trip.
    starttlsTls,
}

private final class Endpoint {
    string ip;
    Upstream behavior;
    int accepts;
    bool clientClosed;
    string[] sni;
    string received;
    TCPListener listener;
    TLSContext certCtx;
    bool holdAfterReply;
    /// When set, the server requests a client certificate and records
    /// whether the peer presented one — the "before presentation"
    /// observable for identity rejection cases.
    bool requestClientCert;
    bool clientCertSeen;
    this(string ip, Upstream behavior) { this.ip = ip; this.behavior = behavior; }
}

private __gshared TLSContext gCertCtx;
private __gshared string gCaFile;
private __gshared TLSContext gSelfCertCtx;
private __gshared string gSelfFingerprint;
private __gshared string gCaFingerprint;
private __gshared string[] gFailures;
private __gshared int gCases;

// ── Fixtures ────────────────────────────────────────────────────────────────

/// Mints a throwaway CA and a server certificate for HOST (SAN + serverAuth)
/// in `dir`. Returns false with a reason when the openssl CLI is unusable.
private bool mintCertificates(string dir, out string why) {
    const cfg = buildPath(dir, "openssl.cnf");
    write(cfg, "[req]\ndistinguished_name = dn\nprompt = no\n[dn]\nCN = " ~ HOST ~ "\n"
        ~ "[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
        ~ "subjectKeyIdentifier = hash\n"
        ~ "[v3_srv]\nbasicConstraints = critical,CA:FALSE\n"
        ~ "keyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\n"
        ~ "subjectAltName = DNS:" ~ HOST ~ ",IP:127.0.0.1,IP:::1\n");
    const ca = buildPath(dir, "ca.crt"), caKey = buildPath(dir, "ca.key");
    const csr = buildPath(dir, "srv.csr"), crt = buildPath(dir, "srv.crt"), key = buildPath(dir, "srv.key");
    const selfCrt = buildPath(dir, "self.crt"), selfKey = buildPath(dir, "self.key");
    const steps = [
        ["openssl", "req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", ca,
            "-days", "2", "-subj", "/CN=ircfiber-holder-harness-ca", "-config", cfg, "-extensions", "v3_ca"],
        ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr,
            "-subj", "/CN=" ~ HOST, "-config", cfg],
        ["openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", caKey,
            "-set_serial", uniform(1, int.max).to!string, "-out", crt, "-days", "2",
            "-extfile", cfg, "-extensions", "v3_srv"],
        ["openssl", "req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", selfKey, "-out", selfCrt, "-days", "2",
            "-config", cfg, "-extensions", "v3_srv"],
    ];
    foreach (cmd; steps) {
        try {
            auto r = execute(cmd);
            if (r.status != 0) { why = cmd[0 .. 2].to!string ~ " failed: " ~ r.output.strip; return false; }
        } catch (Exception e) {
            why = "cannot run openssl: " ~ e.msg;
            return false;
        }
    }
    gCaFile = ca;
    gCertCtx = createTLSContext(TLSContextKind.server);
    gCertCtx.useCertificateChainFile(crt);
    gCertCtx.usePrivateKeyFile(key);
    gSelfCertCtx = createTLSContext(TLSContextKind.server);
    gSelfCertCtx.useCertificateChainFile(selfCrt);
    gSelfCertCtx.usePrivateKeyFile(selfKey);
    string fingerprint(string path) {
        auto r = execute(["openssl", "x509", "-in", path, "-noout", "-fingerprint", "-sha256"]);
        if (r.status != 0 || r.output.indexOf('=') < 0)
            throw new Exception("cannot read fixture SHA-256 fingerprint");
        return r.output[r.output.indexOf('=') + 1 .. $].strip.replace(":", "").toLower;
    }
    gSelfFingerprint = fingerprint(selfCrt);
    gCaFingerprint = fingerprint(crt);
    return true;
}

/// Explicit IPv6 loopback probe: the harness needs `::1` to be bindable.
private bool ipv6LoopbackAvailable(out string why) {
    try {
        auto s = new TcpSocket(AddressFamily.INET6);
        scope (exit) s.close();
        s.bind(new Internet6Address("::1", 0));
        return true;
    } catch (Exception e) {
        why = e.msg;
        return false;
    }
}

// ── Loopback upstreams ──────────────────────────────────────────────────────

/// Reads and discards until the client closes (true) or `limit` passes.
private bool drainUntilClientCloses(TCPConnection c, Duration limit) {
    ubyte[1024] buf;
    while (true) {
        const st = c.waitForDataEx(limit);
        if (st == WaitForDataStatus.noMoreData) return true;
        if (st == WaitForDataStatus.timeout) return false;
        c.read(buf[], IOMode.once);
    }
}

private void send(ref TCPConnection c, string line) {
    c.write(cast(const(ubyte)[]) line);
    c.flush();
}

/// Server side of the TLS leg: SNI must be HOST, then one line each way.
private void serveTls(Endpoint ep, TCPConnection c) {
    auto certCtx = ep.certCtx is null ? gCertCtx : ep.certCtx;
    auto sctx = createTLSContext(TLSContextKind.serverSNI);
    if (ep.requestClientCert) {
        // Both layers require the peer certificate: the selected chain
        // context carries it, and the SNI wrapper enforces it even if the
        // backend does not inherit verify settings across the switch.
        // Never mutate the shared fixture context: mTLS cases always
        // supply a per-case chain context via ep.certCtx.
        if (certCtx !is gCertCtx)
            certCtx.peerValidationMode = TLSPeerValidationMode.requireCert;
        sctx.peerValidationMode = TLSPeerValidationMode.requireCert;
        sctx.peerValidationCallback = (scope TLSPeerValidationData data) {
            ep.clientCertSeen = true;
            return true;
        };
    }
    sctx.sniCallback = (string name) @safe {
        ep.sni ~= name;
        return name == HOST ? certCtx : null;
    };
    auto tls = createTLSStream(c, sctx);
    ep.received = cast(string) readLine(tls).idup;
    tls.write(cast(const(ubyte)[]) (":" ~ ep.ip ~ " PONG " ~ ep.received ~ "\r\n"));
    tls.flush();
    if (ep.holdAfterReply) {
        c.readTimeout = 3.seconds;
        try readLine(tls); catch (Exception) {}
    }
    tls.finalize();
}

private void serve(Endpoint ep, TCPConnection c) {
    ep.accepts++;
    final switch (ep.behavior) {
        case Upstream.closesBeforeTls:
            sleep(100.msecs);
            c.close();
            return;
        case Upstream.silent:
            ep.clientClosed = drainUntilClientCloses(c, 20.seconds);
            return;
        case Upstream.plaintext:
            send(c, ":" ~ ep.ip ~ " NOTICE * :*** plaintext on a TLS port\r\n");
            ep.clientClosed = drainUntilClientCloses(c, 20.seconds);
            return;
        case Upstream.tls:
            serveTls(ep, c);
            return;
        case Upstream.starttlsThenCloses:
        case Upstream.starttlsTls:
            send(c, ":" ~ ep.ip ~ " NOTICE * :*** pre-TLS from " ~ ep.ip ~ "\r\n");
            const verb = cast(string) readLine(c).idup;
            if (verb != "STARTTLS") throw new Exception("expected STARTTLS, got " ~ verb);
            send(c, ":" ~ ep.ip ~ " 670 * :STARTTLS successful, go ahead\r\n");
            if (ep.behavior == Upstream.starttlsThenCloses) { c.close(); return; }
            serveTls(ep, c);
            return;
    }
}

private TCPListener listenOn(Endpoint ep, ushort port) {
    return listenTCP(port, (TCPConnection c) @trusted nothrow {
        try serve(ep, c);
        catch (Exception e) {
            try stderr.writeln("  [upstream ", ep.ip, "] ", e.msg); catch (Exception) {}
        }
    }, ep.ip);
}

/// Binds `v6` on `::1` and `v4` on `127.0.0.1` to one free port.
private ushort bindPair(Endpoint v6, Endpoint v4) {
    foreach (attempt; 0 .. 20) {
        auto l6 = listenOn(v6, 0);
        const port = l6.bindAddress.port;
        try {
            v4.listener = listenOn(v4, port);
        } catch (Exception) {
            l6.stopListening();
            continue;
        }
        v6.listener = l6;
        return port;
    }
    throw new Exception("could not bind ::1 and 127.0.0.1 to one port");
}

private void stopPair(Endpoint v6, Endpoint v4) {
    if (v6.listener) v6.listener.stopListening();
    if (v4.listener) v4.listener.stopListening();
}

// ── Assertions ──────────────────────────────────────────────────────────────

private string gCase;

private void check(bool ok, string what) {
    if (ok) return;
    gFailures ~= gCase ~ ": " ~ what;
    stderr.writeln("  FAIL ", what);
}

private DialRequest request(string host, ushort port, string tls, long tlsTimeoutMs = 5_000,
                            string bindIp6 = "") {
    DialRequest r;
    r.tag.name = "dial-fallback-harness";
    r.host = host;
    r.sni = host;
    r.port = port;
    r.tls = tls;
    r.bindIp6 = bindIp6;
    r.connectTimeoutMs = 3_000;
    r.tlsTimeoutMs = tlsTimeoutMs;
    r.starttlsTimeoutMs = 5_000;
    return r;
}

private void seedBothFamilies(string host) {
    seedResolvedAddresses(host, [ResolvedAddr("::1", AddressFamily.INET6),
                                 ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
}

private size_t phases(const EventLine[] events, string phase) {
    return events.count!(e => e.phase == phase);
}

private bool anyEvent(const EventLine[] events, string phase, string needle) {
    foreach (e; events) if (e.phase == phase && e.text.canFind(needle)) return true;
    return false;
}

private void dumpEvents(const EventLine[] events) {
    foreach (e; events)
        stderr.writeln("    event ", e.phase, " ", e.text, e.peerIp.length ? " peer=" ~ e.peerIp : "");
}

/// One application round trip over the dialed TLS stream.
private void roundTrip(ref DialOutcome o, Endpoint expected) {
    if (o.tls is null) { check(false, "no TLS stream for the application round trip"); return; }
    o.tls.write("PING :roundtrip-" ~ expected.ip ~ "\r\n");
    o.tls.flush();
    const reply = cast(string) readLine(o.tls).idup;
    check(reply == ":" ~ expected.ip ~ " PONG PING :roundtrip-" ~ expected.ip,
        "application round trip through " ~ expected.ip ~ ", got `" ~ reply ~ "`");
}

private void closeOutcome(ref DialOutcome o) {
    try { if (o.tls !is null) o.tls.finalize(); } catch (Exception) {}
    try { o.conn.close(); } catch (Exception) {}
}

private void begin(string name) {
    gCase = name;
    gCases++;
    stderr.writeln("case ", name);
}

// ── Cases ───────────────────────────────────────────────────────────────────

/// The positive fixture is genuinely trusted: CA-validated for HOST.
private void caseTrustedFixture() {
    begin("fixture: CA-validated TLS for " ~ HOST);
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    auto ctx = createTLSContext(TLSContextKind.client); // trustedCert + host check
    ctx.useTrustedCertificateFile(gCaFile);
    auto conn = connectTCP("127.0.0.1", port);
    TLSStream tls;
    try tls = createTLSStreamWithTimeout(conn, ctx, HOST, 5.seconds);
    catch (Exception e) { check(false, "trusted handshake failed: " ~ e.msg); conn.close(); return; }
    tls.write("PING :roundtrip-127.0.0.1\r\n");
    tls.flush();
    check(cast(string) readLine(tls).idup == ":127.0.0.1 PONG PING :roundtrip-127.0.0.1", "trusted round trip");
    check(v4.sni == [HOST], "server saw SNI " ~ v4.sni.to!string);
    tls.finalize();
    conn.close();
}

/// Every success/failure goes through production dialUpstream/negotiate.
private void caseCertificatePolicy(bool selfSigned, string mode, bool pinned, bool matching,
        bool wrongHost = false, bool ipTarget = false) {
    begin("verified " ~ mode ~ (selfSigned ? " self-signed" : " CA")
        ~ (pinned ? (matching ? " matching pin" : " mismatched pin") : " PKI")
        ~ (wrongHost ? " wrong target with correct SNI" : ""));
    auto v6 = new Endpoint("::1", mode == "starttls" ? Upstream.starttlsTls : Upstream.tls);
    auto v4 = new Endpoint("127.0.0.1", v6.behavior);
    if (selfSigned) { v6.certCtx = gSelfCertCtx; v4.certCtx = gSelfCertCtx; }
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    const host = ipTarget ? "127.0.0.1" : wrongHost ? BLOCKED_HOST : HOST;
    const priorAllowHosts = environment.get("IRCFIBER_DIAL_PRIVATE_HOSTS", "");
    environment["IRCFIBER_DIAL_PRIVATE_HOSTS"] = HOST ~ "," ~ host;
    scope (exit) environment["IRCFIBER_DIAL_PRIVATE_HOSTS"] = priorAllowHosts;
    seedResolvedAddresses(host, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    auto req = request(host, port, mode);
    req.sni = HOST; // PKI identity MUST still be checked against req.host.
    req.verifyServerCertificates = true;
    if (pinned) req.trustedServerFingerprints = [matching
        ? (selfSigned ? gSelfFingerprint : gCaFingerprint)
        : "0000000000000000000000000000000000000000000000000000000000000000"];
    const succeeds = pinned ? matching : !selfSigned && !wrongHost;
    DialOutcome o;
    DialFailed failure;
    try o = dialUpstream(req, null);
    catch (DialFailed e) { failure = e; }
    scope (exit) closeOutcome(o);
    if (succeeds) {
        check(failure is null, failure is null ? "accepted" : failure.msg);
        check(o.tlsVerified && o.tls !is null, "actual socket carries positive verification proof");
        if (o.tls !is null) roundTrip(o, v4);
    } else {
        check(failure !is null && failure.phase == "tls", "certificate policy fails in TLS phase");
        check(failure is null || !failure.terminalDnsTcp, "TLS rejection is not terminal DNS/TCP proof");
        sleep(50.msecs);
        check(v4.received.length == 0, "rejected peer received ZERO IRC application bytes");
        check(v4.accepts == 1 && v6.accepts == 0, "no plaintext retry after TLS rejection");
        check(!o.tlsVerified, "rejection never attests verification");
    }
}

private void caseCertificateRequestValidation() {
    begin("strict TLS policy JSON and in-process validation before TCP");
    auto req = request(HOST, 6697, "implicit");
    auto payload = req.toJson();
    auto legacy = DialRequest.fromJson(payload);
    check(!legacy.verifyServerCertificates && !legacy.trustedServerFingerprints.length,
        "absent fields retain legacy policy");
    void rejected(Json value, string label) {
        bool failed;
        try { auto unused = DialRequest.fromJson(value); } catch (Exception) { failed = true; }
        check(failed, label);
    }
    foreach (bad; [Json(null), Json("true"), Json(1), Json.emptyArray]) {
        auto p = req.toJson();
        p["verifyServerCertificates"] = bad;
        rejected(p, "wrong verification flag type");
    }
    foreach (bad; [Json(null), Json("abcd"), Json(1), Json(true)]) {
        auto p = req.toJson();
        p["verifyServerCertificates"] = true;
        p["trustedServerFingerprints"] = bad;
        rejected(p, "wrong fingerprint collection type");
    }
    foreach (bad; [Json(1), Json(null), Json("AB"), Json(gSelfFingerprint.toLower ~ "0"),
            Json("A000000000000000000000000000000000000000000000000000000000000000"),
            Json(gSelfFingerprint.toLower[0 .. 63]), Json(gSelfFingerprint ~ ":")]) {
        auto p = req.toJson();
        p["verifyServerCertificates"] = true;
        p["trustedServerFingerprints"] = Json([bad]);
        rejected(p, "noncanonical fingerprint");
    }
    auto pinsOff = req.toJson();
    pinsOff["trustedServerFingerprints"] = Json([Json(gSelfFingerprint)]);
    rejected(pinsOff, "pins without enabled verification");
    foreach (field; ["verifyServerCertificates", "trustedServerFingerprints"]) {
        auto plain = request(HOST, 6667, "none").toJson();
        plain[field] = field == "verifyServerCertificates" ? Json(false) : Json.emptyArray;
        rejected(plain, "plaintext forbids even empty policy field");
    }
    req.trustedServerFingerprints = [gSelfFingerprint];
    bool failed;
    try { auto unused = dialUpstream(req, null); } catch (DialFailed e) { failed = e.phase == "bad_request"; }
    check(failed, "in-process pins with verification off fail before dialing");
    req.verifyServerCertificates = true;
    req.trustedServerFingerprints = ["bad"];
    failed = false;
    try { auto unused = dialUpstream(req, null); } catch (DialFailed e) { failed = e.phase == "bad_request"; }
    check(failed, "in-process malformed pin fails before dialing");
    req.trustedServerFingerprints = [gSelfFingerprint];
    req.tls = "none";
    failed = false;
    try { auto unused = dialUpstream(req, null); } catch (DialFailed e) { failed = e.phase == "bad_request"; }
    check(failed, "in-process plaintext policy fails before dialing");
}

/// Real HELLO/DIAL/CONNECTED plus an encrypted upstream round trip. The shared
/// client accepts this only with affirmative instance-bound verification.
private void caseHolderCertificateAttestation(string dir) {
    begin("real holder HELLO and instance-bound verified CONNECTED");
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    v6.certCtx = gSelfCertCtx;
    v4.certCtx = gSelfCertCtx;
    v4.holdAfterReply = true;
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedResolvedAddresses(HOST, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    HolderConfig cfg;
    cfg.serverId = "tls-policy-harness";
    cfg.token = "fixture-only-token";
    cfg.addrText = "unix://" ~ buildPath(dir, "tls-holder.sock");
    cfg.addr = parseHolderAddr(cfg.addrText);
    cfg.detachBufferBytes = DETACH_BUFFER_BYTES;
    auto server = new HolderServer(cfg);
    server.start();
    scope (exit) { server.quitAll(); server.stop(); }
    auto client = new HolderClient(cfg.serverId, cfg.addrText, cfg.token);
    client.connectControl();
    ClientDialRequest req;
    req.host = HOST;
    req.port = port;
    req.tls = "implicit";
    req.sni = HOST;
    req.verifyServerCertificates = true;
    req.trustedServerFingerprints = [gSelfFingerprint];
    auto result = client.dial(req, null);
    scope (exit) result.stream.close();
    check(result.tlsOk && result.id.length && result.instance == server.statusJson()["instance"].get!string,
        "verified CONNECTED is bound to the real holder and connection");
    send(result.stream, "PING :verified-holder\r\n");
    check(cast(string) readLine(result.stream).idup == ":127.0.0.1 PONG PING :verified-holder",
        "credentials-capable relay is exposed only after leaf enforcement");
}

/// 64 fresh hex chars for harness keyring keys and IPC tokens.
private string hex64() {
    char[64] output;
    foreach (i; 0 .. 32) {
        const b = uniform(0, 256);
        output[2 * i] = "0123456789abcdef"[b >> 4];
        output[2 * i + 1] = "0123456789abcdef"[b & 15];
    }
    return output.idup;
}

/// Mints a holder-local client identity for `harness-owner` /
/// `harness-network` and returns its sealed envelope. Needs the harness
/// keyring (`IRCFIBER_HOLDER_CERT_KEYRING`) configured by `main`.
private string issueHarnessIdentity(out string generation) {
    generation = randomUUID().toString();
    return issueCertificate("harness-owner", "harness-network", generation).envelope;
}

private TLSContext mtlsServerCtx(string dir, bool selfSigned = false) {
    auto ctx = createTLSContext(TLSContextKind.server);
    ctx.useCertificateChainFile(buildPath(dir, selfSigned ? "self.crt" : "srv.crt"));
    ctx.usePrivateKeyFile(buildPath(dir, selfSigned ? "self.key" : "srv.key"));
    return ctx;
}

/// mTLS positive on one family: the holder presents the owner-authorized
/// generation over verified TLS (implicit and STARTTLS); the server
/// requires a client certificate, observes it, and the app round-trips.
private void caseClientIdentityRoundTrip(string dir, bool starttls, bool overV6, bool pinned = false) {
    begin("mTLS " ~ (starttls ? "STARTTLS" : "implicit") ~ (pinned ? " pinned" : " PKI")
        ~ " identity over " ~ (overV6 ? "::1" : "127.0.0.1"));
    const behavior = starttls ? Upstream.starttlsTls : Upstream.tls;
    auto v6 = new Endpoint("::1", behavior), v4 = new Endpoint("127.0.0.1", behavior);
    v6.certCtx = v4.certCtx = mtlsServerCtx(dir, pinned);
    v6.requestClientCert = v4.requestClientCert = true;
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    if (overV6) seedBothFamilies(HOST);
    else seedResolvedAddresses(HOST, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    string generation;
    string envelope;
    try envelope = issueHarnessIdentity(generation);
    catch (Exception e) { check(false, "harness issuance failed: " ~ e.msg); return; }
    auto req = request(HOST, port, starttls ? "starttls" : "implicit", 5_000, overV6 ? "::1" : "");
    if (overV6) req.addressFamily = "ipv6";
    req.verifyServerCertificates = true;
    if (pinned) req.trustedServerFingerprints = [gSelfFingerprint];
    req.tag.userId = "harness-owner";
    req.tag.networkId = "harness-network";
    req.tag.certificateGeneration = generation;
    req.certificateEnvelope = envelope;
    DialOutcome o;
    try o = dialUpstream(req, null);
    catch (DialFailed e) { check(false, "mTLS dial failed [" ~ e.phase ~ "] " ~ e.msg); return; }
    scope (exit) closeOutcome(o);
    check(o.tls !is null && o.tlsVerified, "verified stream carries the identity dial");
    roundTrip(o, overV6 ? v6 : v4);
    sleep(100.msecs);
    check((overV6 ? v6 : v4).clientCertSeen, "server observed the presented client certificate");
}

/// Rejection happens during the handshake: a bad pin or a wrong target
/// aborts before the client Certificate message, so a server that
/// requires a client certificate never sees one and no app bytes flow.
private void caseClientIdentityRejectedBeforePresentation(string dir, bool badPin, bool starttls) {
    begin("mTLS " ~ (starttls ? "STARTTLS" : "implicit")
        ~ (badPin ? " mismatched pin" : " wrong target") ~ ": no presentation");
    const behavior = starttls ? Upstream.starttlsTls : Upstream.tls;
    auto v6 = new Endpoint("::1", behavior), v4 = new Endpoint("127.0.0.1", behavior);
    v6.certCtx = v4.certCtx = mtlsServerCtx(dir);
    v6.requestClientCert = v4.requestClientCert = true;
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    const host = badPin ? HOST : BLOCKED_HOST;
    const priorAllowHosts = environment.get("IRCFIBER_DIAL_PRIVATE_HOSTS", "");
    environment["IRCFIBER_DIAL_PRIVATE_HOSTS"] = HOST ~ "," ~ host;
    scope (exit) environment["IRCFIBER_DIAL_PRIVATE_HOSTS"] = priorAllowHosts;
    seedResolvedAddresses(host, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    string generation;
    string envelope;
    try envelope = issueHarnessIdentity(generation);
    catch (Exception e) { check(false, "harness issuance failed: " ~ e.msg); return; }
    auto req = request(host, port, starttls ? "starttls" : "implicit");
    req.sni = HOST; // PKI identity MUST still be checked against req.host.
    req.verifyServerCertificates = true;
    if (badPin)
        req.trustedServerFingerprints = ["0000000000000000000000000000000000000000000000000000000000000000"];
    req.tag.userId = "harness-owner";
    req.tag.networkId = "harness-network";
    req.tag.certificateGeneration = generation;
    req.certificateEnvelope = envelope;
    DialFailed failure;
    try {
        auto o = dialUpstream(req, null);
        check(false, "identity dial with a rejected server must not connect");
        closeOutcome(o);
    } catch (DialFailed e) failure = e;
    check(failure !is null && failure.phase == "tls", "server rejection fails in the TLS phase");
    sleep(300.msecs);
    check(!v4.clientCertSeen && !v6.clientCertSeen, "requiring server saw ZERO client certificate bytes");
    check(v4.received.length == 0, "rejected peer received ZERO IRC application bytes");
}

/// Exercises the authenticated issuance IPC plus the paired-identity DIAL
/// boundary against a real holder: unix + token only, wrong token and
/// unpaired/plaintext identity rejected, generation echoed in entries.
private void caseCertificateIpcBoundary(string dir) {
    begin("authenticated issuance IPC and generation-bound DIAL");
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedResolvedAddresses(HOST, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    HolderConfig cfg;
    cfg.serverId = "cert-ipc-harness";
    cfg.token = "fixture-only-token";
    cfg.addrText = "unix://" ~ buildPath(dir, "cert-holder.sock");
    cfg.addr = parseHolderAddr(cfg.addrText);
    cfg.certIpcToken = certIpcTokenFromEnv();
    cfg.detachBufferBytes = DETACH_BUFFER_BYTES;
    v4.holdAfterReply = true;
    v4.certCtx = mtlsServerCtx(dir);
    v4.requestClientCert = true;
    auto server = new HolderServer(cfg);
    server.start();
    scope (exit) { server.quitAll(); server.stop(); }
    check(server.statusJson()["certIdentityVersion"] == Json(1), "STATUS advertises certIdentityVersion 1");
    check(server.statusJson()["capabilities"].get!(Json[]).canFind(Json("cert-identity-v1")),
        "STATUS advertises the cert-identity-v1 capability");

    string exchange(Json payload, string verb) {
        auto c = connectHolderAddr(cfg.addr.toNetworkAddress(true), 3.seconds);
        scope (exit) c.close();
        send(c, verb ~ " " ~ payload.toString() ~ "\n");
        if (c.waitForDataEx(3.seconds) != WaitForDataStatus.dataAvailable)
            throw new Exception("issuance IPC response timed out");
        return cast(string) readLine(c, 1024 * 1024, "\n").idup;
    }
    void rejected(string line, string label, string code) {
        check(line.length > 4 && line[0 .. 4] == "ERR ", label ~ ": expected ERR, got " ~ line);
        if (line.length > 4 && line[0 .. 4] == "ERR ")
            check(parseJsonString(line[4 .. $])["code"].get!string == code, label ~ ": rejection code");
    }
    string generation = randomUUID().toString();
    // Fresh object per exchange: vibe Json copies alias the same backing.
    Json issuePayload(string token, string owner, string envelope = null) {
        auto p = Json.emptyObject;
        if (token.length) p["token"] = token;
        p["owner"] = owner;
        p["network"] = "harness-network";
        p["generation"] = generation;
        if (envelope !is null) p["envelope"] = envelope;
        return p;
    }
    rejected(exchange(issuePayload("wrong-token", "harness-owner"), "CERT_ISSUE"),
        "wrong issuance token", "auth");
    rejected(exchange(issuePayload("", "harness-owner"), "CERT_ISSUE"),
        "missing issuance token", "auth");
    rejected(exchange(issuePayload(cfg.certIpcToken, "has\ttab"), "CERT_ISSUE"),
        "control bytes in owner", "bad_request");
    auto issueLine = exchange(issuePayload(cfg.certIpcToken, "harness-owner"), "CERT_ISSUE");
    check(issueLine.length > 3 && issueLine[0 .. 3] == "OK ", "issuance succeeds");
    auto issued = parseJsonString(issueLine[3 .. $]);
    check(issued["generation"].get!string == generation, "generation echoed");
    check(issued["fingerprint"].get!string.length == 64, "public fingerprint shape");
    check(issued["expiresMs"].get!long > 0 && issued["envelope"].get!string.length > 0, "expiry and envelope");
    check(issueLine.indexOf(cfg.certIpcToken) < 0, "token never echoed");
    auto rewrapLine = exchange(
        issuePayload(cfg.certIpcToken, "harness-owner", issued["envelope"].get!string), "CERT_REWRAP");
    check(rewrapLine.length > 3 && rewrapLine[0 .. 3] == "OK ", "rewrap succeeds");
    auto rewrapped = parseJsonString(rewrapLine[3 .. $]);
    check(rewrapped["fingerprint"].get!string == issued["fingerprint"].get!string
        && rewrapped["expiresMs"].get!long == issued["expiresMs"].get!long
        && rewrapped["generation"].get!string == generation, "rewrap keeps public metadata");
    check(rewrapped["envelope"].get!string.length > 0, "rewrap returns an envelope");
    rejected(exchange(issuePayload(cfg.certIpcToken, "harness-owner", "not-valid!!"), "CERT_REWRAP"),
        "malformed rewrap envelope", "bad_request");

    // Unpaired identity never reaches TCP: generation without envelope,
    // envelope without generation, and identity on plaintext TLS. All
    // three payloads are built by hand: serializing an unpaired request
    // already throws on the engine side.
    Json dialPayload(string tls, bool withGeneration, bool withEnvelope) {
        auto payload = Json.emptyObject;
        payload["token"] = cfg.token;
        auto tag = Json.emptyObject;
        tag["networkId"] = "n";
        tag["userId"] = "u";
        if (withGeneration) tag["certificateGeneration"] = generation;
        payload["tag"] = tag;
        payload["host"] = HOST;
        payload["port"] = port;
        payload["tls"] = tls;
        if (withEnvelope) payload["certificateEnvelope"] = issued["envelope"].get!string;
        return payload;
    }
    rejected(exchange(dialPayload("implicit", true, false), "DIAL"),
        "generation without envelope", "bad_request");
    rejected(exchange(dialPayload("implicit", false, true), "DIAL"),
        "envelope without generation", "bad_request");
    rejected(exchange(dialPayload("none", true, true), "DIAL"),
        "identity on plaintext", "bad_request");
    auto unauthorized = dialPayload("implicit", true, true);
    unauthorized["verifyServerCertificates"] = true;
    unauthorized["sni"] = HOST;
    rejected(exchange(unauthorized, "DIAL"), "legacy verb cannot present an identity", "bad_request");
    rejected(exchange(unauthorized, "CERT_DIAL"), "certified DIAL requires separate authorization", "auth");
    unauthorized["certToken"] = cfg.certIpcToken;
    unauthorized["certInstance"] = "retired";
    rejected(exchange(unauthorized, "CERT_DIAL"), "request belongs to an older holder", "auth");
    sleep(300.msecs);
    check(v6.accepts == 0 && v4.accepts == 0, "all rejected DIALs opened ZERO upstream sockets");

    // End to end through the shared client: paired identity dials, the
    // entry echoes the generation, and issuance over the client works.
    auto client = new HolderClient(cfg.serverId, cfg.addrText, cfg.token);
    client.connectControl();
    check(client.certificateCapable(), "client observes certIdentityVersion 1");
    check(client.status().certIdentityVersion == 1, "STATUS round-trips the version");
    auto viaClient = client.issueCertificate("harness-owner", "harness-network", generation);
    check(viaClient["generation"].get!string == generation, "client issuance echo");
    ClientDialRequest req;
    req.host = HOST;
    req.port = port;
    req.tls = "implicit";
    req.sni = HOST;
    req.verifyServerCertificates = true;
    req.tag.networkId = "harness-network";
    req.tag.userId = "harness-owner";
    req.tag.name = "mtls-ipc";
    req.tag.certificateGeneration = generation;
    req.certificateEnvelope = viaClient["envelope"].get!string;
    auto result = client.dial(req, null);
    scope (exit) result.stream.close();
    check(result.id.length > 0 && result.tlsOk, "paired identity CONNECTED through IPC");
    check(client.infoIdentity(result.id).tag.certificateGeneration == generation,
        "INFO entry echoes the presented generation");
    send(result.stream, "PING :cert-ipc\r\n");
    check(cast(string) readLine(result.stream).idup == ":127.0.0.1 PONG PING :cert-ipc",
        "identity stream carries the application round trip");

    // A caller with the wrong token file fails closed without a credential.
    const badTokenPath = buildPath(dir, "cert-ipc-bad.token");
    write(badTokenPath, hex64());
    const priorTokenFile = environment.get("IRCFIBER_HOLDER_CERT_IPC_TOKEN_FILE", "");
    environment["IRCFIBER_HOLDER_CERT_IPC_TOKEN_FILE"] = badTokenPath;
    scope (exit) environment["IRCFIBER_HOLDER_CERT_IPC_TOKEN_FILE"] = priorTokenFile;
    bool authFailed;
    try {
        client.issueCertificate("harness-owner", "harness-network", randomUUID().toString());
    } catch (Exception e) {
        import ircfiber.holder_client : HolderErrorException;
        if (auto he = cast(HolderErrorException) e) authFailed = he.code == "auth";
    }
    check(authFailed, "wrong issuance token fails closed with auth");
}

/// A paired identity DIAL against a holder without keyring material fails
/// in phase tls before any socket: no downgrade to an unattested stream.
private void caseIdentityNeedsCapableHolder(string dir) {
    begin("identity DIAL without holder keyring fails before any socket");
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedResolvedAddresses(HOST, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    const priorKeyring = environment.get("IRCFIBER_HOLDER_CERT_KEYRING", "");
    environment.remove("IRCFIBER_HOLDER_CERT_KEYRING");
    scope (exit) if (priorKeyring.length) environment["IRCFIBER_HOLDER_CERT_KEYRING"] = priorKeyring;
    HolderConfig cfg;
    cfg.serverId = "no-keyring-harness";
    cfg.token = "fixture-only-token";
    cfg.addrText = "unix://" ~ buildPath(dir, "nokey-holder.sock");
    cfg.certIpcToken = certIpcTokenFromEnv();
    cfg.addr = parseHolderAddr(cfg.addrText);
    cfg.detachBufferBytes = 64 * 1024;
    auto server = new HolderServer(cfg);
    server.start();
    scope (exit) { server.quitAll(); server.stop(); }
    check(server.statusJson()["certIdentityVersion"].type == Json.Type.undefined, "no keyring means no version");
    auto c = connectHolderAddr(cfg.addr.toNetworkAddress(true), 3.seconds);
    scope (exit) c.close();
    auto payload = Json.emptyObject;
    payload["token"] = cfg.token;
    auto tag = Json.emptyObject;
    tag["networkId"] = "n";
    tag["userId"] = "u";
    tag["certificateGeneration"] = "11111111-2222-4333-8444-555555555555";
    payload["tag"] = tag;
    payload["host"] = HOST;
    payload["port"] = port;
    payload["tls"] = "implicit";
    payload["sni"] = HOST;
    payload["verifyServerCertificates"] = true;
    payload["certificateEnvelope"] = "aGk=";
    payload["certToken"] = cfg.certIpcToken;
    payload["certInstance"] = server.statusJson()["instance"];
    send(c, "CERT_DIAL " ~ payload.toString() ~ "\n");
    string line;
    foreach (_; 0 .. 10) {
        if (c.waitForDataEx(3.seconds) != WaitForDataStatus.dataAvailable) break;
        line = cast(string) readLine(c, 1024 * 1024, "\n").idup;
        if (line.length >= 6 && line[0 .. 6] == "EVENT ") continue;
        break;
    }
    check(line.length > 7 && line[0 .. 7] == "FAILED ", "incapable holder FAILED, got " ~ line);
    if (line.length > 7 && line[0 .. 7] == "FAILED ")
        check(parseJsonString(line[7 .. $])["phase"].get!string == "tls", "identity failure is phase tls");
    sleep(300.msecs);
    check(v6.accepts == 0 && v4.accepts == 0, "incapable holder opened ZERO upstream sockets");
}

/// The reported production shape: the TCP winner drops the handshake, the
/// other family completes it. IPv6 attempts bind the IPv6 source only.
private void caseFirstClosesSecondCompletes() {
    begin("implicit TLS: ::1 closes before TLS, 127.0.0.1 completes");
    const failuresBefore = gFailures.length;
    auto v6 = new Endpoint("::1", Upstream.closesBeforeTls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(HOST);
    EventLine[] events;
    auto req = request(HOST, port, "implicit", 5_000, "::1");
    DialOutcome o;
    try o = dialUpstream(req, (EventLine e) { events ~= e; });
    catch (DialFailed e) { check(false, "dial failed [" ~ e.phase ~ "] " ~ e.msg); dumpEvents(events); return; }
    scope (exit) closeOutcome(o);
    check(o.tls !is null, "TLS stream negotiated");
    check(o.peerIp == "127.0.0.1", "connected peer is 127.0.0.1, got " ~ o.peerIp);
    check(o.tlsInfo.ok && o.tlsInfo.info.certCn == HOST, "peer certificate CN " ~ o.tlsInfo.info.certCn);
    check(v4.sni == [HOST], "original hostname sent as SNI: " ~ v4.sni.to!string);
    check(v6.accepts == 1 && v4.accepts == 1, "each address tried once: ::1="
        ~ v6.accepts.to!string ~ " 127.0.0.1=" ~ v4.accepts.to!string);
    check(phases(events, "tcp_open") == 2, "two tcp_open events");
    check(anyEvent(events, "attempt", "::1:" ~ port.to!string ~ " via ipv6:::1 bind=::1"), "IPv6 attempt bound to ::1");
    check(!anyEvent(events, "attempt", "127.0.0.1:" ~ port.to!string ~ " via ipv6:::1 bind="), "IPv4 attempt not bound");
    check(anyEvent(events, "attempt_fail", "::1 via ipv6:::1: TLS failed: "), "::1 TLS failure reported");
    check(anyEvent(events, "attempt_fail", "trying the next address"), "fallback announced");
    roundTrip(o, v4);
    if (gFailures.length > failuresBefore) dumpEvents(events);
}

/// A silent first address costs exactly the TLS timeout, without
/// stalling the event loop, and its socket is closed before moving on.
private void caseSilentTimeoutThenSecond() {
    begin("implicit TLS: ::1 silent (bounded timeout, scheduler progresses), 127.0.0.1 completes");
    auto v6 = new Endpoint("::1", Upstream.silent), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(HOST);
    int ticks;
    bool ticking = true;
    runTask(() nothrow {
        while (ticking) {
            try sleep(50.msecs); catch (Exception) { return; }
            ticks++;
        }
    });
    scope (exit) ticking = false;
    EventLine[] events;
    auto req = request(HOST, port, "implicit", 1_500);
    const start = MonoTime.currTime;
    DialOutcome o;
    try o = dialUpstream(req, (EventLine e) { events ~= e; });
    catch (DialFailed e) { check(false, "dial failed [" ~ e.phase ~ "] " ~ e.msg); dumpEvents(events); return; }
    scope (exit) closeOutcome(o);
    const tookMs = (MonoTime.currTime - start).total!"msecs";
    check(o.tls !is null && o.peerIp == "127.0.0.1", "TLS via 127.0.0.1, got " ~ o.peerIp);
    check(tookMs >= 1_400 && tookMs < 6_000, "bounded by the TLS timeout: " ~ tookMs.to!string ~ " ms");
    check(ticks >= 15, "scheduler kept running during the handshake wait: " ~ ticks.to!string ~ " ticks");
    check(anyEvent(events, "attempt_fail", "TLS handshake timed out"), "timeout reported for ::1");
    sleep(300.msecs);
    check(v6.clientClosed, "timed-out ::1 socket closed by the client");
    check(v6.accepts == 1 && v4.accepts == 1, "each address tried once");
    roundTrip(o, v4);
}

/// Every address fails TLS: FAILED phase tls with the first reason, both
/// sockets closed, and the plaintext answer is never returned as a session.
private void caseAllFail() {
    begin("implicit TLS: every address fails — closes cleanly, never plaintext");
    auto v6 = new Endpoint("::1", Upstream.silent), v4 = new Endpoint("127.0.0.1", Upstream.plaintext);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(HOST);
    EventLine[] events;
    auto req = request(HOST, port, "implicit", 1_000);
    DialFailed failed;
    try {
        auto o = dialUpstream(req, (EventLine e) { events ~= e; });
        check(false, "dial must not succeed; returned peer " ~ o.peerIp ~ (o.tls is null ? " WITHOUT TLS" : ""));
        closeOutcome(o);
    } catch (DialFailed e) failed = e;
    if (failed !is null) {
        check(failed.phase == "tls", "phase tls, got " ~ failed.phase);
        check(!failed.terminalDnsTcp, "TLS failure is never terminal DNS/TCP proof");
        check(failed.msg.canFind("TLS handshake timed out"), "first failure kept verbatim: " ~ failed.msg);
        check(failed.msg.canFind("(2 addresses failed TLS)"), "attempt count in reason: " ~ failed.msg);
    }
    sleep(300.msecs);
    check(v6.clientClosed && v4.clientClosed, "both failed sockets closed by the client: ::1="
        ~ v6.clientClosed.to!string ~ " 127.0.0.1=" ~ v4.clientClosed.to!string);
    check(v6.accepts == 1 && v4.accepts == 1, "each address tried once");
    check(phases(events, "tcp_open") == 2, "two tcp_open events");
}

/// Plain TCP keeps first-connect semantics: no protocol step, no fallback.
private void casePlainTcpUnchanged() {
    begin("plain TCP: first connected address wins, nothing else dialed");
    auto v6 = new Endpoint("::1", Upstream.silent), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(HOST);
    EventLine[] events;
    auto req = request(HOST, port, "none");
    DialOutcome o;
    try o = dialUpstream(req, (EventLine e) { events ~= e; });
    catch (DialFailed e) { check(false, "dial failed [" ~ e.phase ~ "] " ~ e.msg); return; }
    check(o.tls is null && o.peerIp == "::1", "plain TCP to ::1, got " ~ o.peerIp);
    check(phases(events, "tcp_open") == 1 && phases(events, "tls") == 0, "one tcp_open, no tls event");
    sleep(300.msecs);
    check(v4.accepts == 0, "127.0.0.1 never dialed");
    closeOutcome(o);
}

/// STARTTLS: the failed address's pre-TLS lines are not relayed.
private void caseStarttlsFallback() {
    begin("STARTTLS: ::1 drops after 670, 127.0.0.1 completes; only its pre-TLS lines kept");
    auto v6 = new Endpoint("::1", Upstream.starttlsThenCloses),
         v4 = new Endpoint("127.0.0.1", Upstream.starttlsTls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(HOST);
    EventLine[] events;
    auto req = request(HOST, port, "starttls");
    DialOutcome o;
    try o = dialUpstream(req, (EventLine e) { events ~= e; });
    catch (DialFailed e) { check(false, "dial failed [" ~ e.phase ~ "] " ~ e.msg); dumpEvents(events); return; }
    scope (exit) closeOutcome(o);
    check(o.tls !is null && o.peerIp == "127.0.0.1", "STARTTLS via 127.0.0.1, got " ~ o.peerIp);
    check(cast(string) o.preTlsLines == ":127.0.0.1 NOTICE * :*** pre-TLS from 127.0.0.1\r\n",
        "pre-TLS lines are the winner's only: `" ~ cast(string) o.preTlsLines ~ "`");
    check(phases(events, "starttls") == 2 && phases(events, "tcp_open") == 2, "starttls/tcp_open per address");
    check(v4.sni == [HOST], "original hostname sent as SNI after STARTTLS");
    roundTrip(o, v4);
}

/// The destination policy still runs before any connect.
private void caseDestinationPolicy() {
    begin("destination policy: non-allowlisted private resolution is refused before connecting");
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(BLOCKED_HOST);
    auto req = request(BLOCKED_HOST, port, "implicit");
    try {
        auto o = dialUpstream(req, null);
        check(false, "dial to a private address must be refused");
        closeOutcome(o);
    } catch (DialFailed e) {
        check(e.phase == "blocked", "phase blocked, got " ~ e.phase);
    }
    check(v6.accepts == 0 && v4.accepts == 0, "no address dialed");
}

/// The same physical listeners used by the dual-stack cases must never see
/// an IPv4 accept from a native attempt, including protocol failures.
private void caseNativeFailure(Upstream behavior, string tls, long timeoutMs = 1_000) {
    begin("IPv6-only " ~ tls ~ " " ~ behavior.to!string ~ ": no IPv4 fallback");
    auto v6 = new Endpoint("::1", behavior), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(HOST);
    auto req = request(HOST, port, tls, timeoutMs, "::1");
    req.addressFamily = "ipv6";
    req.starttlsTimeoutMs = timeoutMs;
    int ticks;
    bool ticking = true;
    runTask(() nothrow {
        while (ticking) {
            try sleep(50.msecs); catch (Exception) { return; }
            ticks++;
        }
    });
    scope (exit) ticking = false;
    const start = MonoTime.currTime;
    DialFailed failed;
    try {
        auto o = dialUpstream(req, null);
        check(false, "native failure unexpectedly returned " ~ o.peerIp);
        closeOutcome(o);
    } catch (DialFailed e) failed = e;
    const expectedPhase = tls == "starttls" && behavior == Upstream.silent ? "starttls" : "tls";
    check(failed !is null && failed.phase == expectedPhase, "native protocol failure is terminal");
    check((MonoTime.currTime - start).total!"msecs" < 6_000, "native failure remains bounded");
    sleep(300.msecs);
    check(v6.accepts == 1, "one IPv6 socket was tried");
    check(v4.accepts == 0, "healthy IPv4 listener received ZERO accepts");
    if (behavior == Upstream.silent || behavior == Upstream.plaintext)
        check(v6.clientClosed, "failed IPv6 socket closed");
    if (behavior == Upstream.silent)
        check(ticks >= 15, "scheduler progresses during the native protocol deadline");
}

private void caseNativeTcpFailure() {
    begin("IPv6-only TCP refusal: healthy IPv4 listener is never tried");
    auto v6 = new Endpoint("::1", Upstream.silent), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    v6.listener.stopListening();
    v6.listener = TCPListener.init;
    seedBothFamilies(HOST);
    auto req = request(HOST, port, "implicit", 1_000, "::1");
    req.addressFamily = "ipv6";
    DialFailed failed;
    try {
        auto o = dialUpstream(req, null);
        check(false, "native TCP refusal unexpectedly returned " ~ o.peerIp);
        closeOutcome(o);
    } catch (DialFailed e) failed = e;
    check(failed !is null && failed.phase == "tcp", "native TCP refusal stays a failed dial");
    check(failed !is null && failed.terminalDnsTcp, "completed TCP refusal carries terminal proof");
    sleep(300.msecs);
    check(v4.accepts == 0, "TCP refusal produced ZERO IPv4 accepts");
}

private void caseNativeSuccess() {
    begin("IPv6-only TLS: original SNI, actual source, no IPv4 socket");
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(HOST);
    auto req = request(HOST, port, "implicit", 5_000, "::1");
    req.addressFamily = "ipv6";
    auto o = dialUpstream(req, null);
    scope (exit) closeOutcome(o);
    check(o.peerIp == "::1" && o.localIp == "::1", "observed native peer and bound source are IPv6");
    check(v6.sni == [HOST], "native TLS preserves the original SNI");
    roundTrip(o, v6);
    sleep(300.msecs);
    check(v6.accepts == 1 && v4.accepts == 0, "only the IPv6 listener accepted");
}

private void caseNativeAOnly() {
    begin("IPv6-only A-only DNS: no_ipv6_destination, zero TCP accepts");
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedResolvedAddresses(HOST, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    auto req = request(HOST, port, "implicit", 5_000, "::1");
    req.addressFamily = "ipv6";
    DialFailed failed;
    try {
        auto o = dialUpstream(req, null);
        check(false, "A-only destination unexpectedly connected");
        closeOutcome(o);
    } catch (DialFailed e) failed = e;
    check(failed !is null && failed.phase == "no_ipv6_destination", "A-only native dial has an explicit phase");
    sleep(300.msecs);
    check(v6.accepts == 0 && v4.accepts == 0, "A-only native dial opened zero sockets");
    // A public IPv4 literal is also removed, without ever contacting it.
    req.host = "192.0.2.1";
    failed = null;
    try {
        auto o = dialUpstream(req, null);
        check(false, "IPv4 literal unexpectedly connected");
        closeOutcome(o);
    } catch (DialFailed e) failed = e;
    check(failed !is null && (failed.phase == "no_ipv6_destination" || failed.phase == "blocked"),
        "IPv4 literal is refused before TCP (destination protection may reject documentation space)");
}

/// Exercises the actual authenticated IPC boundary, not only a helper.
/// No production loopback exception is added: successful loopback source
/// fixtures above call dialUpstream directly inside HolderDialHarness.
private void caseSourcePoolBoundary(string dir) {
    begin("authenticated IPC: strict family, native/proxy and source-pool boundaries");
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedBothFamilies(HOST);
    seedBothFamilies(BLOCKED_HOST);
    HolderConfig cfg;
    cfg.serverId = "dial-harness";
    cfg.token = "fixture-only-token";
    cfg.addrText = "unix://" ~ buildPath(dir, "holder.sock");
    cfg.addr = parseHolderAddr(cfg.addrText);
    cfg.closedRetainSecs = 60;
    cfg.detachMaxSecs = 60;
    cfg.detachBufferBytes = 64 * 1024;
    auto server = new HolderServer(cfg);
    server.start();
    scope (exit) { server.quitAll(); server.stop(); }
    check(server.statusJson()["dialFamilies"] == Json([Json("any"), Json("ipv6")]), "STATUS advertises both dial families");
    check(server.statusJson()["capabilities"].get!(Json[]).canFind(Json("tls_leaf_sha256_v1")),
        "STATUS advertises exact TLS leaf policy capability");

    string exchange(Json payload) {
        auto c = connectHolderAddr(cfg.addr.toNetworkAddress(true), 3.seconds);
        scope (exit) c.close();
        send(c, "DIAL " ~ payload.toString() ~ "\n");
        foreach (_; 0 .. 10) {
            if (c.waitForDataEx(3.seconds) != WaitForDataStatus.dataAvailable)
                throw new Exception("IPC DIAL response timed out");
            auto line = cast(string) readLine(c, 1024 * 1024, "\n").idup;
            if (line.length >= 6 && line[0 .. 6] == "EVENT ") continue;
            return line;
        }
        throw new Exception("too many IPC events");
    }
    void rejected(Json payload, string label, string code = "bad_request") {
        const line = exchange(payload);
        check(line.length > 4 && line[0 .. 4] == "ERR ", label ~ ": expected ERR, got " ~ line);
        if (line.length > 4 && line[0 .. 4] == "ERR ")
            check(parseJsonString(line[4 .. $])["code"].get!string == code, label ~ ": rejection code");
    }
    auto req = request(HOST, port, "implicit", 1_000, "::1");
    req.addressFamily = "ipv6";
    req.token = cfg.token;
    auto payload = req.toJson();
    rejected(payload, "unconfigured source pool");
    server.cfg.routedIpv6Prefix = "2001:db8:1234:5678::/64";
    rejected(payload, "loopback is not a production pool exception");
    payload["bindIp6"] = "2001:db8:1234:5679:a516:4466:5544:123";
    rejected(payload, "out-of-prefix native source");
    payload["addressFamily"] = "any";
    rejected(payload, "any mode cannot bypass source-pool ownership");
    payload["addressFamily"] = "unknown";
    rejected(payload, "unknown family");
    payload["addressFamily"] = Json(null);
    rejected(payload, "non-string family");
    payload["addressFamily"] = "ipv6";
    payload["bindIp6"] = "";
    rejected(payload, "native without source");
    payload["bindIp6"] = "2001:db8:1234:5678:a516:4466:5544:123";
    auto proxy = Json.emptyObject;
    proxy["host"] = "127.0.0.1";
    proxy["port"] = cast(int) port;
    proxy["provider"] = "mullvad";
    payload["proxy"] = proxy;
    rejected(payload, "native with proxy");
    payload["proxy"] = Json(null);
    payload["token"] = "wrong";
    rejected(payload, "authentication precedes dial validation", "auth");
    payload["token"] = cfg.token;
    payload["host"] = BLOCKED_HOST;
    auto response = exchange(payload);
    check(response.length > 7 && response[0 .. 7] == "FAILED ", "in-pool source passes IPC validation");
    if (response.length > 7 && response[0 .. 7] == "FAILED ")
        check(parseJsonString(response[7 .. $])["phase"].get!string == "blocked",
            "public destination guard still runs before native filtering");
    sleep(300.msecs);
    check(v6.accepts == 0 && v4.accepts == 0, "all boundary negatives opened ZERO upstream sockets");
}

/// A real IPC peer with the pre-capability STATUS shape. Its any-family DIAL
/// uses physical upstream sockets; the shared client's native guard must stop
/// before opening a DIAL channel to a holder that cannot constrain the family.
private void caseOldHolderCapability() {
    begin("old holder: native DIAL count zero, any still carries an upstream round trip");
    auto v6 = new Endpoint("::1", Upstream.tls), v4 = new Endpoint("127.0.0.1", Upstream.tls);
    const port = bindPair(v6, v4);
    scope (exit) stopPair(v6, v4);
    seedResolvedAddresses(HOST, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    int dialCommands, statusCommands;
    TCPConnection[] controls;
    string[] fixtureErrors;
    auto oldStatus = Json.emptyObject;
    oldStatus["proto"] = 1;
    oldStatus["serverId"] = "old-holder-fixture";
    oldStatus["holder"] = "pre-dialFamilies-fixture";
    // Deliberately no dialFamilies, just like a retained old holder.
    void serveOldHolder(TCPConnection c) {
        scope (exit) c.close();
        string verb;
        Json payload;
        parseFirstLine(cast(string) readLine(c, 1024 * 1024, "\n").idup, verb, payload);
        if (verb == "HELLO") {
            check(payload["serverId"].get!string == "old-holder-fixture", "old-holder HELLO identity");
            controls ~= c;
            send(c, "OK " ~ oldStatus.toString() ~ "\n");
            while (true) {
                string line;
                try line = cast(string) readLine(c, 1024 * 1024, "\n").idup;
                catch (Exception) { return; } // fixture teardown closes control
                parseFirstLine(line, verb, payload);
                if (verb != "STATUS") throw new Exception("unexpected old-holder control " ~ verb);
                statusCommands++;
                send(c, "OK " ~ oldStatus.toString() ~ "\n");
            }
        }
        if (verb != "DIAL") throw new Exception("unexpected old-holder first line " ~ verb);
        dialCommands++;
        // Old holders did not read addressFamily; simulate that wire behavior.
        payload["addressFamily"] = "any";
        auto req = DialRequest.fromJson(payload);
        auto o = dialUpstream(req, null);
        scope (exit) closeOutcome(o);
        auto connected = ConnectedLine("old-c-1", o.peerIp, o.localIp, o.peerPort, o.localPort, 1, o.tlsInfo);
        send(c, "CONNECTED " ~ connected.toJson().toString() ~ "\n");
        const line = cast(string) readLine(c).idup;
        o.tls.write(cast(const(ubyte)[]) (line ~ "\r\n"));
        o.tls.flush();
        send(c, cast(string) readLine(o.tls).idup ~ "\r\n");
    }
    auto listener = listenTCP(0, (TCPConnection c) @trusted nothrow {
        try serveOldHolder(c);
        catch (Exception e) {
            try fixtureErrors ~= e.msg; catch (Exception) {}
        }
    }, "127.0.0.1");
    void closeFixture() {
        listener.stopListening();
        foreach (c; controls) {
            try { c.close(); } catch (Exception) {}
        }
    }
    scope (exit) closeFixture();
    auto client = new HolderClient("old-holder-fixture",
        "tcp://127.0.0.1:" ~ listener.bindAddress.port.to!string, "fixture-only-token");
    client.connectControl();
    const status = client.status();
    check(status.supportsFamily("any") && !status.supportsFamily("ipv6"),
        "missing capability preserves any only");
    ClientDialRequest nativeReq;
    nativeReq.host = HOST;
    nativeReq.port = port;
    nativeReq.tls = "implicit";
    nativeReq.sni = HOST;
    nativeReq.addressFamily = "ipv6";
    nativeReq.bindIp6 = "2001:db8:1234:5678:a516:4466:5544:123";
    DialFailedException rejected;
    try {
        auto unexpected = client.dial(nativeReq, null);
        unexpected.stream.close();
        check(false, "shared client must refuse native transport through old holder");
    } catch (DialFailedException e) rejected = e;
    check(rejected !is null && rejected.phase == "holder", "native rejected at holder capability gate");
    check(rejected !is null && !rejected.terminalDnsTcp, "old holder cannot synthesize terminal proof");
    sleep(300.msecs);
    check(statusCommands >= 2, "native request performs a fresh STATUS capability check");
    check(dialCommands == 0, "old holder received ZERO native DIAL commands");
    check(v6.accepts == 0 && v4.accepts == 0, "capability failure opened ZERO upstream sockets");
    // A valid pin does not bypass an old holder's missing TLS capability.
    auto verifiedReq = nativeReq;
    verifiedReq.addressFamily = "any";
    verifiedReq.bindIp6 = "";
    verifiedReq.verifyServerCertificates = true;
    verifiedReq.trustedServerFingerprints = [gCaFingerprint];
    rejected = null;
    try {
        auto unexpected = client.dial(verifiedReq, null);
        unexpected.stream.close();
        check(false, "old holder accepted verification-required TLS");
    } catch (DialFailedException e) rejected = e;
    check(rejected !is null && rejected.phase == "tls" && !rejected.terminalDnsTcp,
        "old holder rejected at TLS capability gate without triggering backup selection");
    check(dialCommands == 0 && v4.accepts == 0 && v6.accepts == 0,
        "unsupported TLS capability opens ZERO DIAL/upstream sockets");

    // A generation-bound identity is fail-closed on an old holder: the
    // envelope never leaves the engine when the peer cannot present it.
    auto identityReq = nativeReq;
    identityReq.addressFamily = "any";
    identityReq.bindIp6 = "";
    identityReq.verifyServerCertificates = true;
    identityReq.tag.certificateGeneration = "11111111-2222-4333-8444-555555555555";
    identityReq.certificateEnvelope = "aGk=";
    rejected = null;
    try {
        auto unexpected = client.dial(identityReq, null);
        unexpected.stream.close();
        check(false, "old holder accepted a client identity");
    } catch (DialFailedException e) rejected = e;
    check(rejected !is null && rejected.phase == "tls" && !rejected.terminalDnsTcp,
        "identity refused before any DIAL on an old holder");
    check(dialCommands == 0 && v4.accepts == 0 && v6.accepts == 0,
        "identity refusal sent ZERO DIAL commands and ZERO upstream sockets");

    auto anyReq = nativeReq;
    anyReq.addressFamily = "any";
    anyReq.bindIp6 = "";
    auto result = client.dial(anyReq, null);
    scope (exit) result.stream.close();
    check(result.peerIp == "127.0.0.1", "old holder any request reaches physical IPv4 upstream");
    send(result.stream, "PING :old-holder-any\r\n");
    check(cast(string) readLine(result.stream).idup == ":127.0.0.1 PONG PING :old-holder-any",
        "any mode carries a real upstream application round trip");
    check(dialCommands == 1 && v4.accepts == 1 && v6.accepts == 0,
        "one permitted any DIAL and one physical IPv4 accept");
    check(v4.sni == [HOST], "old-holder any transport retains SNI");
    check(fixtureErrors.length == 0, "old-holder IPC fixture completed without errors");
}
private void caseResolverFailureNotProof() {
    begin("resolver errors/timeouts are not successful empty DNS proof");
    DnsLookupOutcome outcome;
    auto addresses = resolveAllAddresses("not a legal DNS name", 6667, outcome);
    check(outcome == DnsLookupOutcome.failed || outcome == DnsLookupOutcome.timedOut,
        "resolver failure is distinct from a successfully completed empty result");
    check(addresses.length == 1 && addresses[0].ip == "not a legal DNS name",
        "legacy unresolved-host fallback remains separate from proof");
}

/// An ircd bans with 465 + ERROR and closes in the same breath. The engine
/// can only show that text, and pick another exit, if it receives it.
private void caseLastWords(string dir) {
    enum BAN = ":s NOTICE * :*** Looking up your hostname...\r\n"
        ~ ":s 465 * :You are not welcome on this network. G-Lined: Proxy/Drone detected.\r\n"
        ~ "ERROR :Closing Link: [192.0.2.7] (Banned (G-Lined): Proxy/Drone detected.)\r\n";
    HolderConfig cfg;
    cfg.serverId = "last-words";
    cfg.addrText = "unix://" ~ buildPath(dir, "last-words.sock");
    cfg.addr = parseHolderAddr(cfg.addrText);
    cfg.closedRetainSecs = 60;
    cfg.detachMaxSecs = 60;
    cfg.detachBufferBytes = 4 * 1024 * 1024;
    auto server = new HolderServer(cfg);
    server.start();
    scope (exit) { server.quitAll(); server.stop(); }
    auto client = new HolderClient(cfg.serverId, cfg.addrText);
    client.connectControl();
    seedResolvedAddresses(HOST, [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);

    auto dialAndHangUp(bool tls, string text, bool afterRegistration) {
        auto listener = listenTCP(0, (TCPConnection c) @trusted nothrow {
            try {
                TLSStream wire;
                if (tls) wire = createTLSStream(c, gCertCtx);
                if (afterRegistration) {
                    if (tls) readLine(wire); else readLine(c);
                }
                if (tls) { wire.write(cast(const(ubyte)[]) text); wire.flush(); wire.finalize(); }
                else send(c, text);
                c.close();
            } catch (Exception) {}
        }, "127.0.0.1");
        scope (exit) listener.stopListening();
        ClientDialRequest req;
        req.host = req.sni = HOST;
        req.port = listener.bindAddress.port;
        req.tls = tls ? "implicit" : "none";
        auto result = client.dial(req, null);
        // What the engine sends while registering must not cut the text short.
        try send(result.stream, "CAP LS 302\r\nNICK me\r\nUSER me 0 * :me\r\n"); catch (Exception) {}
        return result;
    }

    foreach (tls; [true, false]) foreach (afterRegistration; [false, true]) {
        begin("last words: " ~ (tls ? "TLS" : "plain") ~ " ban text survives the hang-up"
            ~ (afterRegistration ? " after the client spoke" : ""));
        foreach (_; 0 .. 10) {
            auto result = dialAndHangUp(tls, BAN, afterRegistration);
            scope (exit) result.stream.close();
            result.stream.readTimeout = 5.seconds;
            string got;
            try while (true) got ~= cast(string) readLine(result.stream).idup ~ "\r\n";
            catch (Exception) {}
            check(got == BAN, "engine received " ~ got.length.to!string ~ " of " ~ BAN.length.to!string ~ " bytes");
        }
    }

    begin("last words: an engine that stopped reading cannot keep a dead upstream open");
    string flood;
    while (flood.length < 1024 * 1024) flood ~= ":s NOTICE * :" ~ "x".replicate(400) ~ "\r\n";
    auto stuck = dialAndHangUp(false, flood, false);
    scope (exit) stuck.stream.close();
    const started = MonoTime.currTime;
    while (client.info(stuck.id).state != "closed" && MonoTime.currTime - started < 10.seconds) sleep(50.msecs);
    const took = MonoTime.currTime - started;
    check(client.info(stuck.id).state == "closed" && took < 4.seconds, "closed after " ~ took.toString());
}

private void caseDnsCacheCapacity() {
    begin("DNS cache bounds retained host ownership");
    foreach (i; 0 .. DNS_CACHE_MAX_ENTRIES + 1)
        seedResolvedAddresses("cache-capacity-" ~ i.to!string,
            [ResolvedAddr("127.0.0.1", AddressFamily.INET)]);
    const stats = dnsCacheStats();
    check(stats.entries == DNS_CACHE_MAX_ENTRIES && stats.entries <= stats.capacity,
        "DNS cache stays within its advertised capacity");
}


int main() {
    string why;
    if (!ipv6LoopbackAvailable(why)) {
        stderr.writeln("FAIL: IPv6 loopback ::1 is unavailable (", why, "). This harness needs both families;",
            " enable IPv6 on lo (Linux: sysctl -w net.ipv6.conf.lo.disable_ipv6=0; Docker: --sysctl",
            " net.ipv6.conf.all.disable_ipv6=0) — it is never skipped.");
        return 2;
    }
    const dir = buildPath(tempDir, "ircfiber-dial-harness-" ~ uniform(0, int.max).to!string);
    mkdirRecurse(dir);
    scope (exit) removeHarnessDirectory(dir);
    if (!mintCertificates(dir, why)) {
        stderr.writeln("FAIL: cannot mint fresh harness certificates: ", why);
        return 2;
    }
    environment["IRCFIBER_DIAL_PRIVATE_HOSTS"] = HOST;
    const oldCertFile = environment.get("SSL_CERT_FILE", "");
    environment["SSL_CERT_FILE"] = gCaFile;
    scope (exit) {
        if (oldCertFile.length) environment["SSL_CERT_FILE"] = oldCertFile;
        else environment.remove("SSL_CERT_FILE");
    }
    // Holder-local identity material for the mTLS/issuance cases below:
    // fresh keyring + IPC token, never production paths, restored on exit.
    write(buildPath(dir, "cert-keyring.json"), `{"active":"v1","keys":{"v1":"` ~ hex64() ~ `"}}`);
    write(buildPath(dir, "cert-ipc.token"), hex64());
    const oldKeyring = environment.get("IRCFIBER_HOLDER_CERT_KEYRING", "");
    environment["IRCFIBER_HOLDER_CERT_KEYRING"] = buildPath(dir, "cert-keyring.json");
    const oldTokenFile = environment.get("IRCFIBER_HOLDER_CERT_IPC_TOKEN_FILE", "");
    environment["IRCFIBER_HOLDER_CERT_IPC_TOKEN_FILE"] = buildPath(dir, "cert-ipc.token");
    scope (exit) {
        if (oldKeyring.length) environment["IRCFIBER_HOLDER_CERT_KEYRING"] = oldKeyring;
        else environment.remove("IRCFIBER_HOLDER_CERT_KEYRING");
        if (oldTokenFile.length) environment["IRCFIBER_HOLDER_CERT_IPC_TOKEN_FILE"] = oldTokenFile;
        else environment.remove("IRCFIBER_HOLDER_CERT_IPC_TOKEN_FILE");
    }

    bool timedOut;
    runTask(() nothrow {
        auto watchdog = setTimer(120.seconds, { timedOut = true; exitEventLoop(); });
        scope (exit) { watchdog.stop(); exitEventLoop(); }
        try {
            begin("holder-only key issuance, installation and recovery");
            testCertificateIdentity();
            caseDnsCacheCapacity();
            caseResolverFailureNotProof();
            caseTrustedFixture();
            caseHolderCertificateAttestation(dir);
            caseClientIdentityRoundTrip(dir, false, false);
            caseClientIdentityRoundTrip(dir, false, true);
            caseClientIdentityRoundTrip(dir, true, false);
            caseClientIdentityRoundTrip(dir, false, false, true);
            caseClientIdentityRoundTrip(dir, true, true, true);
            caseClientIdentityRejectedBeforePresentation(dir, true, false);
            caseClientIdentityRejectedBeforePresentation(dir, false, false);
            caseClientIdentityRejectedBeforePresentation(dir, true, true);
            caseIdentityNeedsCapableHolder(dir);
            caseCertificateIpcBoundary(dir);
            caseCertificateRequestValidation();
            caseCertificatePolicy(false, "implicit", false, false);
            caseCertificatePolicy(false, "implicit", false, false, true);
            caseCertificatePolicy(false, "implicit", false, false, false, true);
            caseCertificatePolicy(false, "implicit", true, false);
            caseCertificatePolicy(true, "implicit", true, true);
            caseCertificatePolicy(true, "implicit", true, false);
            caseCertificatePolicy(true, "implicit", false, false);
            caseCertificatePolicy(false, "starttls", false, false);
            caseCertificatePolicy(false, "starttls", false, false, true);
            caseCertificatePolicy(true, "starttls", true, true);
            caseCertificatePolicy(true, "starttls", true, false);
            caseFirstClosesSecondCompletes();
            caseSilentTimeoutThenSecond();
            caseAllFail();
            casePlainTcpUnchanged();
            caseStarttlsFallback();
            caseDestinationPolicy();
            caseNativeSuccess();
            caseNativeFailure(Upstream.closesBeforeTls, "implicit");
            caseNativeFailure(Upstream.silent, "implicit");
            caseNativeFailure(Upstream.plaintext, "implicit");
            caseNativeFailure(Upstream.starttlsThenCloses, "starttls");
            caseNativeFailure(Upstream.silent, "starttls");
            caseNativeTcpFailure();
            caseNativeAOnly();
            caseSourcePoolBoundary(dir);
            caseOldHolderCapability();
            caseLastWords(dir);
            begin("holder META: owned bounded wire storage and public-consumer round trips");
            runHolderMetaRegressions(dir, (bool passed, string name) { check(passed, name); });
        } catch (Throwable t) {
            try gFailures ~= gCase ~ ": " ~ t.file ~ ":" ~ t.line.to!string ~ ": " ~ t.msg;
            catch (Throwable) { gFailures ~= "unreported holder failure"; }
        }
    });
    runEventLoop();
    if (timedOut) gFailures ~= "harness watchdog: did not finish within 120 s (stuck in " ~ gCase ~ ")";
    if (gFailures.length) {
        stderr.writeln("\nFAIL ", gFailures.length, " check(s):");
        foreach (f; gFailures) stderr.writeln("  - ", f);
        return 1;
    }
    writeln("\nPASS ", gCases, " dial fallback cases");
    return 0;
}
