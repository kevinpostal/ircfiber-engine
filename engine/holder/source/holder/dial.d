/**
 * Upstream dialing for the holder: DNS + Happy Eyeballs (direct), a single
 * SOCKS5 CONNECT (Mullvad sidecar), implicit TLS and STARTTLS.
 *
 * Moved from the engine's connection.d (`resolveAllAddresses`,
 * `interleaveAddressFamilies`, `happyEyeballsConnectWithProxy`,
 * `socks5ConnectViaProxy`, `finishHappyEyeballs`,
 * `createTLSStreamWithTimeout`, `captureTlsInfo`, `classifyStarttlsReply`
 * and the STARTTLS wait loop) with every pool/ban/observability/tracing
 * call stripped: the holder has no Mullvad pool and no OTel. One `DIAL` is
 * one attempt through exactly the egress the engine chose; policy stays
 * in the engine.
 */
module holder.dial;

import core.time : Duration, msecs, seconds;
import std.algorithm : canFind, countUntil;
import std.conv : to;
import std.datetime : Clock;
import std.socket : AddressFamily, getAddress;
import std.string : indexOf, lastIndexOf, split, strip, toLower, toStringz;
import vibe.core.channel : Channel, createChannel;
import vibe.core.core : runWorkerTask, sleep, yield;
import vibe.core.log : logDebug, logWarn;
import vibe.core.net : NetworkAddress, TCPConnection, WaitForDataStatus, connectTCP;
import vibe.core.stream : IOMode;
import vibe.core.task : Task;
import vibe.stream.tls : TLSContext, TLSContextKind, TLSPeerValidationMode, TLSStream,
    createTLSContext, createTLSStream;
import deimos.openssl.ssl : SSL;
import deimos.openssl.x509 : X509;
import deimos.openssl.x509_vfy : X509_STORE_CTX;
import holder.cert_identity : CertIdentityException, certificateCapable, useCertificate;
import ircfiber.async : safeFiberRun;
import ircfiber.netaddr : dialableAddresses, isInternalOnlyName, isIpLiteral,
    isPrivateAllowedHost, isPublicUnicast;
import ircfiber.redis.protocol : TlsInfo;
import holder.protocol : DialRequest, EventLine, TlsInfoJson, ircVerb, validIpv6Source;

// ── Timeouts (moved verbatim from connection.d) ─────────────────────────────
// Bounded network steps only: vibe's connectTCP/createTLSStream have no
// timeout of their own.
enum CONNECT_TIMEOUT_SECONDS               = 10;
enum TLS_HANDSHAKE_TIMEOUT_SECONDS         = 10;
enum HAPPY_EYEBALLS_RACE_TIMEOUT_SECONDS   = 15;
enum HAPPY_EYEBALLS_DELAY_MS               = 250;
enum STARTTLS_REPLY_TIMEOUT_MS             = 15_000;
enum DNS_CACHE_TTL_MS                      = 30_000;
enum size_t DNS_CACHE_MAX_ENTRIES          = 512;
enum size_t DNS_CACHE_MAX_ADDRESSES        = 32;
/// Read chunk while waiting for the STARTTLS reply.
private enum STARTTLS_READ_BUFFER          = 8192;
/// Most bytes kept while waiting for 670 (partial line + NOTICEs relayed later).
private enum size_t MAX_PRE_TLS_BYTES      = 64 * 1024;

/// A `DIAL` that did not reach `CONNECTED`. `phase` is the wire `FAILED`
/// phase; `msg` is the exception text of the moved code verbatim (the
/// engine keys on `TLS handshake timed out`).
final class DialFailed : Exception {
    string phase;
    /// Explicit proof: no socket was selected and every connect terminated.
    bool terminalDnsTcp;
    /// Physical proxy transport closed and every handshake task completed.
    bool terminalTransport;
    this(string phase, string reason, string file = __FILE__, size_t line = __LINE__) {
        super(reason, file, line);
        this.phase = phase;
    }
}

/// Sink for `EVENT` lines, invoked at the moment each phase happens.
alias EventSink = void delegate(EventLine);

/// Result of a successful dial: the upstream socket, the TLS stream when
/// negotiated, and the address/TLS details the engine reports.
struct DialOutcome {
    TCPConnection conn;
    TLSStream tls;
    TlsInfoJson tlsInfo;
    /// Set only after this socket's actual peer has passed the requested policy.
    bool tlsVerified;
    string peerIp;
    string localIp;
    ushort peerPort;
    ushort localPort;
    bool unresolvedHandshake;
    bool terminalTransport;
    /// Server lines received before STARTTLS `670`, delivered as the first
    /// relay bytes after `CONNECTED`.
    ubyte[] preTlsLines;
}

/// Current wall-clock time in unix milliseconds.
long unixMsNow() @safe {
    import std.datetime.systime : unixTimeToStdTime;
    return (Clock.currStdTime - unixTimeToStdTime(0)) / 10_000;
}

// ── Destination policy ──────────────────────────────────────────────────────
// The host and port of every dial come from a user's network settings. The
// holder runs next to Redis, Mongo, the ircd's WEBIRC listener and the
// tailnet (host network mode on prod), none of which authenticate a peer
// that is already inside, and the engine relays raw lines the user types
// (`/raw`) straight onto the socket. So a user-chosen destination must be
// public: only the hosted ircd may resolve to an internal address.

/// Names allowed to resolve to an internal address: the hosted ircd
/// (`DEFAULT_FIBER_HOST`, a Docker alias on prod) plus the comma-separated
/// `IRCFIBER_DIAL_PRIVATE_HOSTS` (dev ircds).
string[] privateAllowHosts() {
    import std.process : environment;
    import ircfiber.default_network : DEFAULT_FIBER_HOST;
    string[] hosts = [DEFAULT_FIBER_HOST];
    foreach (h; environment.get("IRCFIBER_DIAL_PRIVATE_HOSTS", "").split(","))
        if (h.strip.length) hosts ~= h.strip;
    return hosts;
}

/// Why a SOCKS5 dial to `target` must be refused, "" when it may proceed.
/// The exit resolves names, so this checks what can be known locally: an
/// IP literal must be public, an internal-only name (single label,
/// `*.ts.net`, `*.local`, …) is refused, and a name that resolves here to
/// any non-public address is refused (the sidecar's tailnet routes those
/// to our own peers instead of the exit). `resolved` is the local answer,
/// empty when the name does not resolve here.
string proxiedDialBlockReason(string target, const string[] resolved, const string[] allow) @safe {
    if (isPrivateAllowedHost(target, allow)) return "";
    if (isIpLiteral(target))
        return isPublicUnicast(target) ? "" : target ~ " is not a public address";
    if (isInternalOnlyName(target)) return target ~ " is an internal name";
    foreach (ip; resolved)
        if (!isPublicUnicast(ip)) return target ~ " resolves to a private address";
    return "";
}

@("proxiedDialBlockReason refuses internal targets, allows public ones")
unittest {
    const allow = ["irc.ircfiber.com"];
    assert(proxiedDialBlockReason("irc.libera.chat", ["203.0.113.4"], allow) == "");
    assert(proxiedDialBlockReason("irc.libera.chat", [], allow) == "");
    assert(proxiedDialBlockReason("irc.ircfiber.com", ["172.30.0.7"], allow) == "");
    assert(proxiedDialBlockReason("100.94.72.103", [], allow).length);
    assert(proxiedDialBlockReason("127.0.0.1", [], allow).length);
    assert(proxiedDialBlockReason("redis", [], allow).length);
    assert(proxiedDialBlockReason("ircfiber-prod-1.tail1.ts.net", [], allow).length);
    assert(proxiedDialBlockReason("rebind.example", ["203.0.113.4", "100.94.72.103"], allow).length);
}

// ── Host normalisation ──────────────────────────────────────────────────────

string stripHostBrackets(string host) @safe pure {
    host = host.strip();
    // Handle full ircs:// / irc:// URLs pasted into host field
    auto schemeSep = host.indexOf("://");
    if (schemeSep >= 0) {
        host = host[schemeSep + 3 .. $];
        auto slash = host.indexOf("/");
        if (slash >= 0) host = host[0 .. slash];
        auto bracketClose = host.indexOf("]");
        if (bracketClose >= 0) {
            auto open = host.indexOf("[");
            if (open >= 0) host = host[open .. bracketClose + 1];
            else host = host[0 .. bracketClose + 1];
        } else {
            auto colon = host.lastIndexOf(":");
            if (colon >= 0) {
                auto after = host[colon + 1 .. $];
                bool allDigits = after.length > 0;
                foreach (c; after) if (c < '0' || c > '9') { allDigits = false; break; }
                bool looksLikeIPv6 = host.canFind("::") || host.countUntil(":") != host.lastIndexOf(":");
                if (allDigits && !looksLikeIPv6) host = host[0 .. colon];
            }
        }
        host = host.strip();
    }
    // Standalone bracketed IPv6 literal, with or without trailing :port (no scheme)
    // e.g. "[2001:db8::1]" or "[2001:db8::1]:6697"
    if (host.length >= 2 && host[0] == '[') {
        auto close = host.indexOf("]");
        if (close > 0) return host[1 .. close];
    }
    return host;
}

// ── DNS (worker thread + 30 s cache) ────────────────────────────────────────

struct ResolvedAddr {
    string ip;
    AddressFamily family;
}

private __gshared ResolvedAddr[][string] dnsCache;
private __gshared long[string]           dnsCacheTime;
private __gshared Object gDnsLock;

struct DnsCacheStats {
    size_t entries;
    size_t capacity;
}

/// Caller holds gDnsLock.
private void pruneDnsCache(long now) {
    foreach (key; dnsCacheTime.keys) {
        const inserted = dnsCacheTime[key];
        if (now >= inserted && now - inserted >= DNS_CACHE_TTL_MS) {
            dnsCache.remove(key);
            dnsCacheTime.remove(key);
        }
    }
}

/// Caller holds gDnsLock. Never retains an unbounded hostname or answer list.
private void cacheDnsAddresses(string key, ResolvedAddr[] addresses, long now) {
    if (!key.length || key.length > 255 || !addresses.length
            || addresses.length > DNS_CACHE_MAX_ADDRESSES) return;
    pruneDnsCache(now);
    if (key !in dnsCacheTime && dnsCacheTime.length >= DNS_CACHE_MAX_ENTRIES) {
        string oldestKey;
        long oldestTime = long.max;
        foreach (candidate, inserted; dnsCacheTime) {
            if (inserted < oldestTime) {
                oldestKey = candidate;
                oldestTime = inserted;
            }
        }
        if (oldestKey.length) {
            dnsCache.remove(oldestKey);
            dnsCacheTime.remove(oldestKey);
        }
    }
    dnsCache[key] = addresses.dup;
    dnsCacheTime[key] = now;
}

DnsCacheStats dnsCacheStats() {
    if (gDnsLock !is null) synchronized (gDnsLock)
        return DnsCacheStats(dnsCacheTime.length, DNS_CACHE_MAX_ENTRIES);
    return DnsCacheStats(dnsCacheTime.length, DNS_CACHE_MAX_ENTRIES);
}
shared static this() {
    try { gDnsLock = new Object(); } catch (Throwable) {}
    try { g_verifyPolicyLock = new Object(); } catch (Throwable) {}
}

/// Resolver errors/timeouts are not evidence of an empty successful lookup.
enum DnsLookupOutcome { unresolved, resolved, empty, failed, timedOut }

private struct DnsLookupReply {
    DnsLookupOutcome outcome;
    string encoded;
}

ResolvedAddr[] resolveAllAddresses(string host, ushort port, out DnsLookupOutcome outcome) {
    const now = Clock.currTime.toUnixTime!long * 1000;
    auto normalizedHost = stripHostBrackets(host);
    auto cacheKey = normalizedHost;
    // Check cache under lock (enterprise: avoid SyncError on __gshared AA).
    if (gDnsLock !is null) synchronized (gDnsLock) {
        if (auto t = cacheKey in dnsCacheTime) {
            if (now >= *t && now - *t < DNS_CACHE_TTL_MS) {
                if (auto cached = cacheKey in dnsCache) {
                    outcome = (*cached).length ? DnsLookupOutcome.resolved : DnsLookupOutcome.empty;
                    return (*cached).dup;
                }
            }
            dnsCache.remove(cacheKey);
            dnsCacheTime.remove(cacheKey);
        }
    } else {
        if (auto t = cacheKey in dnsCacheTime) {
            if (now >= *t && now - *t < DNS_CACHE_TTL_MS) {
                if (auto cached = cacheKey in dnsCache) {
                    outcome = (*cached).length ? DnsLookupOutcome.resolved : DnsLookupOutcome.empty;
                    return *cached;
                }
            }
            dnsCache.remove(cacheKey);
            dnsCacheTime.remove(cacheKey);
        }
    }
    auto ch = createChannel!DnsLookupReply();
    runWorkerTask((string h, ushort p, Channel!DnsLookupReply c) nothrow {
        try {
            auto addrs = getAddress(h, p);
            string encoded;
            // getaddrinfo without a socktype hint returns one entry per
            // (address, socktype) — the same IP three times (STREAM, DGRAM,
            // RAW). Dedupe so Happy Eyeballs does not race three identical
            // connects and then wait three race timeouts for the same host.
            bool[string] seen;
            size_t added;
            foreach (addr; addrs) {
                auto key = addr.toAddrString();
                if (key in seen) continue;
                seen[key] = true;
                if (encoded.length > 0) encoded ~= "|";
                encoded ~= key
                    ~ (addr.addressFamily == AddressFamily.INET6 ? "/6" : "/4");
                if (++added == DNS_CACHE_MAX_ADDRESSES) break;
            }
            try { c.put(DnsLookupReply(encoded.length ? DnsLookupOutcome.resolved : DnsLookupOutcome.empty, encoded)); }
            catch (Exception) {}
        } catch (Exception) {
            try { c.put(DnsLookupReply(DnsLookupOutcome.failed)); } catch (Exception) {}
        }
    }, normalizedHost, port, ch);
    DnsLookupReply reply;
    const completed = ch.tryConsumeOne(reply, 5.seconds);
    outcome = completed ? reply.outcome : DnsLookupOutcome.timedOut;
    if (outcome == DnsLookupOutcome.empty) return null;
    if (outcome == DnsLookupOutcome.resolved) {
        const encoded = reply.encoded;
        ResolvedAddr[] result;
        foreach (entry; encoded.split("|")) {
            auto sep = entry.lastIndexOf("/");
            if (sep > 0) {
                auto ip  = entry[0 .. sep];
                auto fam = entry[sep + 1 .. $] == "6"
                    ? AddressFamily.INET6 : AddressFamily.INET;
                result ~= ResolvedAddr(ip, fam);
            }
        }
        if (result.length > 0) {
            outcome = DnsLookupOutcome.resolved;
            if (gDnsLock !is null) synchronized (gDnsLock) {
                cacheDnsAddresses(cacheKey, result, now);
            } else {
                cacheDnsAddresses(cacheKey, result, now);
            }
            return result;
        }
        outcome = DnsLookupOutcome.failed;
    }
    // Preserve legacy hostname fallback with error/timeout outcome, not proof.
    auto fam = AddressFamily.INET;
    if (normalizedHost.canFind(":")) {
        auto colonCount = 0;
        foreach (c; normalizedHost) if (c == ':') colonCount++;
        if (colonCount >= 2 || normalizedHost.canFind("::")) fam = AddressFamily.INET6;
        else {
            bool isIPv6 = true;
            foreach (c; normalizedHost) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':')) { isIPv6 = false; break; }
            if (isIPv6 && colonCount >= 1) fam = AddressFamily.INET6;
        }
    }
    return [ResolvedAddr(normalizedHost, fam)];
}

ResolvedAddr[] interleaveAddressFamilies(ResolvedAddr[] addrs) {
    ResolvedAddr[] v6, v4;
    foreach (a; addrs) {
        if (a.family == AddressFamily.INET6) v6 ~= a;
        else v4 ~= a;
    }
    ResolvedAddr[] out_;
    size_t i6, i4;
    while (i6 < v6.length || i4 < v4.length) {
        if (i6 < v6.length) out_ ~= v6[i6++];
        if (i4 < v4.length) out_ ~= v4[i4++];
    }
    return out_;
}

/// Shortens a vibe/eventcore connect error to something a user can act on.
string shortConnectError(string msg) @safe {
    const l = msg.toLower();
    if (l.canFind("timed out") || l.canFind("timeout")) return "timed out after " ~ CONNECT_TIMEOUT_SECONDS.to!string ~ "s";
    if (l.canFind("refused")) return "connection refused";
    if (l.canFind("unreachable")) return "network unreachable";
    if (l.canFind("reset")) return "connection reset";
    if (l.canFind("socks")) return "SOCKS egress error: " ~ msg;
    return msg.length > 90 ? msg[0 .. 90] ~ "…" : msg;
}

private void report(EventSink emit, string phase, string text) {
    if (emit !is null) emit(EventLine(phase, text));
}

// ── SOCKS5 ──────────────────────────────────────────────────────────────────

// SOCKS5 → TLS handoff: connectTCP to sidecar, handshake on same TCPConnection,
// then return it for createTLSStreamWithTimeout (avoids private TCPConnection(fd) ctor).
//
// `target` is the IRC hostname (SOCKS5 ATYP=domain) or an IP literal (ATYP
// 1/4). Names are resolved BY THE EXIT: the holder's own resolver can be
// split-horizon (on prod `irc.ircfiber.com` is a Docker alias → fd00:f1b3:1::7,
// unreachable from a remote sidecar) and the exit's answer is the one that
// matches the address the IRC network will see anyway.
TCPConnection socks5ConnectViaProxy(string proxyHost, ushort proxyPort, string username, string password,
                                    string target, ushort targetPort, Duration connectTimeout,
                                    bool* terminalClosed = null) {
    import core.sys.posix.arpa.inet : inet_pton;
    import core.sys.posix.sys.socket : AF_INET, AF_INET6;
    if (terminalClosed !is null) *terminalClosed = true;
    auto proxyConn = connectTCP(proxyHost, proxyPort, null, 0, connectTimeout);
    if (terminalClosed !is null) *terminalClosed = false;
    scope(failure) {
        try {
            proxyConn.close();
            if (terminalClosed !is null) *terminalClosed = !proxyConn.connected;
        } catch (Throwable) {}
    }
    // The exit dials the IRC server before answering CONNECT; bound that wait
    // like every other connect step (an unbounded read here wedged fibers on
    // a hung sidecar). Reset afterwards — the socket carries TLS + IRC next.
    proxyConn.readTimeout = HAPPY_EYEBALLS_RACE_TIMEOUT_SECONDS.seconds;
    // RFC 1929 username/password (NordVPN-style static credentialed proxies)
    // offered alongside the no-auth method Mullvad sidecars use; when both
    // username and password are empty this reproduces the exact prior byte
    // sequence and accept condition — zero behavior change for no-auth slots.
    const useAuth = username.length > 0 || password.length > 0;
    ubyte[] greet;
    if (useAuth) { greet ~= cast(ubyte)0x05; greet ~= cast(ubyte)0x02; greet ~= cast(ubyte)0x00; greet ~= cast(ubyte)0x02; }
    else { greet ~= cast(ubyte)0x05; greet ~= cast(ubyte)0x01; greet ~= cast(ubyte)0x00; }
    proxyConn.write(greet);
    ubyte[2] greetResp;
    proxyConn.read(greetResp[]);
    if (greetResp[0] != 0x05) throw new Exception("SOCKS5 proxy auth failed");
    if (greetResp[1] == 0x02) {
        if (!useAuth) throw new Exception("SOCKS5 proxy requires username/password authentication");
        if (username.length > 255 || password.length > 255)
            throw new Exception("SOCKS5 username/password must each be 255 bytes or fewer");
        ubyte[] auth;
        auth ~= cast(ubyte)0x01;
        auth ~= cast(ubyte) username.length; auth ~= cast(const(ubyte)[]) username;
        auth ~= cast(ubyte) password.length; auth ~= cast(const(ubyte)[]) password;
        proxyConn.write(auth);
        ubyte[2] authResp;
        proxyConn.read(authResp[]);
        if (authResp[0] != 0x01 || authResp[1] != 0x00) throw new Exception("SOCKS5 proxy rejected username/password");
    } else if (greetResp[1] != 0x00) {
        throw new Exception("SOCKS5 proxy auth failed");
    }
    ubyte[] req;
    req ~= cast(ubyte)0x05; req ~= cast(ubyte)0x01; req ~= cast(ubyte)0x00;
    ubyte[4] ip4;
    ubyte[16] ip6;
    if (inet_pton(AF_INET, target.toStringz, ip4.ptr) == 1) {
        req ~= cast(ubyte)0x01; req ~= ip4[];
    } else if (inet_pton(AF_INET6, target.toStringz, ip6.ptr) == 1) {
        req ~= cast(ubyte)0x04; req ~= ip6[];
    } else {
        if (target.length == 0 || target.length > 255) throw new Exception("SOCKS5 bad target name " ~ target);
        req ~= cast(ubyte)0x03; req ~= cast(ubyte) target.length; req ~= cast(const(ubyte)[]) target;
    }
    req ~= cast(ubyte)(targetPort >> 8); req ~= cast(ubyte)(targetPort & 0xFF);
    proxyConn.write(req);
    ubyte[4] hdr;
    proxyConn.read(hdr[]);
    if (hdr[0] != 0x05 || hdr[1] != 0x00) throw new Exception("SOCKS5 CONNECT failed rep=" ~ hdr[1].to!string);
    ubyte atyp = hdr[3];
    size_t remain = 0;
    if (atyp == 0x01) remain = 4 + 2;
    else if (atyp == 0x04) remain = 16 + 2;
    else if (atyp == 0x03) { ubyte l; proxyConn.read((&l)[0 .. 1]); remain = l + 2; }
    else throw new Exception("SOCKS5 bad ATYP");
    if (remain > 0) { ubyte[] tmp = new ubyte[remain]; proxyConn.read(tmp); }
    proxyConn.readTimeout = Duration.max;
    return proxyConn;
}

@("socks5ConnectViaProxy performs RFC 1929 username/password auth")
unittest {
    import vibe.core.core : runTask, runEventLoop, exitEventLoop, setTimer;
    import std.socket : TcpSocket, InternetAddress, Socket;
    import core.thread : Thread;

    enum goodUser = "testuser";
    enum goodPass = "testpass";

    // Minimal blocking SOCKS5 server speaking only RFC 1929: offers method
    // 0x02, checks exactly one credential pair per connection, then answers
    // CONNECT with a trivial success reply. Runs on a plain OS thread, fully
    // outside vibe's fiber scheduler (mirrors egress.d::probeExits' own
    // background-Thread pattern) so it cannot deadlock the event loop the
    // client side drives via connectTCP below. No network access, no real
    // credentials — deterministic.
    static void recvExact(Socket s, ubyte[] buf) {
        size_t got = 0;
        while (got < buf.length) {
            auto n = s.receive(buf[got .. $]);
            if (n <= 0) throw new Exception("fake SOCKS5 server: connection closed early");
            got += n;
        }
    }
    static void serveOne(TcpSocket listener) {
        auto client = listener.accept();
        scope (exit) client.close();
        ubyte[2] greetHdr;
        recvExact(client, greetHdr[]);
        auto methods = new ubyte[greetHdr[1]];
        recvExact(client, methods);
        ubyte[2] chosen = [0x05, 0x02];
        client.send(chosen[]);
        ubyte[2] authHdr;
        recvExact(client, authHdr[]);
        auto uname = new ubyte[authHdr[1]];
        recvExact(client, uname);
        ubyte[1] plenBuf;
        recvExact(client, plenBuf[]);
        auto pass = new ubyte[plenBuf[0]];
        recvExact(client, pass);
        bool ok = uname == cast(const ubyte[]) goodUser && pass == cast(const ubyte[]) goodPass;
        ubyte[2] authResp = [0x01, ok ? 0x00 : 0x01];
        client.send(authResp[]);
        if (!ok) return;
        ubyte[4] connHdr;
        recvExact(client, connHdr[]);
        size_t addrLen;
        if (connHdr[3] == 0x01) addrLen = 4;
        else if (connHdr[3] == 0x04) addrLen = 16;
        else if (connHdr[3] == 0x03) { ubyte[1] l; recvExact(client, l[]); addrLen = l[0]; }
        auto rest = new ubyte[addrLen + 2];
        recvExact(client, rest);
        ubyte[10] connResp = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        client.send(connResp[]);
    }

    auto listener = new TcpSocket();
    listener.bind(new InternetAddress("127.0.0.1", 0));
    listener.listen(2);
    scope (exit) listener.close();
    ushort proxyPort = (cast(InternetAddress) listener.localAddress).port;

    auto server = new Thread({
        serveOne(listener); // first connection: matching credentials
        serveOne(listener); // second connection: mismatched password
    });
    server.isDaemon = true;
    server.start();

    bool okConnected;
    string okError, failError, timedOut;
    runTask(() nothrow {
        auto watchdog = setTimer(10.seconds, { timedOut = "test timed out"; exitEventLoop(); });
        scope (exit) { watchdog.stop(); exitEventLoop(); }
        try {
            auto conn = socks5ConnectViaProxy("127.0.0.1", proxyPort, goodUser, goodPass,
                "example.com", 80, 5.seconds);
            okConnected = true;
            try conn.close(); catch (Exception) {}
        } catch (Exception e) {
            try okError = e.msg; catch (Exception) {}
        }
        try {
            socks5ConnectViaProxy("127.0.0.1", proxyPort, goodUser, "wrongpass",
                "example.com", 80, 5.seconds);
        } catch (Exception e) {
            try failError = e.msg; catch (Exception) {}
        }
    });
    runEventLoop();
    server.join();

    assert(timedOut.length == 0, timedOut);
    assert(okConnected, "matching credentials must succeed: " ~ okError);
    assert(failError.canFind("rejected"),
        "mismatched password must throw 'rejected': got " ~ failError);
}

// ── Happy Eyeballs (direct) ─────────────────────────────────────────────────

/**
 * Interrupts any still-running connection tasks and closes any sockets that
 * lost the race. This prevents resource leaks and ensures a silent/black-holed
 * peer does not leave fibers stuck indefinitely.
 */
private void finishHappyEyeballs(TCPConnection[] conns, Task[] tasks, int winnerIdx) {
    foreach (i, c; conns) {
        if (cast(int)i != winnerIdx && c && c.connected) {
            try { c.close(); } catch (Exception) {}
        }
    }
    foreach (i, t; tasks) {
        if (cast(int)i != winnerIdx && t != Task.init) {
            try { t.interrupt(); } catch (Exception) {}
        }
    }
}

/// Vetted direct-dial candidates for `host` in Happy Eyeballs order: DNS
/// (worker thread + cache), then the destination policy — unless `host` is
/// allowlisted for internal addresses, only resolved public IPs are kept.
/// Emits the `dns` line. Destination protection precedes family filtering.
/// Throws `DialFailed("dns"|"blocked"|"no_ipv6_destination", …)`.
private ResolvedAddr[] directCandidates(string host, ushort port, string egressLabel,
                                       string addressFamily, EventSink emit, out bool terminalResolution) {
    DnsLookupOutcome outcome;
    auto addrs = resolveAllAddresses(host, port, outcome);
    terminalResolution = outcome == DnsLookupOutcome.resolved;
    foreach (address; addrs)
        if (!isIpLiteral(address.ip)) terminalResolution = false;
    if (addrs.length == 0) {
        report(emit, "attempt_fail", "DNS lookup for " ~ host ~ " returned no addresses.");
        auto failure = new DialFailed("dns", "DNS resolution failed for " ~ host);
        failure.terminalDnsTcp = outcome == DnsLookupOutcome.empty;
        throw failure;
    }
    if (!isPrivateAllowedHost(stripHostBrackets(host), privateAllowHosts())) {
        // Connect only to addresses resolved and vetted here: a name that
        // did not resolve comes back as itself, and connectTCP would then
        // resolve it again, unchecked.
        string[] ips;
        foreach (a; addrs) {
            if (!isIpLiteral(a.ip)) {
                report(emit, "attempt_fail", "DNS lookup for " ~ host ~ " failed.");
                auto failure = new DialFailed("dns", "DNS resolution failed for " ~ host);
                failure.terminalDnsTcp = outcome == DnsLookupOutcome.empty;
                throw failure;
            }
            ips ~= a.ip;
        }
        const allowed = dialableAddresses(stripHostBrackets(host), ips, privateAllowHosts());
        if (allowed.length == 0) {
            report(emit, "attempt_fail", host ~ " resolves only to private or internal addresses"
                ~ " — refusing to connect.");
            throw new DialFailed("blocked", "blocked: " ~ host ~ " is not a public address");
        }
        ResolvedAddr[] kept;
        foreach (a; addrs) if (allowed.canFind(a.ip)) kept ~= a;
        addrs = kept;
    }
    if (addressFamily == "ipv6") {
        ResolvedAddr[] ipv6;
        foreach (a; addrs) {
            // Resolver metadata alone is insufficient for mapped IPv4.
            if (a.family == AddressFamily.INET6 && validIpv6Source(a.ip))
                ipv6 ~= a;
        }
        if (ipv6.length == 0)
            throw new DialFailed("no_ipv6_destination", "No eligible IPv6 destination for " ~ host);
        addrs = ipv6;
    }

    auto interleaved = interleaveAddressFamilies(addrs);
    string list;
    foreach (i, a; interleaved) {
        if (i >= 4) { list ~= ", …"; break; }
        if (i) list ~= ", ";
        list ~= a.ip;
    }
    report(emit, "dns", "Resolved " ~ host ~ " → " ~ interleaved.length.to!string
        ~ (interleaved.length == 1 ? " address" : " addresses") ~ " (" ~ list ~ "), connecting via " ~ egressLabel ~ ".");
    return interleaved;
}

/// Winner of one direct TCP race: `ok` with the socket and its index into
/// the candidate list, or `!ok` when no remaining address connected.
private struct TcpWinner {
    bool ok;
    TCPConnection conn;
    size_t index;
    bool terminalFailure;
}

/// One Happy Eyeballs TCP race over the `candidates` not yet `spent`
/// (250 ms stagger; `ipv6BindAddr` binds IPv6 attempts only — an IPv4
/// attempt bound to an IPv6 source fails with EINVAL). Every address
/// whose connect failed is marked spent; attempts cancelled because
/// another address won stay unspent. Losing sockets are closed.
private TcpWinner raceDirectTcp(string host, ushort port, const ResolvedAddr[] candidates, bool[] spent,
                                string ipv6BindAddr, string egressLabel, Duration connectTimeout,
                                EventSink emit) {
    const connectTimeoutSecs = connectTimeout.total!"seconds";
    auto winnerCh = createChannel!int();
    auto conns = new TCPConnection[candidates.length];
    auto tasks = new Task[candidates.length];
    bool done = false;
    size_t pending = 0, failed = 0;
    foreach (s; spent) if (!s) pending++;
    logDebug("Happy Eyeballs: racing %d addresses for %s (connect timeout %ds, race timeout %ds)",
        pending, host, connectTimeoutSecs, HAPPY_EYEBALLS_RACE_TIMEOUT_SECONDS);

    TcpWinner claim(int idx) {
        done = true;
        finishHappyEyeballs(conns, tasks, idx);
        logDebug("Happy Eyeballs: winner %s for %s", candidates[idx].ip, host);
        return TcpWinner(true, conns[idx], cast(size_t) idx);
    }

    // A nested function gives every attempt its own closure frame.
    void launch(size_t ci) {
        const addrIp = candidates[ci].ip;
        const bind = (ipv6BindAddr.length > 0 && candidates[ci].family == AddressFamily.INET6)
            ? ipv6BindAddr : null;
        report(emit, "attempt", "Trying " ~ addrIp ~ ":" ~ port.to!string ~ " via " ~ egressLabel
            ~ (bind ? " bind=" ~ bind : "")
            ~ " (up to " ~ connectTimeoutSecs.to!string ~ "s)…");
        tasks[ci] = safeFiberRun("happy_eyeballs_attempt", host, {
            immutable attemptStartMs = Clock.currTime.toUnixTime!long * 1000;
            try {
                // vibe.d connectTCP third param is string localAddr (bind IP)
                TCPConnection conn = connectTCP(addrIp, port, bind.length > 0 ? bind : null, 0, connectTimeout);
                if (done) {
                    try { conn.close(); } catch (Exception) {}
                    return;
                }
                conns[ci] = conn;
                try { winnerCh.put(cast(int) ci); } catch (Exception) {
                    try { conn.close(); } catch (Exception) {}
                }
            } catch (Exception e) {
                logDebug("Happy Eyeballs: %s failed: %s", addrIp, e.msg);
                if (!done) {
                    spent[ci] = true;
                    const tookMs = Clock.currTime.toUnixTime!long * 1000 - attemptStartMs;
                    report(emit, "attempt_fail", addrIp ~ " via " ~ egressLabel ~ ": "
                        ~ shortConnectError(e.msg) ~ " (" ~ (tookMs / 1000).to!string ~ "s).");
                    // -1 = "one attempt failed": lets the race loop below give
                    // up as soon as every address has failed instead of
                    // sleeping out HAPPY_EYEBALLS_RACE_TIMEOUT per address
                    // (45 s of silence for a 3-address host that refuses
                    // within 10 s).
                    try { winnerCh.put(-1); } catch (Exception) {}
                }
            }
        });
    }

    bool first = true;
    foreach (ci; 0 .. candidates.length) {
        if (spent[ci]) continue;
        // Before launching the next attempt, see if an earlier one already won.
        if (!first) {
            int winIdx;
            if (winnerCh.tryConsumeOne(winIdx, HAPPY_EYEBALLS_DELAY_MS.msecs)) {
                if (winIdx < 0) failed++;
                else if (conns[winIdx] && conns[winIdx].connected) return claim(winIdx);
            }
        }
        first = false;
        launch(ci);
    }

    // Wait for a winner. Each attempt reports either its index (success) or
    // -1 (failure); the race ends on the first success, once every attempt
    // has failed, or when the per-address race timeout expires.
    while (failed < pending) {
        int winIdx;
        if (!winnerCh.tryConsumeOne(winIdx, HAPPY_EYEBALLS_RACE_TIMEOUT_SECONDS.seconds)) break;
        if (winIdx < 0) { failed++; continue; }
        if (conns[winIdx] && conns[winIdx].connected) return claim(winIdx);
    }

    done = true;
    finishHappyEyeballs(conns, tasks, -1);
    TcpWinner result;
    // Interrupted/time-limited tasks are not terminal proof.
    result.terminalFailure = failed == pending;
    return result;
}

// ── TLS ─────────────────────────────────────────────────────────────────────

/**
 * Create a TLS stream with a bounded handshake timeout.
 *
 * vibe.d's createTLSStream performs the SSL handshake inside the constructor
 * and has no timeout parameter. If the server accepts TCP but never completes
 * the TLS handshake, the fiber blocks forever: OpenSSL's SSL_connect blocks
 * on a raw read() that does NOT yield to vibe's scheduler, so a plain
 * task.interrupt() never fires (observed 2026-08-18 20:55:17: tcp_open
 * succeeded via socks-mullvad-se/172.22.0.3 but no tls_handshake for 5h).
 *
 *  - Capture the underlying fd and call POSIX shutdown(SHUT_RDWR) on timeout
 *    to force SSL_connect's blocked read() to return. close() alone is not
 *    sufficient when the BIO holds a dup of the fd.
 *  - Use shared atomic flag + channel so the timeout fires even if the
 *    channel's internal mutex is wedged (SyncError).
 *  - Catch Throwable (not just Exception) so SyncError propagates as a
 *    clean timeout exception instead of killing the TaskFiber.
 */
TLSStream createTLSStreamWithTimeout(TCPConnection connection, TLSContext ctx, string host, Duration timeout,
                                    bool requireCompletion = false, bool* terminalHandshake = null,
                                    ClientVerifyPolicy* policy = null) {
    import core.atomic : atomicLoad, atomicStore;
    import core.sys.posix.sys.socket : shutdown, SHUT_RDWR;
    if (terminalHandshake !is null) *terminalHandshake = false;
    shared bool handshakeDone = false;
    auto doneCh = createChannel!bool();
    TLSStream resultStream;
    Throwable resultThrowable;

    // TCPConnection has scoped destruction and cannot be captured directly in
    // a closure. Store it on the heap so the handshake task can safely use it
    // while this function waits on the completion channel.
    static final class ConnHolder {
        TCPConnection conn;
        this(TCPConnection c) { this.conn = c; }
    }
    auto holder = new ConnHolder(connection);
    // Capture fd early — after close() the fd becomes -1.
    int rawFd = -1;
    try { rawFd = cast(int) connection.fd; } catch (Exception) {}

    auto task = safeFiberRun("tls_handshake", host, {
        // The handshake fiber can outlive its caller on a timeout. Keep its
        // policy rooted here, then detach it before any renegotiation.
        scope(exit) if (policy !is null) {
            import deimos.openssl.ssl : SSL_CTX_set_ex_data;
            SSL_CTX_set_ex_data(policy.context, g_verifyPolicyIndex, null);
        }
        try {
            resultStream = createTLSStream(holder.conn, ctx, host);
            atomicStore(handshakeDone, true);
            try { doneCh.put(true); } catch (Throwable) {}
        } catch (Throwable e) {
            resultThrowable = e;
            atomicStore(handshakeDone, true);
            try { doneCh.put(false); } catch (Throwable) {}
        }
    });

    bool ok;
    bool consumed = false;
    try {
        consumed = doneCh.tryConsumeOne(ok, timeout);
    } catch (Throwable e) {
        // Channel SyncError (observed 2026-08-17 cnTb-fin) — treat as timeout.
        logWarn("TLS handshake channel SyncError for %s: %s — forcing timeout path", host, e.msg);
        consumed = false;
    }
    if (!consumed) {
        // Timeout: force-unblock the handshake task.
        logWarn("TLS handshake timed out for %s after %s (fd=%d) — shutting down socket to unblock OpenSSL", host, timeout.to!string, rawFd);
        // 1) shutdown() forces SSL_connect's blocked read to return (close alone may not).
        if (rawFd >= 0) {
            try { shutdown(rawFd, SHUT_RDWR); } catch (Throwable) {}
        }
        // 2) vibe-level close to release the TCPConnection object.
        try { holder.conn.close(); } catch (Throwable) {}
        // 3) interrupt the fiber (best-effort — may already be blocked in C).
        try { task.interrupt(); } catch (Throwable) {}
        if (requireCompletion) {
            // A Nord permit cannot be released while the handshake can still
            // own the physical transport. No elapsed grace is terminal proof.
            while (!atomicLoad(handshakeDone)) {
                try sleep(10.msecs); catch (Throwable) {}
            }
            if (resultStream !is null) {
                import vibe.stream.openssl : OpenSSLStream;
                auto stream = cast(OpenSSLStream) resultStream;
                if (stream is null) throw new Exception("unsupported TLS backend for terminal abort");
                stream.abort();
                resultStream = null;
            }
            if (terminalHandshake !is null) *terminalHandshake = true;
        } else {
            try { sleep(200.msecs); } catch (Throwable) {}
            if (!atomicLoad(handshakeDone))
                logWarn("TLS handshake task for %s still not done after shutdown — abandoning (fiber will be GC'd)", host);
        }
        throw new Exception("TLS handshake timed out after " ~ timeout.to!string ~ " for " ~ host);
    }

    if (terminalHandshake !is null) *terminalHandshake = true;
    if (!ok) {
        if (resultThrowable !is null) {
            // Preserve original error chain for operator triage.
            if (auto e = cast(Exception) resultThrowable) throw e;
            throw new Exception("TLS handshake failed for " ~ host ~ ": " ~ resultThrowable.msg);
        }
        throw new Exception("TLS handshake failed for " ~ host);
    }

    return resultStream;
}

/// Compile-time index of the field named `name` in `T.tupleof`, or -1.
/// Used to reach vibe-stream's private `OpenSSLStream.m_tls` with the
/// index verified by name rather than hard-coded.
private template fieldIndexOf(T, string name) {
    enum fieldIndexOf = () {
        ptrdiff_t idx = -1;
        static foreach (i, _; typeof(T.tupleof))
            static if (__traits(identifier, T.tupleof[i]) == name) idx = i;
        return idx;
    }();
}

/// Parses an ASN.1 GeneralizedTime (`YYYYMMDDHHMMSS[.fff]Z`, as
/// produced by `ASN1_TIME_to_generalizedtime`) into unix ms. Returns 0
/// when the string is malformed.
long parseAsn1GeneralizedTimeMs(string s) @safe nothrow {
    import std.datetime.date : DateTime;
    import std.datetime.systime : SysTime;
    import std.datetime.timezone : UTC;
    if (s.length < 15 || s[$ - 1] != 'Z') return 0;
    foreach (c; s[0 .. 14]) if (c < '0' || c > '9') return 0;
    try {
        auto dt = DateTime(s[0 .. 4].to!int, s[4 .. 6].to!int, s[6 .. 8].to!int,
            s[8 .. 10].to!int, s[10 .. 12].to!int, s[12 .. 14].to!int);
        return SysTime(dt, UTC()).toUnixTime!long * 1000;
    } catch (Exception) return 0;
}

/// Reads protocol version, cipher and peer-certificate details from the
/// freshly handshaken `tlsStream`. Any failure (non-OpenSSL backend,
/// missing peer cert, OpenSSL error) leaves `ok == false`.
TlsInfoJson captureTlsInfo(TLSStream tlsStream, string name) nothrow {
    TlsInfoJson result;
    try {
        import vibe.stream.openssl : OpenSSLStream;
        import deimos.openssl.ssl : SSL_get_version, SSL_get_cipher_name;
        import deimos.openssl.x509 : X509_NAME, X509_get_subject_name, X509_get_issuer_name,
            X509_NAME_get_text_by_NID, X509_get0_notAfter;
        import deimos.openssl.asn1 : ASN1_TIME, ASN1_STRING, ASN1_TIME_to_generalizedtime, ASN1_STRING_free;
        import deimos.openssl.obj_mac : NID_commonName;
        import std.string : fromStringz;

        auto ossl = cast(OpenSSLStream) tlsStream;
        if (ossl is null) return result;
        // `m_tls` (the SSL*) is private in vibe-stream; reach it via
        // tupleof with the index pinned by name so a field reorder
        // upstream fails at compile time instead of reading garbage.
        enum tlsIdx = fieldIndexOf!(OpenSSLStream, "m_tls");
        static assert(tlsIdx >= 0 && __traits(identifier, OpenSSLStream.tupleof[tlsIdx]) == "m_tls");
        auto ssl = ossl.tupleof[tlsIdx];
        if (ssl is null) return result;
        auto x509 = ossl.peerCertificateX509;
        if (x509 is null) return result;

        static string nameCn(X509_NAME* name) {
            if (name is null) return "";
            char[256] buf;
            const n = X509_NAME_get_text_by_NID(name, NID_commonName, buf.ptr, buf.length);
            return n > 0 ? buf[0 .. n].idup : "";
        }
        TlsInfo info;
        info.version_ = SSL_get_version(ssl).fromStringz.idup;
        info.cipher = SSL_get_cipher_name(ssl).fromStringz.idup;
        info.certCn = nameCn(X509_get_subject_name(x509));
        info.certIssuer = nameCn(X509_get_issuer_name(x509));
        auto notAfter = X509_get0_notAfter(x509);
        if (notAfter !is null) {
            auto gen = ASN1_TIME_to_generalizedtime(cast(ASN1_TIME*) notAfter, null);
            if (gen !is null) {
                scope (exit) ASN1_STRING_free(cast(ASN1_STRING*) gen);
                auto str = cast(ASN1_STRING*) gen;
                if (str.data !is null && str.length > 0)
                    info.certNotAfterMs = parseAsn1GeneralizedTimeMs(
                        (cast(const(char)*) str.data)[0 .. str.length].idup);
            }
        }
        result.info = info;
        result.ok = true;
    } catch (Exception e) {
        try logWarn("TLS detail capture failed for %s: %s", name, e.msg);
        catch (Exception) {}
    }
    return result;
}

// ── STARTTLS ────────────────────────────────────────────────────────────────
// Plain-text connect with tls:"starttls": the holder sends STARTTLS and
// waits for 670 RPL_STARTTLS (begin the handshake) or 691 ERR_STARTTLS
// (abort, fail closed). Anything else keeps waiting.

/// Classify one server line during the STARTTLS handshake. Pure.
enum StarttlsResult { waiting, success, failed }

StarttlsResult classifyStarttlsReply(string command) @safe pure nothrow @nogc {
    if (command == "670") return StarttlsResult.success;
    if (command == "691") return StarttlsResult.failed;
    return StarttlsResult.waiting;
}

@("classifyStarttlsReply maps 670/691")
unittest {
    assert(classifyStarttlsReply("670") == StarttlsResult.success);
    assert(classifyStarttlsReply("691") == StarttlsResult.failed);
    assert(classifyStarttlsReply("NOTICE") == StarttlsResult.waiting);
    assert(classifyStarttlsReply("001") == StarttlsResult.waiting);
}

/// Sends `STARTTLS` and waits ≤ `timeout` for `670`, queueing every other
/// server line into `preTlsLines`. Throws `DialFailed("starttls", …)` on
/// `691`/`421` or timeout.
private void awaitStarttlsGoAhead(ref TCPConnection conn, Duration timeout, ref ubyte[] preTlsLines) {
    conn.write(cast(const(ubyte)[]) "STARTTLS\r\n");
    conn.flush();
    ubyte[STARTTLS_READ_BUFFER] buf;
    ubyte[] partial;
    immutable startMs = Clock.currTime.toUnixTime!long * 1000;
    immutable timeoutMs = timeout.total!"msecs";
    while (true) {
        const elapsed = Clock.currTime.toUnixTime!long * 1000 - startMs;
        if (elapsed >= timeoutMs) break;
        const st = conn.waitForDataEx((timeoutMs - elapsed).msecs);
        if (st == WaitForDataStatus.timeout) continue;
        if (st == WaitForDataStatus.noMoreData)
            throw new DialFailed("starttls", "Connection closed while waiting for STARTTLS reply");
        auto received = conn.read(buf[], IOMode.once);
        if (received == 0) { yield(); continue; }
        partial ~= buf[0 .. received];
        // A server that streams without line endings (or floods notices
        // instead of 670) must not grow the holder without bound: it owns
        // every IRC socket of the engine.
        if (partial.length + preTlsLines.length > MAX_PRE_TLS_BYTES)
            throw new DialFailed("starttls", "server sent over "
                ~ MAX_PRE_TLS_BYTES.to!string ~ " bytes before answering STARTTLS");
        ptrdiff_t idx;
        while ((idx = (cast(string) partial).indexOf("\n")) >= 0) {
            auto line = partial[0 .. idx + 1];
            partial   = partial[idx + 1 .. $];
            auto text = cast(string) line;
            while (text.length && (text[$ - 1] == '\n' || text[$ - 1] == '\r')) text = text[0 .. $ - 1];
            if (text.length == 0) continue;
            string verb, rest;
            ircVerb(text, verb, rest);
            auto res = classifyStarttlsReply(verb);
            if (res == StarttlsResult.failed || verb == "421")
                throw new DialFailed("starttls", "STARTTLS rejected (691 ERR_STARTTLS)");
            if (res == StarttlsResult.success) return;
            // Still waiting — NOTICE AUTH etc. belongs to the engine.
            preTlsLines ~= line.dup;
        }
    }
    throw new DialFailed("starttls", "STARTTLS timeout: no 670 RPL_STARTTLS received");
}

// ── Entry point ─────────────────────────────────────────────────────────────

private void recordAddrs(ref DialOutcome o, ref TCPConnection conn) {
    try {
        auto ra = conn.remoteAddress;
        auto la = conn.localAddress;
        o.peerIp = ra.toAddressString();
        o.localIp = la.toAddressString();
        o.peerPort = ra.port;
        o.localPort = la.port;
    } catch (Exception) {}
}

/// Expected server identity enforced DURING the handshake, before OpenSSL
/// may send any installed client certificate. One policy per fresh client
/// context; the context is discarded after the handshake, so the anchored
/// struct only needs to outlive `createTLSStreamWithTimeout`.
private struct ClientVerifyPolicy {
    import deimos.openssl.ssl : SSL_CTX;
    SSL_CTX* context;
    /// Bracket-stripped expected host, kept alive here for the handshake.
    string hostOwned;
    const(char)* hostPtr;
    size_t hostLen;
    bool hostIsIp;
    /// NUL-terminated host for `X509_check_ip_asc` when `hostIsIp`.
    string ipAscZ;
    /// Exact leaf pins (lowercase hex); empty on the PKI path.
    const(string)[] pins;
}

private __gshared int g_verifyPolicyIndex = -1;
private __gshared Object g_verifyPolicyLock;

/// Ex-data slot for the per-context verify policy. Allocated lazily:
/// OpenSSL must be initialized, which only holds after startup.
private int verifyPolicyIndex() {
    import deimos.openssl.ssl : SSL_CTX_get_ex_new_index;
    if (g_verifyPolicyIndex >= 0) return g_verifyPolicyIndex;
    synchronized (g_verifyPolicyLock) {
        if (g_verifyPolicyIndex < 0) {
            g_verifyPolicyIndex = SSL_CTX_get_ex_new_index(0, null, null, null, null);
            if (g_verifyPolicyIndex < 0)
                throw new DialFailed("tls", "TLS verify policy slot unavailable");
        }
        return g_verifyPolicyIndex;
    }
}

private bool matchHex64(string pin, ref const ubyte[32] digest) nothrow @safe {
    if (pin.length != 64) return false;
    enum digits = "0123456789abcdef";
    foreach (i, b; digest) {
        if (pin[2 * i] != digits[b >> 4] || pin[2 * i + 1] != digits[b & 15]) return false;
    }
    return true;
}

private bool checkPolicyHost(X509* cert, const(ClientVerifyPolicy)* policy) nothrow @trusted {
    import deimos.openssl.x509v3 : X509_check_host, X509_check_ip_asc, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
    if (policy.hostLen == 0 || cert is null) return false;
    int ok;
    if (policy.hostIsIp)
        ok = X509_check_ip_asc(cert, policy.ipAscZ.ptr, 0);
    else
        ok = X509_check_host(cert, policy.hostPtr, policy.hostLen,
            X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, null);
    return ok == 1;
}

/// OpenSSL verify callback: enforce PKI and hostname, or an explicitly
/// pinned leaf, DURING the handshake. A pinned leaf replaces hostname
/// and chain trust (private roots stay dialable), but nothing
/// above the leaf can smuggle identity bytes out: any depth-0 mismatch
/// aborts before the client Certificate message. Fail-closed throughout.
private extern(C) int clientVerifyCallback(int preverifyOk, X509_STORE_CTX* store) nothrow @trusted {
    import deimos.openssl.evp : EVP_sha256;
    import deimos.openssl.ssl : SSL_get_SSL_CTX, SSL_CTX_get_ex_data, SSL_get_ex_data_X509_STORE_CTX_idx;
    import deimos.openssl.x509 : X509_digest;
    import deimos.openssl.x509_vfy : X509_STORE_CTX_get_current_cert, X509_STORE_CTX_get_error_depth,
        X509_STORE_CTX_get_ex_data, X509_STORE_CTX_set_error, X509_V_ERR_APPLICATION_VERIFICATION,
        X509_V_ERR_CERT_CHAIN_TOO_LONG, X509_V_OK;
    try {
        auto ssl = cast(SSL*) X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
        if (ssl is null || g_verifyPolicyIndex < 0) return 0;
        auto raw = SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), g_verifyPolicyIndex);
        if (raw is null) return 0;
        auto policy = cast(const(ClientVerifyPolicy)*) raw;
        const depth = X509_STORE_CTX_get_error_depth(store);
        if (depth < 0 || depth > 9) {
            X509_STORE_CTX_set_error(store, X509_V_ERR_CERT_CHAIN_TOO_LONG);
            return 0;
        }
        if (depth != 0) {
            // Above the leaf the exact pin decides later: an untrusted
            // intermediate must not kill a pinned handshake before the
            // leaf is seen. The PKI path keeps the default verdict.
            if (policy.pins.length) {
                X509_STORE_CTX_set_error(store, X509_V_OK);
                return 1;
            }
            return preverifyOk;
        }
        auto cert = X509_STORE_CTX_get_current_cert(store);
        if (cert is null) {
            X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }
        if (policy.pins.length) {
            ubyte[32] digest;
            uint len;
            if (X509_digest(cert, EVP_sha256(), digest.ptr, &len) != 1 || len != digest.length) {
                X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
                return 0;
            }
            bool match;
            foreach (pin; policy.pins)
                if (matchHex64(pin, digest)) { match = true; break; }
            if (!match) {
                X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
                return 0;
            }
            X509_STORE_CTX_set_error(store, X509_V_OK);
            return 1;
        }
        if (!checkPolicyHost(cert, policy)) {
            X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }
        return preverifyOk;
    } catch (Throwable) {
        return 0;
    }
}

/// Installs the during-handshake hostname/pin check on `ctx`. Must run
/// before the handshake starts; the anchored `policy` must outlive it.
private void enforceVerifiedPeer(TLSContext ctx, ref const DialRequest req, out ClientVerifyPolicy policy) {
    import vibe.stream.openssl : OpenSSLContext;
    import deimos.openssl.ssl : SSL_CTX_set_ex_data, SSL_CTX_set_verify,
        SSL_VERIFY_CLIENT_ONCE, SSL_VERIFY_PEER;
    auto ossl = cast(OpenSSLContext) ctx;
    if (ossl is null) throw new DialFailed("tls", "TLS verification requires the OpenSSL backend");
    enum ctxIdx = fieldIndexOf!(OpenSSLContext, "m_ctx");
    static assert(ctxIdx >= 0 && __traits(identifier, OpenSSLContext.tupleof[ctxIdx]) == "m_ctx");
    auto raw = ossl.tupleof[ctxIdx];
    const expected = stripHostBrackets(req.host);
    if (!expected.length) throw new DialFailed("tls", "TLS verification requires a host");
    policy.context = raw;
    policy.hostOwned = expected;
    policy.hostPtr = policy.hostOwned.ptr;
    policy.hostLen = policy.hostOwned.length;
    policy.hostIsIp = isIpLiteral(expected);
    if (policy.hostIsIp) policy.ipAscZ = expected ~ '\0';
    policy.pins = req.trustedServerFingerprints;
    if (SSL_CTX_set_ex_data(raw, verifyPolicyIndex(), cast(void*) &policy) != 1)
        throw new DialFailed("tls", "TLS verify policy could not be installed");
    SSL_CTX_set_verify(raw, SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE, &clientVerifyCallback);
}

/// Presents the owner-authorized generation on `ctx` before the handshake,
/// after the verified context is configured. Throws `DialFailed("tls", …)`;
/// never substitutes another auth mechanism or retries with other material.
private void installClientCertificate(TLSContext ctx, ref const DialRequest req) {
    import vibe.stream.openssl : OpenSSLContext;
    auto ossl = cast(OpenSSLContext) ctx;
    if (ossl is null) throw new DialFailed("tls", "client identity requires the OpenSSL backend");
    enum ctxIdx = fieldIndexOf!(OpenSSLContext, "m_ctx");
    static assert(ctxIdx >= 0 && __traits(identifier, OpenSSLContext.tupleof[ctxIdx]) == "m_ctx");
    try {
        useCertificate(ossl.tupleof[ctxIdx], req.tag.userId, req.tag.networkId,
            req.tag.certificateGeneration, req.certificateEnvelope);
    } catch (CertIdentityException e) {
        // Vault messages are codes plus at most the generation: safe to relay.
        throw new DialFailed("tls", "client identity rejected: " ~ e.msg);
    } catch (Exception) {
        throw new DialFailed("tls", "client identity installation failed");
    }
}

private TLSContext clientTlsContext(ref const DialRequest req) {
    auto ctx = createTLSContext(TLSContextKind.client);
    // Pin mode intentionally accepts self-signed leaves at handshake time.
    // The exact leaf allowlist is enforced before returning the socket.
    ctx.peerValidationMode = req.verifyServerCertificates && !req.trustedServerFingerprints.length
        ? TLSPeerValidationMode.trustedCert : TLSPeerValidationMode.none;
    if (req.verifyServerCertificates && !req.trustedServerFingerprints.length) {
        import vibe.stream.openssl : OpenSSLContext;
        import deimos.openssl.ssl : SSL_CTX_set_default_verify_paths;
        auto ossl = cast(OpenSSLContext) ctx;
        if (ossl is null) throw new DialFailed("tls", "TLS verification requires the OpenSSL backend");
        // As with captureTlsInfo, pin the private backend field by name.
        enum ctxIdx = fieldIndexOf!(OpenSSLContext, "m_ctx");
        static assert(ctxIdx >= 0 && __traits(identifier, OpenSSLContext.tupleof[ctxIdx]) == "m_ctx");
        if (SSL_CTX_set_default_verify_paths(ossl.tupleof[ctxIdx]) != 1)
            throw new DialFailed("tls", "TLS system trust roots could not be loaded");
    }
    return ctx;
}

/// Enforce the actual leaf policy before exposing any application stream.
/// SNI is not an identity assertion: PKI always checks the configured target.
private void verifyPeer(ref const DialRequest req, TLSStream stream) {
    import vibe.stream.openssl : OpenSSLStream;
    import deimos.openssl.x509 : X509_digest;
    import deimos.openssl.x509v3 : X509_check_host, X509_check_ip_asc, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
    import deimos.openssl.evp : EVP_sha256;
    auto ossl = cast(OpenSSLStream) stream;
    if (ossl is null) throw new DialFailed("tls", "TLS verification requires the OpenSSL backend");
    auto cert = ossl.peerCertificateX509;
    if (cert is null) throw new DialFailed("tls", "TLS peer certificate missing");
    if (req.trustedServerFingerprints.length) {
        ubyte[32] digest;
        uint length;
        if (X509_digest(cert, EVP_sha256(), digest.ptr, &length) != 1 || length != digest.length)
            throw new DialFailed("tls", "TLS peer SHA-256 digest failed");
        char[64] hex;
        enum digits = "0123456789abcdef";
        foreach (i, b; digest) {
            hex[2 * i] = digits[b >> 4];
            hex[2 * i + 1] = digits[b & 15];
        }
        foreach (pin; req.trustedServerFingerprints)
            if (pin == hex[]) return;
        throw new DialFailed("tls", "TLS leaf fingerprint not trusted (SHA-256 " ~ hex[].idup ~ ")");
    }
    const host = stripHostBrackets(req.host);
    const matches = isIpLiteral(host)
        ? X509_check_ip_asc(cert, host.toStringz, 0)
        : X509_check_host(cert, host.ptr, host.length, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, null);
    if (matches != 1)
        throw new DialFailed("tls", "TLS certificate does not match configured host");
}

/// Close raw transport before TLS cleanup; no new upstream writes are allowed.
private void closeOutcome(ref DialOutcome o) nothrow {
    bool closed;
    try { o.conn.close(); closed = !o.conn.connected; } catch (Throwable) {}
    bool tlsDone = o.tls is null;
    if (o.tls !is null) {
        try {
            import vibe.stream.openssl : OpenSSLStream;
            auto stream = cast(OpenSSLStream) o.tls;
            if (stream !is null) { stream.abort(); tlsDone = true; }
        } catch (Throwable) {}
    }
    o.terminalTransport = closed && tlsDone && !o.unresolvedHandshake;
}

/// Runs the requested protocol on the freshly connected `o.conn`:
/// `tcp_open`, then STARTTLS and/or the TLS handshake (SNI `req.sni`).
/// On failure closes everything and throws `DialFailed("starttls"|"tls", …)`;
/// the failed TLS session is never retried.
private void negotiate(ref DialRequest req, ref DialOutcome o, EventSink emit) {
    scope (failure) closeOutcome(o);
    recordAddrs(o, o.conn);
    if (emit !is null) emit(EventLine("tcp_open", "", o.peerIp, o.localIp, o.peerPort, o.localPort));

    if (req.tls == "starttls") {
        report(emit, "starttls", "");
        try {
            awaitStarttlsGoAhead(o.conn, req.starttlsTimeoutMs.msecs, o.preTlsLines);
        } catch (DialFailed e) {
            throw e;
        } catch (Exception e) {
            // A reset or write error mid-STARTTLS is a STARTTLS failure of
            // this address, not a failed TCP connect.
            throw new DialFailed("starttls", e.msg);
        }
    }
    if (req.tls == "implicit" || req.tls == "starttls") {
        if (req.tls == "implicit") report(emit, "tls", "");
        bool handshakeTerminal;
        try {
            auto tlsCtx = clientTlsContext(req);
            // Verified context first (PKI/hostname and exact pin checked
            // during the handshake), then the client identity: rejection
            // happens before a single identity byte reaches the peer.
            ClientVerifyPolicy* policy;
            if (req.certificateEnvelope.length) {
                policy = new ClientVerifyPolicy;
                enforceVerifiedPeer(tlsCtx, req, *policy);
                installClientCertificate(tlsCtx, req);
            }
            o.tls = createTLSStreamWithTimeout(o.conn, tlsCtx, stripHostBrackets(req.sni),
                req.tlsTimeoutMs.msecs, req.hasProxy && req.proxy.provider == "nordvpn", &handshakeTerminal, policy);
            if (req.verifyServerCertificates) {
                verifyPeer(req, o.tls);
                o.tlsVerified = true;
            }
        } catch (Exception e) {
            o.unresolvedHandshake = !handshakeTerminal;
            throw new DialFailed("tls", e.msg);
        }
        o.tlsInfo = captureTlsInfo(o.tls, req.tag.name);
    }
}

/// How far a failed protocol attempt got; the furthest is the one reported.
private int failureDepth(string phase) @safe pure nothrow @nogc {
    return phase == "tls" ? 2 : phase == "starttls" ? 1 : 0;
}

/// Direct dial: race TCP over the vetted addresses, then run the requested
/// protocol on the winner. A winner that fails STARTTLS/TLS is closed and
/// the race reruns over the addresses not yet tried, so a TLS-ready
/// address of the other family (or a second A/AAAA record) still connects
/// when the first one accepts TCP but drops the handshake. Each address is
/// tried to completion at most once per dial, each step within the existing
/// connect/TLS/STARTTLS timeouts; plain TCP ends at the first connect.
private DialOutcome dialDirect(ref DialRequest req, Duration connectTimeout, EventSink emit) {
    const egressLabel = req.bindIp6.length > 0 ? "ipv6:" ~ req.bindIp6 : "direct";
    bool terminalResolution;
    const candidates = directCandidates(req.host, req.port, egressLabel, req.addressFamily, emit, terminalResolution);
    auto spent = new bool[candidates.length];
    immutable raceStartMs = Clock.currTime.toUnixTime!long * 1000;
    DialFailed furthest;
    size_t protocolFailures = 0;
    bool terminalTcp;
    while (true) {
        auto won = raceDirectTcp(req.host, req.port, candidates, spent, req.bindIp6, egressLabel,
            connectTimeout, emit);
        if (!won.ok) { terminalTcp = won.terminalFailure; break; }
        spent[won.index] = true;
        DialOutcome o;
        o.conn = won.conn;
        try {
            negotiate(req, o, emit);
            return o;
        } catch (DialFailed e) {
            protocolFailures++;
            if (furthest is null || failureDepth(e.phase) > failureDepth(furthest.phase)) furthest = e;
            size_t left = 0;
            foreach (s; spent) if (!s) left++;
            report(emit, "attempt_fail", candidates[won.index].ip ~ " via " ~ egressLabel ~ ": "
                ~ (e.phase == "starttls" ? "STARTTLS" : "TLS") ~ " failed: " ~ e.msg
                ~ (left ? " — trying the next address." : "."));
            if (left == 0) break;
        }
    }
    if (furthest !is null) {
        if (protocolFailures == 1) throw furthest;
        throw new DialFailed(furthest.phase, furthest.msg ~ " (" ~ protocolFailures.to!string
            ~ " addresses failed " ~ (furthest.phase == "starttls" ? "STARTTLS" : "TLS") ~ ")");
    }
    const tookMs = Clock.currTime.toUnixTime!long * 1000 - raceStartMs;
    report(emit, "attempt_fail", "No address for " ~ req.host ~ " answered via " ~ egressLabel
        ~ " (" ~ (tookMs / 1000).to!string ~ "s).");
    auto failure = new DialFailed("tcp", "All connection attempts failed for " ~ req.host ~ ":" ~ req.port.to!string);
    failure.terminalDnsTcp = terminalTcp && terminalResolution;
    throw failure;
}

/// Performs one dial exactly as requested. Emits `EVENT`s through `emit`
/// as each phase happens; throws `DialFailed` (phase + verbatim reason)
/// on any failure, after closing whatever it opened.
DialOutcome dialUpstream(ref DialRequest req, EventSink emit) {
    try req.validateTransport();
    catch (Exception e) { throw new DialFailed("bad_request", e.msg); }
    // No capable holder, no identity bytes: fail before any socket, never
    // downgrade to an unattested stream with the same envelope.
    if (req.certificateEnvelope.length && !certificateCapable())
        throw new DialFailed("tls", "holder cannot present client certificates");
    const target = stripHostBrackets(req.host);
    const connectTimeout = req.connectTimeoutMs.msecs;
    if (!req.hasProxy) return dialDirect(req, connectTimeout, emit);

    // One CONNECT with the hostname: the exit resolves it (see
    // socks5ConnectViaProxy). The engine already emitted the `attempt`
    // line for proxied dials; on failure it composes `attempt_fail`.
    {
        string[] resolved;
        if (!isIpLiteral(target) && !isPrivateAllowedHost(target, privateAllowHosts())) {
            DnsLookupOutcome outcome;
            foreach (a; resolveAllAddresses(target, req.port, outcome))
                if (isIpLiteral(a.ip)) resolved ~= a.ip;
        }
        const why = proxiedDialBlockReason(target, resolved, privateAllowHosts());
        if (why.length) {
            auto failure = new DialFailed("blocked", "blocked: " ~ why);
            failure.terminalTransport = true;
            throw failure;
        }
    }
    DialOutcome o;
    bool terminalClosed;
    try {
        o.conn = socks5ConnectViaProxy(req.proxy.host, req.proxy.port, req.proxy.username, req.proxy.password,
            target, req.port, connectTimeout, &terminalClosed);
    } catch (Exception e) {
        const l = e.msg.toLower();
        auto failure = new DialFailed(l.canFind("socks") ? "socks5" : "tcp", e.msg);
        failure.terminalTransport = terminalClosed;
        throw failure;
    }
    try negotiate(req, o, emit);
    catch (Exception e) {
        auto failure = cast(DialFailed) e;
        if (failure is null) failure = new DialFailed("tcp", e.msg);
        failure.terminalTransport = o.terminalTransport;
        throw failure;
    }
    return o;
}

version (HolderDialHarness) {
    /// Harness-only: makes `host` resolve to `addrs` through the real cache.
    void seedResolvedAddresses(string host, ResolvedAddr[] addrs) {
        const now = Clock.currTime.toUnixTime!long * 1000;
        synchronized (gDnsLock) cacheDnsAddresses(host, addrs, now);
    }
}

@("stripHostBrackets handles URLs and bracketed literals")
unittest {
    assert(stripHostBrackets("irc.example.org") == "irc.example.org");
    assert(stripHostBrackets("ircs://irc.example.org:6697/") == "irc.example.org");
    assert(stripHostBrackets("[2001:db8::1]:6697") == "2001:db8::1");
    assert(stripHostBrackets("[2001:db8::1]") == "2001:db8::1");
}

@("interleaveAddressFamilies alternates v6/v4")
unittest {
    auto r = interleaveAddressFamilies([
        ResolvedAddr("1.1.1.1", AddressFamily.INET), ResolvedAddr("2.2.2.2", AddressFamily.INET),
        ResolvedAddr("::1", AddressFamily.INET6)]);
    assert(r.length == 3 && r[0].ip == "::1" && r[1].ip == "1.1.1.1" && r[2].ip == "2.2.2.2");
}

@("parseAsn1GeneralizedTimeMs parses OpenSSL generalized time")
unittest {
    assert(parseAsn1GeneralizedTimeMs("20240101000000Z") == 1_704_067_200_000);
    assert(parseAsn1GeneralizedTimeMs("20240101000000.500Z") == 1_704_067_200_000);
    assert(parseAsn1GeneralizedTimeMs("240101000000Z") == 0);
    assert(parseAsn1GeneralizedTimeMs("") == 0);
}
