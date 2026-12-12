/**
 * irc-fiber-holder — owns every IRC TCP/SOCKS5/TLS socket for one engine
 * and relays plaintext IRC bytes to it over unix/TCP streams, so the
 * engine can be hot-swapped without the IRC server noticing.
 *
 * Daemon: `irc-fiber-holder` (env `IRCFIBER_SERVER_ID` required,
 * `IRCFIBER_HOLDER_ADDR`, `IRCFIBER_HOLDER_TOKEN`, …; see protocol.d).
 * Client: `--check` (HELLO+STATUS, exit 0/1 — healthcheck), `--status`,
 * `--list` — dial `IRCFIBER_HOLDER_ADDR` with a 3 s timeout.
 */
module holder.app;

// META replacement creates short-lived JSON trees; do not wait for the
// runtime's default 2x live-heap growth before collecting in a capped process.
extern(C) __gshared string[] rt_options = ["gcopt=heapSizeFactor:1.2"];

import core.stdc.stdlib : exit;
import core.time : msecs, seconds;
import std.stdio : stderr, stdout, writeln;
import vibe.core.core : exitEventLoop, runApplication, runEventLoop, sleep;
import vibe.core.net : TCPConnection;
import vibe.data.json : Json;
import ircfiber.async : safeFiberRun;
import ircfiber.logging : logJsonMap;
import ircfiber.term_signal : installTermSignalFlag, termSignal;
import holder.ipc : HolderConfig, HolderServer, configFromEnv, connectHolderAddr;
import holder.dial : dnsCacheStats, DNS_CACHE_TTL_MS, DNS_CACHE_MAX_ADDRESSES;
import holder.protocol;
import holder.held : HeldMemoryCounters, HeldQueueCounters, sampleHeldMemory;
import ircfiber.runtime_memory : sampleRuntimeMemory, runtimeMemorySampleJson, compactRuntimeDiagnosticJson;
import ircfiber.runtime_diagnostic : RuntimeDiagnosticWriter, DiagnosticStatus, DiagnosticAdmission,
    runtimeDiagnosticDefaultPath;

/// EX_CONFIG: misconfiguration the operator must fix.
private enum EXIT_CONFIG = 78;
/// Client-side timeout for `--check` / `--status` / `--list`.
private enum CLIENT_TIMEOUT = 3.seconds;
/// Free GC heap above which idle pools are handed back (and only if it is also
/// several times the live heap); bursts leave far more than this behind.
private enum ulong GC_RELEASE_FREE_BYTES = 256UL * 1024 * 1024;
private enum ulong GC_RELEASE_FREE_TO_USED = 4;
private enum long GC_RELEASE_COOLDOWN_MS = 5 * 60 * 1000;

/// Collects and returns whole idle GC pools to the OS when free heap dominates.
/// `lastMs` is the monotonic time of the previous attempt; at most one attempt
/// per cooldown even when fragmentation keeps pools from being released.
private void releaseIdleGcPools(ref long lastMs) {
    import core.memory : GC;
    import core.time : MonoTime;
    import std.conv : to;
    const before = GC.stats();
    if (before.freeSize < GC_RELEASE_FREE_BYTES || before.freeSize < GC_RELEASE_FREE_TO_USED * before.usedSize)
        return;
    const nowMs = (MonoTime.currTime - MonoTime.zero).total!"msecs";
    if (lastMs != 0 && nowMs - lastMs < GC_RELEASE_COOLDOWN_MS) return;
    lastMs = nowMs;
    GC.collect();
    GC.minimize();
    const after = GC.stats();
    logJsonMap("info", "holder", "Returned idle GC pools", ["event": "gc_pools_released",
        "freeBytesBefore": before.freeSize.to!string, "freeBytesAfter": after.freeSize.to!string,
        "usedBytesAfter": after.usedSize.to!string]);
}

int main(string[] args) {
    string mode;
    if (args.length > 1) mode = args[1];
    switch (mode) {
        case "":
            return runDaemon();
        case "--check":
        case "--status":
            return runClient("STATUS", mode == "--check");
        case "--list":
            return runClient("LIST", false);
        default:
            stderr.writeln("usage: irc-fiber-holder [--check|--status|--list]");
            return 64;
    }
}

private HolderConfig loadConfigOrExit() {
    HolderConfig cfg;
    try cfg = configFromEnv();
    catch (Exception e) {
        stderr.writeln("irc-fiber-holder: ", e.msg);
        exit(EXIT_CONFIG);
    }
    return cfg;
}

private int runDaemon() {
    auto cfg = loadConfigOrExit();
    if (cfg.serverId.length == 0) {
        stderr.writeln("irc-fiber-holder: ", ENV_SERVER_ID, " is required");
        return EXIT_CONFIG;
    }
    if (cfg.tokenRequired && cfg.token.length == 0) {
        stderr.writeln("irc-fiber-holder: ", ENV_TOKEN, " is required for a tcp:// address");
        return EXIT_CONFIG;
    }
    auto server = new HolderServer(cfg);
    RuntimeDiagnosticWriter diagnosticWriter;
    try {
        import std.process : environment;
        diagnosticWriter = new RuntimeDiagnosticWriter(
            environment.get("IRCFIBER_RUNTIME_MEMORY_PATH", runtimeDiagnosticDefaultPath));
    } catch (Exception) {
        logJsonMap("warn", "holder", "Runtime diagnostic writer unavailable",
            ["event": "memory_diagnostic_unavailable", "reason": "worker_start_failed"]);
    }
    // A stuck disk call must not delay holder exit or trigger a second owner.
    scope(exit) if (diagnosticWriter !is null) diagnosticWriter.mailbox.stop(0.msecs);
    installTermSignalFlag();
    int rc = 0;
    safeFiberRun("holder_main", "", {
        try server.start();
        catch (Exception e) {
            logJsonMap("error", "holder", "Cannot listen", ["addr": cfg.addrText, "error": e.msg, "event": "listen_fail"]);
            rc = 1;
            exitEventLoop();
            return;
        }
        // Independent of IPC, Redis and exporters. The shared sampler reads
        // bounded procfs/GC diagnostics only; it never initializes large pools.
        safeFiberRun("holder_memory_sampler", "", {
            // A relay backlog can grow the GC pool by hundreds of MiB that the
            // runtime keeps as free heap after the burst. Return whole idle
            // pools to the OS only when free clearly dominates live data, and
            // at most every five minutes, so steady relaying pays no extra pause.
            long lastMinimizeMs;
            while (termSignal() == 0) {
                try {
                    import std.json : JSONValue;
                    auto sample = sampleRuntimeMemory();
                    auto diagnostic = runtimeMemorySampleJson(sample);
                    auto counters = sampleHeldMemory();
                    auto owners = JSONValue.emptyObject;
                    static foreach (i; 0 .. HeldMemoryCounters.tupleof.length)
                        owners[__traits(identifier, HeldMemoryCounters.tupleof[i])] =
                            JSONValue(counters.tupleof[i]);
                    owners["retiringEntries"] = JSONValue(counters.tombstones);
                    owners["tombstones"] = JSONValue(cast(ulong) server.tinyTombstones());
                    owners["members"] = counters.openMembersKnown == counters.liveEntries
                        ? JSONValue(counters.metaMembersKnown) : JSONValue(null);
                    owners["membersAvailable"] = JSONValue(counters.openMembersKnown == counters.liveEntries);
                    diagnostic["holderOwners"] = owners;
                    const dns = dnsCacheStats();
                    auto dnsJson = JSONValue.emptyObject;
                    dnsJson["entries"] = JSONValue(cast(ulong) dns.entries);
                    dnsJson["capacity"] = JSONValue(cast(ulong) dns.capacity);
                    dnsJson["maxAddressesPerEntry"] = JSONValue(cast(ulong) DNS_CACHE_MAX_ADDRESSES);
                    dnsJson["ttlMs"] = JSONValue(DNS_CACHE_TTL_MS);
                    diagnostic["holderDnsCache"] = dnsJson;
                    auto queues = JSONValue.emptyObject;
                    auto lanes = server.runtimeQueues();
                    foreach (lane; 0 .. 3) {
                        auto queue = JSONValue.emptyObject;
                        static foreach (i; 0 .. HeldQueueCounters.tupleof.length)
                            queue[__traits(identifier, HeldQueueCounters.tupleof[i])] = JSONValue(lanes[lane].tupleof[i]);
                        queue["oldestUnprogressedBacklogAtMs"] = lanes[lane].oldestUnprogressedBacklogAtMs > 0
                            ? JSONValue(lanes[lane].oldestUnprogressedBacklogAtMs) : JSONValue(null);
                        queues[["relay", "outbound", "pong"][lane]] = queue;
                    }
                    diagnostic["holderQueues"] = queues;
                    DiagnosticStatus writerStatus;
                    if (diagnosticWriter !is null && diagnosticWriter.mailbox.tryStatus(writerStatus)) {
                        import std.conv : to;
                        import ircfiber.runtime_diagnostic : DiagnosticWriteResult;
                        auto file = JSONValue.emptyObject;
                        file["state"] = JSONValue(!writerStatus.written ? "unavailable" :
                            writerStatus.lastResult == DiagnosticWriteResult.written
                                ? "observed_write" : "stale");
                        file["lastResult"] = JSONValue(writerStatus.lastResult.to!string);
                        file["lastWrittenAtMs"] = writerStatus.written ? JSONValue(writerStatus.lastWrittenAtMs) : JSONValue(null);
                        static foreach (name; ["accepted", "coalesced", "written", "failures", "pendingBytes", "inFlightBytes"])
                            file[name] = JSONValue(__traits(getMember, writerStatus, name));
                        diagnostic["diagnosticFile"] = file;
                    }
                    auto encoded = compactRuntimeDiagnosticJson(diagnostic);
                    if (diagnosticWriter !is null &&
                        diagnosticWriter.mailbox.tryPublish(encoded) != DiagnosticAdmission.queued)
                        logJsonMap("warn", "holder", "Runtime diagnostic not admitted",
                            ["event": "memory_diagnostic_unavailable", "reason": "mailbox_not_admitted"]);
                    logJsonMap("info", "holder", "Runtime memory sample", diagnostic, true);
                    releaseIdleGcPools(lastMinimizeMs);
                } catch (Exception) {
                    logJsonMap("warn", "holder", "Runtime memory sample unavailable",
                        ["event": "memory_sample_unavailable", "reason": "sampling_error"]);
                }
                sleep(30.seconds);
            }
        });
        while (termSignal() == 0) sleep(100.msecs);
        // In-loop shutdown: QUIT every open session, give the servers a
        // moment to close, then leave. This is a full reconnect event for
        // the engine — holder restarts are planned maintenance only.
        logJsonMap("warn", "holder", "Holder stopping — quitting every held connection",
            ["signal": termSignal() == 15 ? "SIGTERM" : "SIGINT", "event": "shutdown"]);
        server.quitAll();
        sleep(1.seconds);
        server.stop();
        exitEventLoop();
    });
    runApplication();
    return rc;
}

/// Sends `HELLO` then `request` over one control session and prints the
/// `OK` payload. Returns the process exit code.
private int runClient(string request, bool check) {
    auto cfg = loadConfigOrExit();
    int rc = 1;
    safeFiberRun("holder_main", "", {
        scope (exit) exitEventLoop();
        try {
            auto conn = connectHolderAddr(cfg.addr.toNetworkAddress(true), CLIENT_TIMEOUT);
            scope (exit) conn.close();
            conn.readTimeout = CLIENT_TIMEOUT;
            auto hello = HelloRequest(PROTO_VERSION, cfg.serverId, "cli-" ~ cfg.buildShort, cfg.token);
            auto reply = roundTrip(conn, "HELLO " ~ hello.toJson().toString());
            if (reply.type != Json.Type.object) return;
            reply = roundTrip(conn, request);
            if (reply.type != Json.Type.object) return;
            writeln(reply.toString());
            stdout.flush();
            rc = 0;
        } catch (Exception e) {
            stderr.writeln("irc-fiber-holder: ", e.msg);
        }
    });
    runEventLoop();
    return rc;
}

/// Writes one request line, reads one response line; returns the `OK`
/// payload or `Json(null)` after printing an `ERR` to stderr.
private Json roundTrip(ref TCPConnection conn, string line) {
    import vibe.data.json : parseJsonString;
    import vibe.stream.operations : readLine;
    conn.write(cast(const(ubyte)[]) (line ~ "\n"));
    conn.flush();
    auto resp = cast(string) readLine(conn, MAX_RESPONSE, "\n");
    if (resp.length >= 3 && resp[0 .. 3] == "OK ") return parseJsonString(resp[3 .. $]);
    stderr.writeln("irc-fiber-holder: ", resp);
    return Json(null);
}
