/// Connection lifecycle and protocol regressions, including JOIN throttling,
/// saved-channel suppression, roster convergence, services and history handoff.
/// Run with `dub run --config=connection-registration-test --compiler=ldc2`.
module connection_registration_test;

import std.stdio : stderr;
import std.conv : to;
import std.array : split;
import vibe.data.json : Json;

import ircfiber.irc.server : ConnectionServer;
import ircfiber.irc.connection : parseJoinThrottleSeconds, remainingJoinDelayMs, joinBatches,
    memberNeedsRealname, channelNeedsRealnameWho, MAX_WHO_ENRICH_ATTEMPTS,
    upsertRosterEntry, applyNamesBurst, isSaslRequiredRefusal, extractServerReason,
    saslMechanismOffered, fiberMlsBackstopChecks, fiberMlsWireChecks, servicesIdentityWireChecks,
    ircv3ProtocolChecks, recoveryRouteChecks, silentTransportRouteChecks, serverHangupRouteChecks, lastResortRouteChecks,
    sharedExitRouteChecks, serverAddressChecks, connectionBudgetChecks,
    slowdownWireChecks, membershipRecoveryWireChecks, bncAutomationWireChecks,
    holderCertificateRegistrationChecks, bncClientCertificateChecks,
    selfAwayPolicyChecks, selfAwayWireChecks, AwayLeaseState;
import ircfiber.engine.session_snapshot : historySnapshotRegressionChecks;
import ircfiber.engine.processor : historyCheckpointRegressionChecks, channelIntentRegressionChecks;
import ircfiber.irc.bnc_ownership : runBncOwnershipProtocolChecks;
import std.string : indexOf;

/// Tracks the number of passing checks.
int passed;
/// Tracks the number of failing checks.
int failed;

/// Records the outcome of a single named check.
void ok(string name, bool cond, string msg = "") {
    if (cond) {
        ++passed;
        stderr.writeln("  ✓ ", name);
    } else {
        ++failed;
        stderr.writeln("  ✗ ", name, msg.length ? " — " ~ msg : "");
    }
}

private void checkRegistrationUnderSaturation() {
    import ircfiber.irc.registry : ServerRegistry;
    import ircfiber.network_write_gate : NETWORK_WRITERS_KEY, NETWORK_WRITER_LIMIT,
        NETWORK_WRITE_EXCLUSION_KEY, NetworkWriteUnavailableException;
    import ircfiber.redis.protocol : RedisKeys;
    import ircfiber.testing.isolated_db : isolatedTestRedis;
    auto redis = isolatedTestRedis("registration with full writer ledger");
    if (redis is null) return;
    auto db = redis.getDb();
    assert(!db.exists(NETWORK_WRITERS_KEY) && !db.exists(NETWORK_WRITE_EXCLUSION_KEY),
        "registration test requires an isolated Redis with an empty writer ledger");
    scope(exit) db.del(NETWORK_WRITERS_KEY);
    foreach (i; 0 .. NETWORK_WRITER_LIMIT)
        db.sadd(NETWORK_WRITERS_KEY, "unresolved-" ~ i.to!string);

    auto registry = new ServerRegistry(redis);
    ConnectionServer server;
    server.serverId = "test-saturated-registration";
    server.bindAddress = "127.0.0.1";
    server.port = 8091;
    const key = RedisKeys.server(server.serverId);
    scope(exit) {
        db.del(key);
        db.del(RedisKeys.draining(server.serverId));
        db.srem(RedisKeys.serverList(), server.serverId);
    }
    registry.registerServer(server);
    auto registered = registry.getServer(server.serverId);
    ok("full writer ledger permits fresh registration",
        registered.serverId == server.serverId && registered.bufferOffset == 1000);

    registered.bufferOffset = 4271;
    db.hset(key, "data", registered.toJson().toString());
    server.port = 8092;
    {
        db.set(NETWORK_WRITE_EXCLUSION_KEY, "fixture-holder-fence");
        scope(exit) db.del(NETWORK_WRITE_EXCLUSION_KEY);
        bool refused;
        try registry.registerServer(server);
        catch (NetworkWriteUnavailableException e) { refused = e.code == "network_maintenance"; }
        ok("holder maintenance still blocks registry changes",
            refused && registry.getServer(server.serverId).port == 8091);
    }
    registry.registerServer(server);
    registered = registry.getServer(server.serverId);
    ok("re-registration preserves the published buffer offset",
        registered.port == 8092 && registered.bufferOffset == 4271);
    bool preserved = db.scard(NETWORK_WRITERS_KEY) == NETWORK_WRITER_LIMIT && db.ttl(NETWORK_WRITERS_KEY) == -1;
    foreach (i; 0 .. NETWORK_WRITER_LIMIT)
        preserved &= db.sisMember(NETWORK_WRITERS_KEY, "unresolved-" ~ i.to!string);
    ok("registration never consumes or expires unresolved writer evidence", preserved);
}


/// Live test of the away-lease sample script behind
/// `ircfiber.engine.state.sampleAwayLease`: lease fixtures in disposable
/// loopback Redis, verdicts out. Like the saturation check above, an absent
/// fixture URL skips (the helper prints why); an explicitly supplied but
/// unavailable fixture fails.
void checkAwayLeaseScript() {
    import ircfiber.testing.isolated_db : isolatedTestRedis;
    import ircfiber.engine.bootstrap : EngineContext;
    import ircfiber.engine.state : sampleAwayLease, sampleAwayLeaseCount;
    import ircfiber.redis.protocol : RedisKeys;
    import std.datetime : Clock;
    stderr.writeln("\n[connection.away-lease] sample script verdicts");
    auto redis = isolatedTestRedis("away lease sample script");
    if (redis is null) return;
    auto db = redis.getDb();
    EngineContext ctx;
    ctx.redis = redis;
    const owner = "11111111-2222-3333-4444-555555555555";
    const key = RedisKeys.awayClients(owner);
    // The gateway persists the whole browser profile before the final tab
    // closes. Dropping even an unrelated recognized key makes loadStrict
    // reject that account's closed-state policy.
    {
        import ircfiber.db.preferences : PreferencesRepository, UserPreferences;
        import std.uuid : randomUUID;
        import vibe.data.json : parseJsonString;
        auto uid = randomUUID();
        const prefKey = RedisKeys.userPreferences(uid.toString());
        scope (exit) db.del(prefKey);
        auto profile = UserPreferences.init.toJson();
        profile["markAwayWhenClosed"] = false;
        profile["clientPrefs"] = parseJsonString(`{"peopleSort":"recent","liquidGlass":true,"liquidGlassControls":false,"messengerMessageSound":true,"messengerPresenceSound":false}`);
        db.set(prefKey, profile.toString());
        auto saved = (new PreferencesRepository(redis)).loadStrict(uid);
        ok("gateway device fields preserve strict closed-state opt-out", !saved.markAwayWhenClosed);
    }
    scope (exit) db.del(key);
    db.del(key);
    const nowMs = Clock.currTime.toUnixTime!long * 1000;
    const live = nowMs + 120_000;
    const dead = nowMs - 120_000;
    ok("a missing lease key samples unknown, never empty", sampleAwayLease(ctx, owner) == AwayLeaseState.unknown);
    db.zadd(key, 0, "seen");
    ok("a lone sentinel samples empty", sampleAwayLease(ctx, owner) == AwayLeaseState.empty);
    foreach (untouched; ["w:u:conn-untouched", "b:u:session-untouched"]) {
        db.zadd(key, live, untouched);
        const unused = sampleAwayLeaseCount(ctx, owner);
        ok("a client nobody has used yet samples unused, still counted: " ~ untouched,
            unused.lease == AwayLeaseState.unused && unused.live == 1);
        db.zadd(key, dead, untouched);
    }
    db.zadd(key, live, "w:u:conn-untouched");
    db.zadd(key, live, "w:conn-active");
    ok("a live web client samples active", sampleAwayLease(ctx, owner) == AwayLeaseState.active);
    db.zadd(key, dead, "w:u:conn-untouched");
    db.zadd(key, dead, "w:conn-active");
    db.zadd(key, live, "b:session-attached");
    ok("a live bouncer client samples active", sampleAwayLease(ctx, owner) == AwayLeaseState.active);
    db.zadd(key, live, "w:two");
    auto sample = sampleAwayLeaseCount(ctx, owner);
    ok("minimum-client leases count web and BNC once each, not the sentinel", sample.lease == AwayLeaseState.active && sample.live == 2);
    db.zadd(key, dead, "w:two");
    db.zadd(key, dead, "b:session-attached");
    db.zadd(key, live, "i:conn-idle");
    ok("only idle tabs sample idle", sampleAwayLease(ctx, owner) == AwayLeaseState.idle);
    db.zadd(key, live, "w:conn-stale");
    db.zadd(key, dead, "w:conn-stale");
    const staleVerdict = sampleAwayLease(ctx, owner);
    auto staleScore = db.zscore(key, "w:conn-stale");
    ok("expired leases prune inline and never outvote a live idle tab",
        staleVerdict == AwayLeaseState.idle
        && (staleScore.empty || staleScore.frontIsNull));
    db.zadd(key, dead, "i:conn-idle");
    ok("all leases expired samples empty", sampleAwayLease(ctx, owner) == AwayLeaseState.empty);
    db.del(key);
    db.zadd(key, live, "w:conn-untracked");
    ok("live leases without the sentinel sample unknown",
        sampleAwayLease(ctx, owner) == AwayLeaseState.unknown);
}

void main() {
    stderr.writeln("\n[connection.registration] admin surface contract");

    // ── JOIN-throttle parsing (SuperNETs 421) ────────────────────────────
    // Wire text captured from openwater.supernets.org 2026-09-05:
    //   421 <nick> JOIN :You must be connected for at least 5 seconds
    //   before you can use this command
    ok("throttle parser reads the SuperNETs window",
        parseJoinThrottleSeconds(
            "You must be connected for at least 5 seconds before you can use this command") == 5);
    ok("throttle parser honours a longer server window",
        parseJoinThrottleSeconds(
            "You must be connected for at least 30 seconds before you can use this command") == 30);
    ok("throttle parser ignores a real unknown-command 421",
        parseJoinThrottleSeconds("Unknown command") == 0);
    ok("throttle parser ignores the phrase without a number",
        parseJoinThrottleSeconds("You must be connected for at least a while") == 0);
    ok("throttle parser clamps an absurd window",
        parseJoinThrottleSeconds("connected for at least 99999 seconds") == 600);
    // The retry waits out the server's window measured from the connect,
    // not from the moment the 421 arrived.
    ok("retry delay covers the remaining window",
        remainingJoinDelayMs(6, 900_100, 900_000) == 5_900);
    ok("retry delay is zero once the window elapsed",
        remainingJoinDelayMs(6, 907_000, 900_000) == 0);

    // Auto-joins go out as one comma-joined JOIN per line, so a server that
    // rate-limits per command answers once instead of once per channel.
    ok("nine channels ride one JOIN",
        joinBatches(["#a", "#b", "#c", "#d", "#e", "#f", "#g", "#h", "#i"]).length == 1);
    ok("the batch is comma-joined in order",
        joinBatches(["#zod", "#bowlcut", "#dev"])[0] == "#zod,#bowlcut,#dev");
    ok("MaxJoins limits a line, never the set of attempted channels",
        joinBatches(["#a", "#b", "#c"], 400, 2) == ["#a,#b", "#c"]
        && joinBatches(["#a", "#b", "#c"], 4, 2) == ["#a", "#b", "#c"]);
    ok("empty names never produce a stray comma",
        joinBatches(["#a", "", "#b"])[0] == "#a,#b");
    ok("no channels means no command",
        joinBatches([]).length == 0);
    // 512-byte IRC lines: split rather than truncate, and never lose a name.
    {
        string[] many;
        foreach (i; 0 .. 60) many ~= "#channel" ~ to!string(i);
        auto b = joinBatches(many);
        ok("a long channel list splits into several lines", b.length > 1);
        bool allShort = true;
        size_t names = 0;
        foreach (line; b) {
            if (line.length > 400) allShort = false;
            names += line.split(",").length;
        }
        ok("every batch stays inside the line limit", allShort);
        ok("splitting keeps every channel", names == many.length,
            "got " ~ to!string(names));
    }

    // 4. fromJson tolerates legacy snapshots without the key (older admin
    //    SPA build that doesn't know about this field yet) — graceful
    //    degradation. The admin SPA can then re-fetch the new shape
    //    on its next refresh.
    auto legacy = Json.emptyObject;
    legacy["serverId"] = "ovh";
    legacy["bindAddress"] = "0.0.0.0";
    legacy["isHealthy"] = true;
    auto s4 = ConnectionServer.fromJson(legacy);
    ok("fromJson tolerates missing registrationUnavailableFor key",
        s4.registrationUnavailableFor.length == 0,
        "got len=" ~ to!string(s4.registrationUnavailableFor.length));

    // ── Realname-probe termination (SuperNets WHO/WHOIS flood) ───────────
    // The engine used to ask SuperNets for realnames forever: a user whose
    // realname equals their nick is deliberately not stored in `realnames`
    // (the UI would double-print it), so `bare !in realnames` stayed true
    // and the 60 s sweep re-sent `WHO #chan` every minute for the life of
    // the connection. `realnameProbed` records that the server answered.
    stderr.writeln("\n[connection.realnames] probe termination");

    ok("a stored realname needs no probe",
        !memberNeedsRealname("nick", ["nick": "Real Name"], null));
    ok("an unprobed nick needs a probe",
        memberNeedsRealname("nick", null, null));
    // The regression: pre-fix there was no probed set, so this member kept
    // its channel "needing WHO" on every sweep, forever.
    ok("a realname identical to the nick stops asking once answered",
        !memberNeedsRealname("nick", null, ["nick": true]));
    ok("prefix + userhost-in-names forms fold to the same nick",
        !memberNeedsRealname("@nick!user@host", null, ["nick": true]));

    ok("a fully resolved roster needs no WHO",
        !channelNeedsRealnameWho(["@a!u@h", "b"], ["b": "Bee"], ["a": true], 0));
    ok("an unresolved member triggers a WHO",
        channelNeedsRealnameWho(["a"], null, null, 0));
    // A server that answers WHO but omits members (or never sends 315)
    // cannot keep the sweep alive past the cap.
    ok("the attempt cap stops the sweep",
        !channelNeedsRealnameWho(["a"], null, null, MAX_WHO_ENRICH_ATTEMPTS));
    ok("an empty channel needs no WHO",
        !channelNeedsRealnameWho([], null, null, 0));

    // ── Channel roster identity (#tclmafia showed two Zodiacs) ───────────
    // The member list carried `Zodiac` AND `Zodiac_` for one person. The
    // roster on the held connection held four entries for that member: the
    // bare nick from our JOIN echo, two hostmask forms straddling an ident
    // change (`~Zodiac` → `~Zodiac_`), and the nick from before a 433
    // fallback, six hours stale. 353 only ever appended, so nothing could
    // remove any of them.
    stderr.writeln("\n[connection.roster] one member, one entry");

    /// Whether `roster` names `nick` (entries here carry no mode prefix).
    bool names(string[] roster, string nick) {
        foreach (e; roster) {
            const bang = e.indexOf("!");
            if ((bang > 0 ? e[0 .. bang] : e) == nick) return true;
        }
        return false;
    }

    const cloak = "@m4rrk4b62eyterscuiypip5ub6.gangnet.ru";
    string[] folded;
    foreach (e; ["Zodiac_", "Zodiac_!~Zodiac" ~ cloak, "Zodiac_!~Zodiac_" ~ cloak])
        folded = upsertRosterEntry(folded, e, "rfc1459");
    ok("every spelling of one member folds to a single entry",
        folded == ["Zodiac_!~Zodiac_" ~ cloak], "got: " ~ folded.to!string);
    ok("a bare JOIN echo does not deop a member the server gave status",
        upsertRosterEntry(["@pyylmao"], "pyylmao", "rfc1459") == ["@pyylmao"]);
    ok("a newly stated prefix is adopted and the hostmask survives",
        upsertRosterEntry(["kernelstub!~k@host"], "@kernelstub", "rfc1459")
            == ["@kernelstub!~k@host"]);
    ok("casemapping decides what counts as one member",
        upsertRosterEntry(["a[b"], "a{b", "rfc1459").length == 1
        && upsertRosterEntry(["a[b"], "a{b", "ascii").length == 2);
    ok("a trailing underscore is a different member, not a duplicate",
        upsertRosterEntry(["Zodiac"], "Zodiac_", "rfc1459").length == 2);

    string[] held;
    foreach (e; ["root!~root@cd42.gangnet.ru",
                 "Zodiac!~Zodiac@q6hg.gangnet.ru",
                 "kernelstub",
                 "Zodiac_",
                 "Zodiac_!~Zodiac" ~ cloak])
        held = upsertRosterEntry(held, e, "rfc1459");
    ok("the stale nick and the live one are two members until a resync",
        held.length == 4 && names(held, "Zodiac") && names(held, "Zodiac_"),
        "got: " ~ held.to!string);

    string[] burst;
    foreach (e; ["root!~root@cd42.gangnet.ru",
                 "kernelstub!~kernelstub@gt3t.gangnet.ru",
                 "Zodiac_!~Zodiac_" ~ cloak])
        burst = upsertRosterEntry(burst, e, "rfc1459");
    auto rebased = applyNamesBurst(held, burst);
    ok("a completed NAMES drops the member the server no longer names",
        !names(rebased, "Zodiac"), "got: " ~ rebased.to!string);
    ok("the members the server did name survive the re-baseline",
        rebased.length == 3 && names(rebased, "Zodiac_")
        && names(rebased, "root") && names(rebased, "kernelstub"),
        "got: " ~ rebased.to!string);
    ok("an empty burst never wipes a roster",
        applyNamesBurst(held, []) == held);

    // ── SASL-required refusals (irc.libera.chat, 2026-10-26) ─────────────
    // Wire text captured through the prod egresses. The engine retried the
    // gate for 11 h because it read as neither a ban nor a throttle; the
    // account-exempt K-line read as a ban and host-banned the exit for
    // every network, including ones that log in.
    stderr.writeln("\n[connection.sasl-gate] refusal classification");
    const liberaGate = "Closing Link: 2a02:6ea0:d406:3::e012 (SASL authentication to a NickServ "
        ~ "account with a verified email address is required to connect from your current network. "
        ~ "Please see https://libera.chat/guides/sasl for configuration assistance.)";
    const liberaSaslKline = "You are banned from this server- SASL authentication to a verified "
        ~ "NickServ account is required. Refer to https://libera.chat/guides/sasl and email "
        ~ "bans@libera.chat when resolved. (2026/10/26 17.02)";
    const liberaBotKline = "You are banned from this server- Your bot is not permitted to connect to "
        ~ "Libera Chat. Please email bans@libera.chat if you think this network ban was set in error. "
        ~ "(2026/10/26 17.03)";
    ok("Libera's per-network gate demands SASL", isSaslRequiredRefusal(liberaGate));
    ok("Libera's account-exempt K-line demands SASL", isSaslRequiredRefusal(liberaSaslKline));
    ok("a K-line that SASL cannot lift is not a SASL demand", !isSaslRequiredRefusal(liberaBotKline));
    ok("UnrealIRCd's require-authentication wording demands SASL",
        isSaslRequiredRefusal("You need to authenticate via SASL to use this server"));
    ok("a failed SASL login is not a SASL demand",
        !isSaslRequiredRefusal("SASL authentication failed"));
    ok("empty text is not a SASL demand", !isSaslRequiredRefusal(""));

    stderr.writeln("\n[connection.reason] server reason extraction");
    ok("a Solanum Closing Link yields its parenthesised reason",
        extractServerReason(liberaGate).length > 0
        && extractServerReason(liberaGate)[0 .. 4] == "SASL"
        && extractServerReason(liberaGate)[$ - 1] == '.',
        "got: " ~ extractServerReason(liberaGate));
    ok("a 465 ban text yields no reason, not its trailing timestamp",
        extractServerReason(liberaSaslKline) == "", "got: " ~ extractServerReason(liberaSaslKline));
    ok("an InspIRCd Closing link yields the bracketed reason, not the hostmask",
        extractServerReason("Closing link: (~u@1.2.3.4) [Registration timeout]") == "Registration timeout");
    ok("an InspIRCd quit drops the Quit: prefix",
        extractServerReason("Closing link: (~u@1.2.3.4) [Quit: bye]") == "bye");
    ok("an UnrealIRCd bracketed address keeps the parenthesised reason",
        extractServerReason("Closing Link: [1.2.3.4] (Too many unknown connections from your IP)")
            == "Too many unknown connections from your IP");
    ok("a quit reason is unwrapped", extractServerReason("Closing Link: 1.2.3.4 (Quit: bye)") == "bye");
    ok("a reason with its own parentheses stays whole",
        extractServerReason("Closing Link: host (Banned (spam))") == "Banned (spam)");

    stderr.writeln("\n[connection.sasl-mechs] offered mechanism check");
    const liberaMechs = "ECDSA-NIST256P-CHALLENGE,EXTERNAL,PLAIN,SCRAM-SHA-512";
    ok("Libera offers PLAIN", saslMechanismOffered(liberaMechs, "PLAIN"));
    ok("Libera does not offer SCRAM-SHA-256", !saslMechanismOffered(liberaMechs, "SCRAM-SHA-256"));
    ok("a prefix of an offered mechanism is not offered", !saslMechanismOffered(liberaMechs, "SCRAM-SHA"));
    ok("mechanism names compare case-insensitively", saslMechanismOffered("plain,external", "PLAIN"));
    ok("an unstated list means try it", saslMechanismOffered("", "SCRAM-SHA-256"));

    // ── FIBERMLS outbound discovery backstop (CTCP probe spam) ───────────
    // Old tabs, native clients and the msg path share one validated,
    // per-recipient queue. The wire half runs a real localhost fake ircd
    // and prints every line the client wrote to it.
    stderr.writeln("\n[connection.fibermls] outbound discovery backstop");
    foreach (check; fiberMlsBackstopChecks()) ok(check.name, check.passed);
    string[] wire;
    foreach (check; fiberMlsWireChecks(wire)) ok(check.name, check.passed);
    import std.array : replace;
    foreach (line; wire) stderr.writeln("    wire> ", line.replace("\x01", "^A"));

    // ── Engine-observed services identity (Anope UI step 1) ──────────────
    // A localhost fake ircd: the observed account comes only from server
    // statements, every socket and every attach gets a fresh epoch.
    stderr.writeln("\n[connection.services] observed account and connection epoch");
    string[] servicesWire;
    foreach (check; servicesIdentityWireChecks(servicesWire)) ok(check.name, check.passed);
    foreach (line; servicesWire) stderr.writeln("    wire> ", line);
    stderr.writeln("\n[connection.ircv3] protocol behavior");
    string[] ircv3Wire;
    foreach (check; ircv3ProtocolChecks(ircv3Wire)) ok(check.name, check.passed);
    foreach (line; ircv3Wire) stderr.writeln("    wire> ", line);
    foreach (check; recoveryRouteChecks()) ok(check.name, check.passed);
    foreach (check; silentTransportRouteChecks()) ok(check.name, check.passed);
    foreach (check; serverHangupRouteChecks()) ok(check.name, check.passed);
    stderr.writeln("\n[connection.last-resort] DigitalOcean after every other route, never after a live-session ban");
    import ircfiber.testing.isolated_db : isolatedTestRedis;
    foreach (check; lastResortRouteChecks(isolatedTestRedis("last-resort session bans"))) ok(check.name, check.passed);
    stderr.writeln("\n[connection.tls] holder capability and registration gate");
    foreach (check; holderCertificateRegistrationChecks()) ok(check.name, check.passed);
    stderr.writeln("\n[connection.client-certs] identity policy, adoption and rotation");
    foreach (check; bncClientCertificateChecks()) ok(check.name, check.passed);
    stderr.writeln("\n[connection.self-away] last-client away policy and wire behavior");
    foreach (check; selfAwayPolicyChecks()) ok(check.name, check.passed);
    string[] selfAwayWire;
    foreach (check; selfAwayWireChecks(selfAwayWire)) ok(check.name, check.passed);
    import std.array : replace;
    foreach (line; selfAwayWire) stderr.writeln("    wire> ", line.replace("\x01", "^A"));
    stderr.writeln("\n[connection.slowdown] shared admission, channel suppression and confirmed JOINs");
    string[] slowdownWire;
    foreach (check; slowdownWireChecks(slowdownWire)) ok(check.name, check.passed);
    foreach (line; slowdownWire) stderr.writeln("    wire> ", line);
    stderr.writeln("\n[connection.membership] unrecorded channels are recovered from the server");
    string[] capacityWire;
    foreach (check; membershipRecoveryWireChecks(capacityWire)) ok(check.name, check.passed);
    foreach (line; capacityWire) stderr.writeln("    capacity wire> ", line);
    stderr.writeln("\n[connection.automation] owning-engine channel automation");
    string[] bncAutomationWire;
    foreach (check; bncAutomationWireChecks(bncAutomationWire)) ok(check.name, check.passed);
    foreach (line; bncAutomationWire) stderr.writeln("    automation wire> ", line);
    stderr.writeln("\n[connection.shared-exits] connections per exit address, bans on addresses and waiting for a route");
    foreach (check; sharedExitRouteChecks()) ok(check.name, check.passed);
    {
        // On macOS eventcore crashes when one collection releases a hundred
        // fixture handles. Release what the checks so far left behind.
        import core.memory : GC;
        import core.time : msecs;
        import vibe.core.core : sleep;
        GC.collect();
        sleep(1.msecs);
    }
    foreach (check; serverAddressChecks(isolatedTestRedis("server addresses"))) ok(check.name, check.passed);
    foreach (check; connectionBudgetChecks(isolatedTestRedis("IRC connection limits"))) ok(check.name, check.passed);
    checkAwayLeaseScript();
    checkRegistrationUnderSaturation();
    historySnapshotRegressionChecks();
    historyCheckpointRegressionChecks();
    channelIntentRegressionChecks();
    runBncOwnershipProtocolChecks();
    stderr.writeln("\n[", passed, " passed, ", failed, " failed]");
    // Fixture clients still hold sockets. The runtime's final collection would
    // close them after the event driver is gone and crash a passing run.
    core.stdc.stdlib.exit(failed > 0 ? 1 : 0);
}

import core.stdc.stdlib;
