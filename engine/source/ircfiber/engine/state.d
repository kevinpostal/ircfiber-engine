module ircfiber.engine.state;

import vibe.core.core : runTask, sleep;
import vibe.core.log;
import vibe.data.json : Json;
import core.time : seconds;
import std.datetime : Clock;
import std.string : startsWith;
import std.uni : toLower;

import ircfiber.engine.bootstrap : EngineContext;
import ircfiber.models.network : Network;
import ircfiber.redis.protocol : RedisKeys, NetworkStateSnapshot,
    RetryStatus, FailInfoSnapshot, TlsInfo, PROTOCOL_VERSION;
import ircfiber.irc.mls_peer : IrcPrefix, canonicalNetworkKey, normalizeFiberChannel, parseFullPrefix;
import ircfiber.irc.connection : EgressSlotView, egressLocations, egressSlotViews,
    refreshEgressState, servicesAccountStateName,
    AwayLeaseState, AwayPolicy, AWAY_IDLE_TEXT;
import ircfiber.irc.egress_catalog : ExitLocation;
import ircfiber.db.preferences : PreferencesRepository;
import ircfiber.redis.away_leases : AWAY_LEASE_SAMPLE_LUA, AWAY_LEASE_SAMPLE_VERBOSE_LUA;
import std.conv : to;
import std.string : strip;
import std.uuid : UUID, parseUUID;

/// Samples one owner's client lease: unknown/active/idle/empty. Throws on
/// Redis failure or an out-of-contract verdict; callers treat that as
/// unknown (change nothing, drop the pending absence, retry next pass).
/// Public for the registration harness's live script test.
AwayLeaseState sampleAwayLease(ref EngineContext ctx, string owner) {
    auto db = ctx.redis.getDb();
    auto reply = db.eval!string(AWAY_LEASE_SAMPLE_LUA, [RedisKeys.awayClients(owner)]);
    if (reply.empty) throw new Exception("empty away-lease sample reply");
    const verdict = reply.front.idup;
    switch (verdict) {
        case "unknown": return AwayLeaseState.unknown;
        case "active": return AwayLeaseState.active;
        case "idle": return AwayLeaseState.idle;
        case "empty": return AwayLeaseState.empty;
        default: throw new Exception("out-of-contract away-lease verdict: " ~ verdict);
    }
}

/// Counted lease sample: the verdict plus the live member count backing
/// minimum-client policies (simple_away MinClients). Same failure contract
/// as `sampleAwayLease`: throws, and the caller degrades the owner to
/// unknown for the pass. `live` is -1 only when the verdict itself is
/// out of contract (never on a valid sample — a valid sample always
/// carries a count, 0 for unknown/empty).
struct AwayLeaseSample {
    AwayLeaseState lease;
    long live;
}

AwayLeaseSample sampleAwayLeaseCount(ref EngineContext ctx, string owner) {
    auto db = ctx.redis.getDb();
    auto reply = db.eval!string(AWAY_LEASE_SAMPLE_VERBOSE_LUA, [RedisKeys.awayClients(owner)]);
    if (reply.empty) throw new Exception("empty away-lease sample reply");
    const row = reply.front.idup;
    import std.string : indexOf;
    const space = row.indexOf(' ');
    if (space <= 0) throw new Exception("missing away-lease count");
    const verdict = row[0 .. space];
    const live = row[space + 1 .. $].to!long;
    if (live < 0) throw new Exception("invalid away-lease count");
    AwayLeaseSample sample;
    switch (verdict) {
        case "unknown": sample.lease = AwayLeaseState.unknown; break;
        case "active": sample.lease = AwayLeaseState.active; break;
        case "idle": sample.lease = AwayLeaseState.idle; break;
        case "empty": sample.lease = AwayLeaseState.empty; break;
        default: throw new Exception("out-of-contract away-lease verdict: " ~ verdict);
    }
    sample.live = live;
    return sample;
}

/// One writer per IRC connection: sample each distinct owner's lease once and
/// drive that owner's connected networks through
/// `PersistentIRCClient.applyAwayLeaseSample`. Runs inside the periodic
/// snapshot pass (10 s), not per message or per network, and never scans the
/// global client lists — only this engine's own connected networks. Failed
/// reads, unavailable ownership and unknown tracking leave status unchanged
/// (pending absences reset) for the next pass. No unload handler, no daemon.
private void sampleAwayLeases(ref EngineContext ctx, Network[] networks) {
    UUID[][string] netsByOwner;
    foreach (net; networks) {
        if (!net.isConnected) continue;
        auto client = ctx.connManager.getClient(net.config.id);
        if (client is null) continue;
        const owner = ctx.connManager.getOwnerId(net.config.id);
        if (!owner.length) {
            client.applyAwayLeaseSample("", AwayLeaseState.unknown, 0, null);
            continue;
        }
        netsByOwner[owner] ~= net.config.id;
    }
    foreach (owner, ids; netsByOwner) {
        AwayLeaseState lease = AwayLeaseState.unknown;
        long live = -1;
        try {
            const sample = sampleAwayLeaseCount(ctx, owner);
            lease = sample.lease;
            live = sample.live;
        } catch (Exception e) {
            logWarn("Away lease sample failed, leaving status unchanged: %s", e.msg);
        }
        // The owner's closed-state policy, loaded at most once per pass and
        // only when a confirmed transition actually needs it — never per
        // message or per network. A failed load degrades this owner to
        // unknown for the pass.
        const at = Clock.currTime;
        const nowMs = at.toUnixTime!long * 1000 + at.fracSecs.total!"msecs";
        AwayPolicy policy;
        bool loaded, failed;
        AwayPolicy getPolicy() {
            if (failed) throw new Exception("away policy unavailable");
            if (!loaded) {
                try {
                    const prefs = (new PreferencesRepository(ctx.redis)).loadStrict(parseUUID(owner));
                    const text = prefs.bncAwayMessage.strip();
                    policy = AwayPolicy(prefs.markAwayWhenClosed, text.length ? text : AWAY_IDLE_TEXT);
                    loaded = true;
                } catch (Exception e) {
                    failed = true;
                    logWarn("Away policy unavailable, leaving status unchanged: %s", e.msg);
                    throw e;
                }
            }
            return policy;
        }
        foreach (id; ids) {
            try {
                if (auto client = ctx.connManager.getClient(id))
                    client.applyAwayLeaseSample(owner, lease, nowMs, &getPolicy, live);
            } catch (Exception e) {
                logWarn("Failed to apply away lease for network %s: %s",
                    id.toString(), e.msg);
            }
        }
    }
}
private void runSafeTask(void delegate() dg) {
    runTask(() nothrow {
        try {
            dg();
        } catch (Exception e) {
            logError("Task crashed: %s", e.msg);
        }
    });
}

/// Starts the periodic state snapshot task.
void startStateSnapshotter(ref EngineContext ctx) {
    runSafeTask({
        while (true) {
            try {
                writeStateSnapshots(ctx);
            } catch (Exception e) {
                logError("State snapshotter error: %s", e.msg);
            }
            sleep(10.seconds);
        }
    });
}

/// Writes state snapshots for all networks to Redis.
void writeStateSnapshots(ref EngineContext ctx) {
    auto serverId = ctx.localServer.serverId;
    // Egress slots + location catalog for `GET /api/egress`. Done here
    // because this task is off every connection fiber: refreshEgressState()
    // shells out to each slot's tailscaled.
    import ircfiber.irc.connection_usage : ConnectionUsage;
    auto networks = ctx.connManager.getNetworks();
    ConnectionUsage usage;
    try {
        foreach (net; networks)
            if (auto client = ctx.connManager.getClient(net.config.id)) client.collectUsage(usage);
        usage.publish(ctx.redis, serverId, Clock.currTime.toUnixTime!long * 1000);
    } catch (Exception e) {
        logWarn("Failed to refresh IRC connection limits: %s", e.msg);
    }
    publishEgressState(ctx, serverId);
    sampleAwayLeases(ctx, networks);
    foreach (net; networks) {
        try {
            if (auto client = ctx.connManager.getClient(net.config.id)) {
                client.refreshCapacityWait(usage);
                client.flushHistoryCoverage();
            }
            writeStateSnapshotForNetwork(ctx, net, serverId);
        } catch (Exception e) {
            logWarn("Failed to snapshot network %s: %s", net.config.name, e.msg);
        }
    }
    // Freeze protocol version so gateways (D or future Python) can assert
    // compatibility at startup. Not yet enforced — see docs/CONTRACT.md.
    try {
        ctx.redis.getDb().set(RedisKeys.protocolVersion(), PROTOCOL_VERSION.to!string);
    } catch (Exception e) {
        logWarn("Failed to write protocol version: %s", e.msg);
    }
}

/// One slot's published state. Keys must match the gateway's reader
/// (site/backend/source/ircfiber/egress.d). `admission` is the durable
/// drain/quarantine/recovery verdict, distinct from the transport `state`.
private Json slotViewToJson(EgressSlotView v) {
    auto j = Json.emptyObject;
    j["label"] = Json(v.label);
    j["provider"] = Json(v.provider);
    j["host"] = Json(v.host);
    j["port"] = Json(cast(long) v.port);
    j["locationId"] = Json(v.locationId);
    j["hostname"] = Json(v.exitHostname);
    j["country"] = Json(v.exitCountry);
    j["countryCode"] = Json(v.exitCountryCode);
    j["city"] = Json(v.exitCity);
    j["controllable"] = Json(v.controllable);
    j["state"] = Json(v.state);
    j["activeConns"] = Json(cast(long) v.activeConns);
    j["heldUntilMs"] = Json(v.heldUntilMs);
    j["error"] = Json(v.lastError);
    j["admission"] = v.admission.toJson();
    return j;
}

@("published provider is independent of labels and retargetability")
unittest {
    EgressSlotView view;
    view.label = "nord-looking-name";
    view.provider = "mullvad";
    view.controllable = false;
    assert(slotViewToJson(view)["provider"].get!string == "mullvad");
    view.label = "mullvad-looking-name";
    view.provider = "nordvpn";
    view.controllable = true;
    assert(slotViewToJson(view)["provider"].get!string == "nordvpn");
    view.provider = "";
    assert(slotViewToJson(view)["provider"].get!string.length == 0);
}

/// The pickable location catalog as a JSON array.
private Json locationsToJson(ExitLocation[] locs) {
    auto arr = Json.emptyArray;
    foreach (l; locs) {
        auto j = Json.emptyObject;
        j["id"] = Json(l.id);
        j["country"] = Json(l.country);
        j["countryCode"] = Json(l.countryCode);
        j["city"] = Json(l.city);
        j["cityCode"] = Json(l.cityCode);
        j["relays"] = Json(cast(long) l.relays);
        arr ~= j;
    }
    return arr;
}

/// Refreshes and publishes this engine's egress slots and location catalog.
/// Slots expire after 60 s so a dead engine's exits vanish from the picker
/// instead of lingering; the catalog lives 30 min so it survives a few
/// missed refreshes. A Redis hiccup must never kill the snapshotter.
private void publishEgressState(ref EngineContext ctx, string serverId) {
    // Legacy single-engine mode has no server namespace to publish under.
    if (serverId.length == 0) return;
    try {
        refreshEgressState();
        auto slots = egressSlotViews();
        auto slotsKey = RedisKeys.egressSlots(serverId);
        bool[string] currentLabels;
        foreach (v; slots) {
            currentLabels[v.label] = true;
            ctx.redis.getDb().hset(slotsKey, v.label, slotViewToJson(v).toString());
        }
        // Prune fields for labels no longer in the pool. HSET only ever
        // adds/updates fields — without this, a label removed by a config
        // change (IRCFIBER_NORDVPN_POOL edited, engine restarted) sits in
        // the hash forever, since the key's own 60s EXPIRE keeps getting
        // pushed back by every live write below and never actually lapses.
        // Confirmed live: three same-day pool edits left 20 stale label
        // fields alongside the 10 actually configured, each shown to
        // users as a pickable "Connect via" exit that doesn't exist.
        try {
            foreach (field; ctx.redis.getDb().hkeys(slotsKey))
                if (field !in currentLabels) ctx.redis.getDb().hdel(slotsKey, field);
        } catch (Exception e) {
            logWarn("Failed to prune stale egress slot fields: %s", e.msg);
        }
        if (slots.length > 0) ctx.redis.getDb().expire(slotsKey, 60);
        auto catalogKey = RedisKeys.egressCatalog(serverId);
        auto locs = egressLocations();
        if (locs.length > 0) {
            ctx.redis.getDb().set(catalogKey, locationsToJson(locs).toString());
            ctx.redis.getDb().expire(catalogKey, 1800);
        }
    } catch (Exception e) {
        logWarn("Failed to publish egress state: %s", e.msg);
    }
}
/// Writes a state snapshot for a network (legacy non-decentralized).
void writeStateSnapshotForNetwork(ref EngineContext ctx, Network net) {
    // Legacy non-decentralized version
    writeStateSnapshotForNetwork(ctx, net, "");
}

/**
 * Write state snapshot with server attribution.
 * 
 * In decentralized mode, the serverId is included in the snapshot
 * and the Redis key is namespaced by server.
 */
void writeStateSnapshotForNetwork(ref EngineContext ctx, Network net, string serverId) {
    auto snap = NetworkStateSnapshot();
    snap.config = net.config.toPublicJson();
    snap.connected = net.isConnected;
    snap.status = net.status;
    snap.currentNick = net.currentNick.length ? net.currentNick : net.config.nick;

    // Read away status from the IRC client
    const clientForAway = ctx.connManager.getClient(net.config.id);
    if (clientForAway) {
        snap.isAway = clientForAway.getIsAway;
        snap.awayMessage = clientForAway.getAwayMessage;
    }

    auto clientForCaps = ctx.connManager.getClient(net.config.id);
    if (clientForCaps) {
        snap.caps = clientForCaps.getAckedCaps();
        snap.capValues = clientForCaps.getCapValues();
    }

    snap.ownerId = ctx.connManager.getOwnerId(net.config.id);
    snap.serverId = serverId;  // NEW: attribute to server
    snap.partedChannels = net.config.partedChannels;
    snap.updatedAt = Clock.currTime.toUnixTime!long * 1000;

    auto buffers = Json.emptyArray;
    auto serverBuf = Json.emptyObject;
    serverBuf["name"] = Json("_server");
    serverBuf["type"] = Json("server");
    serverBuf["isJoined"] = Json(true);
    buffers ~= serverBuf;

    foreach (ch; ctx.connManager.getJoinedChannels(net.config.id)) {
        auto buf = Json.emptyObject;
        buf["name"] = Json(ch.startsWith("#") ? ch.toLower() : ch);
        buf["type"] = Json("channel");
        buf["isJoined"] = Json(true);
        buffers ~= buf;
    }
    foreach (ch; net.config.partedChannels) {
        auto normalized = ch.startsWith("#") ? ch.toLower() : ch;
        bool already = false;
        foreach (ref b; buffers) {
            if (b["name"].get!string == normalized) { already = true; break; }
        }
        if (!already) {
            auto buf = Json.emptyObject;
            buf["name"] = Json(normalized);
            buf["type"] = Json("channel");
            buf["isJoined"] = Json(false);
            buffers ~= buf;
        }
    }
    auto client = ctx.connManager.getClient(net.config.id);
    if (client) {
        foreach (q; client.getQueryBuffers) {
            auto buf = Json.emptyObject;
            buf["name"] = Json(q);
            buf["type"] = Json("query");
            buf["isJoined"] = Json(true);
            buffers ~= buf;
        }
    }
    snap.buffers = buffers;

    auto topics = ctx.connManager.getChannelTopics(net.config.id);
    auto topicJson = Json.emptyObject;
    if (topics !is null) {
        foreach (k, v; topics) topicJson[k.startsWith("#") ? k.toLower() : k] = Json(v);
    }
    snap.topics = topicJson;

    auto users = ctx.connManager.getChannelUsers(net.config.id);
    auto usersJson = Json.emptyObject;
    if (users !is null) {
        foreach (k, v; users) {
            auto arr = Json.emptyArray;
            foreach (n; v) arr ~= Json(n);
            usersJson[k.startsWith("#") ? k.toLower() : k] = arr;
        }
    }
    snap.users = usersJson;

    // IRCCloud-style: send the realname cache so the frontend can render
    // <span class="author-realname"> next to the nick. Keys are bare nicks.
    auto realnames = ctx.connManager.getRealnames(net.config.id);
    auto realnamesJson = Json.emptyObject;
    if (realnames !is null) {
        foreach (k, v; realnames) realnamesJson[k] = Json(v);
    }
    snap.realnames = realnamesJson;

    // Accounts from extended-join
    auto netAccounts = ctx.connManager.getAccounts(net.config.id);
    auto accountsJson = Json.emptyObject;
    if (netAccounts !is null) {
        foreach (k, v; netAccounts) accountsJson[k] = Json(v);
    }
    snap.accounts = accountsJson;

    // draft/metadata-2 keys (`METADATA <target> <key>`): nick → {key: value}
    // and lowercase channel → {key: value}.
    {
        import ircfiber.engine.session_snapshot : nestedStringMapToJSON;
        snap.userMetadata = nestedStringMapToJSON(ctx.connManager.getUserMetadata(net.config.id));
        snap.channelMetadata = nestedStringMapToJSON(ctx.connManager.getChannelMetadata(net.config.id));
    }

    // away-notify / WHO flags: nick → away message ("" = away, no text).
    auto netAway = ctx.connManager.getAway(net.config.id);
    auto awayJson = Json.emptyObject;
    foreach (k, v; netAway) awayJson[k] = Json(v);
    snap.away = awayJson;

    // bot-mode: the nicks flagged as bots.
    auto botsJson = Json.emptyArray;
    foreach (k; ctx.connManager.getBots(net.config.id).byKey) botsJson ~= Json(k);
    snap.bots = botsJson;

    // Idents from userhost-in-names / extended-join
    auto netIdents = ctx.connManager.getIdents(net.config.id);
    auto identsJson = Json.emptyObject;
    if (netIdents !is null) {
        foreach (k, v; netIdents) identsJson[k] = Json(v);
    }
    snap.idents = identsJson;

    // Full ISUPPORT inventory (every key=value or bare flag from the
    // server's 005 replies). Surfaced to the frontend in the WS sync
    // payload so the categorised "Server features" panel can render
    // from structured data instead of re-parsing the 005 message
    // stream. Empty during the brief window between connect-start and
    // welcome — the frontend falls back to its own parsing during that
    auto clientForIsupport = ctx.connManager.getClient(net.config.id);
    if (clientForIsupport) {
        snap.isupport = clientForIsupport.getIsupport();
    }
    // Actual transport tier and observed endpoints, plus separate proxy-hop
    // metadata. A pool reservation is never active connection evidence.
    auto clientForEgress = ctx.connManager.getClient(net.config.id);
    if (clientForEgress) {
        snap.activeEgressLabel = clientForEgress.getActiveEgressLabel();
        snap.activeEgressHost = clientForEgress.getActiveEgressHost();
        snap.activeEgressIp = clientForEgress.getActiveEgressIp();
        snap.activeEgressLocation = clientForEgress.getActiveEgressLocation();
        snap.routingFallbackReason = clientForEgress.getRoutingFallbackReason();
        // Actual holder socket endpoints, not a proposed pool reservation.
        // Gate on connected so a stale pair never outlives its socket.
        if (snap.connected) {
            snap.peerIp = clientForEgress.getActivePeerIp();
            snap.localIp = clientForEgress.getActiveLocalIp();
            snap.activeRoute = clientForEgress.getActiveRoute();
            snap.observedUpstreamHost = clientForEgress.getObservedUpstreamHost();
            snap.observedUpstreamPort = clientForEgress.getObservedUpstreamPort();
            snap.observedUpstreamTls = clientForEgress.getObservedUpstreamTls();
            snap.ownPrefix = clientForEgress.getOwnPrefix();
            // Engine-observed services identity of this epoch (getters
            // export nothing without a live, attached generation).
            snap.connectionEpoch = clientForEgress.getConnectionEpoch();
            snap.servicesAccountState = servicesAccountStateName(clientForEgress.getServicesAccountState());
            snap.servicesAccount = clientForEgress.getServicesAccount();
        }
        snap.servicesAvailability = snap.connected ? clientForEgress.getServicesAvailability() : "unavailable";
        // Live-connection telemetry for the server-log header: lag
        // probe RTT, RPL_WELCOME instant and negotiated TLS details.
        snap.lagMs = clientForEgress.getLagMs();
        snap.connectedAtMs = snap.connected ? clientForEgress.getConnectedAtMs() : 0;
        snap.dataAgeSecs = clientForEgress.getDataAgeSecs();
        snap.pongAgeSecs = clientForEgress.getPongAgeSecs();
        snap.hasTlsInfo = clientForEgress.hasTlsInfo();
        snap.tlsInfo = clientForEgress.hasTlsInfo() ? clientForEgress.getTlsInfo() : TlsInfo.init;
    } else {
        // No engine client: nothing can reach this network's services.
        snap.servicesAvailability = "unavailable";
    }

    // W1-T01-rev1: structured retry + fail info from the engine's
    // (PersistentIRCClient.getRetryStatus returns
    // `Nullable!RetryStatus`) and on the snapshot
    // (NetworkStateSnapshot.retryStatus is gated by
    // `hasRetryStatus`). When the engine reports a null retry
    // (network is healthy / freshly reset), we mark the snapshot as
    // "no retry" so the WS sync payload omits the field entirely
    // rather than serialising a zero-valued `{0, 0, 0}` object that
    // would mislead the frontend's nullable check. The protocol
    // layer's `fromJson` treats a missing retryStatus field as
    // `hasRetryStatus = false` so legacy snapshots still deserialise
    // cleanly.
    auto clientForRetry = ctx.connManager.getClient(net.config.id);
    if (clientForRetry) {
        // The engine's RetryStatus (in ircfiber.irc.connection) is a
        // separate type from the protocol's RetryStatus (in
        // ircfiber.redis.protocol) — they have the same field layout
        // but live in different layers so the protocol doesn't leak
        // engine-side dependencies. Copy field-by-field here.
        auto rsNullable = clientForRetry.getRetryStatus();
        if (rsNullable.isNull) {
            // Healthy / freshly reset — mark no retry on the snapshot.
            snap.retryStatus = RetryStatus.init;
            snap.hasRetryStatus = false;
        } else {
            auto rs = rsNullable.get();
            snap.retryStatus = RetryStatus(rs.attemptCount, rs.nextRetryAtMs, rs.delayMs);
            snap.hasRetryStatus = true;
        }
        // failInfo is populated from a client-side scratch field
        // (`lastFailInfo`) that the disconnect path writes alongside
        // the legacy `lastDisconnectReason` string — see
        // connection.d emitConnectionFail. When the client is null
        // (race during engine restart) or lastFailInfo is empty
        // (network is healthy), we leave failInfo default-empty so
        // the WS sync payload omits the field.
        const fi = clientForRetry.getLastFailInfo();
        if (fi.type_.length > 0 || fi.reason.length > 0) {
            auto snapFi = FailInfoSnapshot();
            snapFi.type_ = fi.type_;
            snapFi.reason = fi.reason;
            snapFi.killedReason = fi.killedReason;
            if (fi.sslVerifyError.type != Json.Type.undefined) {
                snapFi.sslVerifyError = fi.sslVerifyError;
            }
            snap.failInfo = snapFi;
        }
    }

    // Use server-namespaced key if in decentralized mode
    if (serverId.length > 0) {
        ctx.redis.hset(RedisKeys.state(serverId, net.config.id.toString()), "data", snap.toJson().toString());
        // MLS peer presence hint, refreshed by every publication (events and
        // the heartbeat); stale entries expire, and the gateway re-verifies
        // each against both authoritative snapshots.
        string presenceKey, presenceValue;
        if (mlsPresenceEntry(snap, net.config.id.toString(), serverId, net.config.host, net.config.port,
                presenceKey, presenceValue))
            ctx.redis.getDb().setEX(presenceKey, MLS_PRESENCE_TTL_SECS, presenceValue);
    } else {
        // Legacy non-namespaced key
        ctx.redis.hset(RedisKeys.state_legacy(net.config.id.toString()), "data", snap.toJson().toString());
    }
}

/// Lifetime of an MLS peer presence locator; the 10 s heartbeat refreshes it.
enum long MLS_PRESENCE_TTL_SECS = 30;

/// MLS peer presence locator for a namespaced snapshot: the key
/// (`RedisKeys.mlsPeerPresence` of the canonical `host:port` and the own nick
/// folded per ISUPPORT CASEMAPPING) and JSON `{networkId, serverId,
/// connectedAtMs, prefix}`. False unless the snapshot is a connected
/// generation with a full own prefix and a peer-supported CASEMAPPING.
bool mlsPresenceEntry(const ref NetworkStateSnapshot snap, string networkId, string serverId,
        string host, ushort port, out string key, out string value) {
    if (serverId.length == 0 || networkId.length == 0 || !snap.connected || snap.connectedAtMs <= 0)
        return false;
    IrcPrefix own;
    if (!parseFullPrefix(snap.ownPrefix, own)) return false;
    string mapping = "rfc1459";
    if (auto m = "CASEMAPPING" in snap.isupport)
        if ((*m).length) mapping = *m;
    if (mapping != "ascii" && mapping != "rfc1459" && mapping != "rfc1459-strict") return false;
    key = RedisKeys.mlsPeerPresence(canonicalNetworkKey(host, port), normalizeFiberChannel(own.nick, mapping));
    auto j = Json.emptyObject;
    j["networkId"] = Json(networkId);
    j["serverId"] = Json(serverId);
    j["connectedAtMs"] = Json(snap.connectedAtMs);
    j["prefix"] = Json(snap.ownPrefix);
    value = j.toString();
    return true;
}

@("mlsPresenceEntry indexes only connected, identified, namespaced generations")
unittest {
    import vibe.data.json : parseJsonString;
    NetworkStateSnapshot s;
    s.connected = true;
    s.connectedAtMs = 1_700_000_000_000;
    s.ownPrefix = "Carlo[!c@host.a";
    s.isupport = ["CASEMAPPING": "rfc1459"];
    string key, value;
    assert(mlsPresenceEntry(s, "net-1", "srv-1", "IRC.GangNet.org", 6697, key, value));
    assert(key == RedisKeys.mlsPeerPresence("irc.gangnet.org:6697", "carlo{"));
    const j = parseJsonString(value);
    assert(j["networkId"].get!string == "net-1" && j["serverId"].get!string == "srv-1");
    assert(j["connectedAtMs"].get!long == 1_700_000_000_000 && j["prefix"].get!string == "Carlo[!c@host.a");

    s.isupport = ["CASEMAPPING": "ascii"];
    assert(mlsPresenceEntry(s, "net-1", "srv-1", "irc.gangnet.org", 6697, key, value));
    assert(key == RedisKeys.mlsPeerPresence("irc.gangnet.org:6697", "carlo["));
    s.isupport = null;
    assert(mlsPresenceEntry(s, "net-1", "srv-1", "irc.gangnet.org", 6697, key, value)
        && key == RedisKeys.mlsPeerPresence("irc.gangnet.org:6697", "carlo{"), "absent CASEMAPPING is rfc1459");

    assert(!mlsPresenceEntry(s, "net-1", "", "irc.gangnet.org", 6697, key, value), "legacy snapshots are not indexed");
    auto t = s;
    t.isupport = ["CASEMAPPING": "unicode"];
    assert(!mlsPresenceEntry(t, "net-1", "srv-1", "irc.gangnet.org", 6697, key, value));
    t = s;
    t.connected = false;
    assert(!mlsPresenceEntry(t, "net-1", "srv-1", "irc.gangnet.org", 6697, key, value));
    t = s;
    t.connectedAtMs = 0;
    assert(!mlsPresenceEntry(t, "net-1", "srv-1", "irc.gangnet.org", 6697, key, value));
    t = s;
    t.ownPrefix = "Carlo";
    assert(!mlsPresenceEntry(t, "net-1", "srv-1", "irc.gangnet.org", 6697, key, value));
}
