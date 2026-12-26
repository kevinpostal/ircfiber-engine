/// Standalone integration test for the event processor's per-owner ordering
/// and flood throughput.
///
/// Many owners each get a burst of PRIVMSGs, interleaved round-robin on the
/// one shared `EngineEventChannel`, as a flood in a channel every user shares
/// would arrive. The real `startEventProcessor` runs against real Redis and
/// Mongo. Asserted, whatever the processor's internal parallelism:
///   - every event reaches its owner's user stream and its network's Redis
///     scrollback, exactly once;
///   - within one owner, stream order == input order and eids strictly rise
///     (the gateway drops live frames with `eid <= lastDeliveredEid`);
///   - all eids are distinct;
///   - the live channel of one owner carries every frame, eids rising;
///   - a burst of own joins, then of departures, is stored for every channel;
///   - a piece of `!ansi` art in a channel FLOOD_OWNERS users share reaches
///     each of them whole, in order and under their own network name.
/// The measured rates are printed as `[bench]` (informational).
///
/// Requires the local Redis (6379) and MongoDB (27017) of the dev stack.
/// Env: IRCFIBER_REDIS_URL (default redis://127.0.0.1:6379),
///      PROCESSOR_TEST_MONGO_URL (default mongodb://127.0.0.1:27017/ircfiber_processortest).
/// Run with: `make -f Makefile.engine processor-shard-test`.
module processor_shard_test;

import core.stdc.stdlib : _Exit;
import core.time : MonoTime, msecs, seconds;
import std.algorithm : reverse;
import std.conv : to;
import std.format : format;
import std.process : environment;
import std.stdio : stderr, stdout, writeln;
import std.uuid : UUID, randomUUID;

import ircfiber.engine.event_channel : EngineEventChannel;
import vibe.core.core : runApplication, runTask, sleep;
import vibe.data.bson : Bson;
import vibe.data.json : Json, parseJsonString;
import vibe.db.redis.redis : RedisSubscriber;

import ircfiber.db.messages : MessageRepository;
import ircfiber.db.mongo : AppMongoConnection;
import ircfiber.db.network : NetworkRepository;
import ircfiber.engine.bootstrap : EngineContext;
import ircfiber.engine.processor : startEventProcessor;
import ircfiber.irc.manager : ConnectionManager;
import ircfiber.irc.parser : parseIRCLineNamed;
import ircfiber.models.irc_event : IRCRawEvent;
import ircfiber.models.network : NetworkConfig;
import ircfiber.redis.protocol : RedisKeys;
import ircfiber.storage.buffer : BufferManager;
import ircfiber.storage.redis : RedisStorage, stopEventSubscriber;

/// Tracks the number of passing checks.
int passed;
/// Tracks the number of failing checks.
int failed;

/// Records the outcome of a single named check.
void check(string name)(bool cond, string msg = "") {
    if (cond) {
        ++passed;
        stderr.writeln("  ✓ ", name);
    } else {
        ++failed;
        stderr.writeln("  ✗ ", name, msg.length ? " — " ~ msg : "");
    }
}

enum SERVER_ID = "processor-shard-test";
enum MONGO_DB = "ircfiber_processortest";
enum OWNERS = 24;
enum EVENTS_PER_OWNER = 400;
enum FLOOD_OWNERS = 200;
enum FLOOD_LINES = 150;

/// Engine context the processor fiber runs against (outlives `run`).
EngineContext g_ctx;
/// Every frame published on owner 0's live channel.
string[] published;
/// Listener on that channel (module-level: see processor_ctcp_test).
RedisSubscriber g_sub;

struct Owner {
    UUID userId;
    string uid;
    string nid;
    string network;
    string[] ids; /// ev.id in input order
}

/// A new user with one network, managed but never dialled.
Owner addOwner(ConnectionManager mgr, string network) {
    NetworkConfig cfg;
    cfg.id = randomUUID();
    cfg.name = network;
    cfg.host = "irc.invalid"; // a network without one is not managed
    cfg.port = 6667;
    cfg.nick = "me";
    Owner o;
    o.userId = randomUUID();
    o.uid = o.userId.toString();
    o.nid = cfg.id.toString();
    o.network = network;
    mgr.addNetwork(cfg, o.userId);
    return o;
}

/// Every row in any Redis scrollback list of the network.
string[] scrollbackRows(RedisStorage redis, string networkId) {
    auto db = redis.getDb();
    string[] keys;
    foreach (k; db.keys("scrollback:*" ~ networkId ~ "*")) keys ~= k.idup;
    string[] rows;
    foreach (k; keys)
        foreach (r; db.lrange(k, 0, -1)) rows ~= r.idup;
    return rows;
}

/// The user's stream, oldest first.
string[] streamRowsOldestFirst(RedisStorage redis, string userId) {
    string[] rows;
    foreach (r; redis.getDb().lrange(RedisKeys.userStream(userId), 0, -1)) rows ~= r.idup;
    reverse(rows);
    return rows;
}

/// Stream rows of all owners, in one round trip: polling must not take the
/// event loop from the processor it measures.
long totalStreamed(RedisStorage redis, const Owner[] owners) {
    string[] keys;
    foreach (ref o; owners) keys ~= RedisKeys.userStream(o.uid);
    auto total = redis.getDb().eval!string(
        "local n = 0 for _, key in ipairs(KEYS) do n = n + redis.call('LLEN', key) end return tostring(n)",
        keys, string[].init);
    return total.front.to!long;
}

/// Hands `built[owner][line]` to the processor, owners interleaved as in a
/// flood of a channel they all share, and waits until every event is in its
/// owner's stream. Returns the stream rows then present.
long feed(EngineEventChannel events, RedisStorage redis, const Owner[] owners, IRCRawEvent[][] built) {
    const lines = built[0].length;
    // put() blocks (yielding) while the channel is full, so run it as its own
    // fiber and let the main fiber poll for completion.
    bool producerDone;
    runTask(() nothrow {
        try {
            foreach (n; 0 .. lines)
                foreach (own; built)
                    events.put(own[n]);
        } catch (Exception e) {
            try stderr.writeln("producer crashed: ", e.msg); catch (Exception) {}
        }
        producerDone = true;
    });
    long streamed;
    const deadline = MonoTime.currTime + 150.seconds;
    while (MonoTime.currTime < deadline) {
        streamed = totalStreamed(redis, owners);
        if (producerDone && streamed >= owners.length * lines) break;
        sleep(10.msecs);
    }
    return streamed;
}

/// GURU's `!ansi` in a channel FLOOD_OWNERS users share: every session parses
/// its own copy of each line, and every copy is stored and streamed.
void artFlood(ConnectionManager mgr, EngineEventChannel events, RedisStorage redis) {
    stderr.writeln("\n[art flood] ", FLOOD_LINES, " lines to ", FLOOD_OWNERS, " owners");
    enum SENT_AT_MS = 1_798_157_914_000L; // the lines' own `time` tag
    const piece = randomUUID().toString();
    string row;
    foreach (x; 0 .. 80) row ~= format("\x03%02d,%02d▀", 2 + x % 14, 2 + (x * 3) % 14);

    Owner[] owners;
    foreach (i; 0 .. FLOOD_OWNERS) owners ~= addOwner(mgr, "ArtNet" ~ i.to!string);
    scope (exit) foreach (ref o; owners) cleanup(redis, o);

    auto built = new IRCRawEvent[][](FLOOD_OWNERS, FLOOD_LINES);
    const parseStarted = MonoTime.currTime;
    foreach (n; 0 .. FLOOD_LINES) {
        const line = format("@time=2026-12-25T00:18:34.000Z;msgid=flood-%s-%d;account=GURU "
            ~ ":GURU!guru@guru.example PRIVMSG #support :%s %d", piece, n, row, n);
        foreach (i, ref o; owners) {
            // Each session reads the line off its own socket, then stamps the
            // server time and the author's status (PersistentIRCClient).
            auto ev = parseIRCLineNamed(line.idup, o.network, o.nid);
            ev.timestampMs = SENT_AT_MS;
            ev.addTag("from_mode", "@");
            ev.channel = "#support";
            o.ids ~= ev.id;
            built[i][n] = ev;
        }
    }
    const processStarted = MonoTime.currTime;
    const streamed = feed(events, redis, owners, built);
    const done = MonoTime.currTime;

    enum COPIES = FLOOD_OWNERS * FLOOD_LINES;
    const parseUs = (processStarted - parseStarted).total!"usecs";
    const processUs = (done - processStarted).total!"usecs";
    stderr.writeln(format("[bench] art flood: parse %.1f µs/copy, processed %d copies/s, end to end %d copies/s",
        parseUs / double(COPIES), streamed * 1_000_000 / processUs,
        streamed * 1_000_000 / (parseUs + processUs)));

    bool complete = true, ordered = true, rising = true, attributed = true;
    bool[string] ids;
    foreach (ref o; owners) {
        auto stored = scrollbackRows(redis, o.nid);
        reverse(stored);
        foreach (rows; [stored, streamRowsOldestFirst(redis, o.uid)]) {
            if (rows.length != FLOOD_LINES) {
                complete = false;
                continue;
            }
            long prev = 0;
            foreach (n, r; rows) {
                auto j = parseJsonString(r);
                const id = j["i"].get!string;
                const eid = j["eid"].get!long;
                ids[id] = true;
                if (id != o.ids[n]) ordered = false;
                if (eid <= prev) rising = false;
                if (j["network"].get!string != o.network) attributed = false;
                prev = eid;
            }
        }
    }
    check!("art: every owner has every line in scrollback and stream")(complete, streamed.to!string);
    check!("art: both keep input order")(ordered);
    check!("art: eids strictly increase within every owner")(rising);
    check!("art: every copy has an id of its own")(ids.length == COPIES, ids.length.to!string);
    check!("art: every row carries its owner's network name")(attributed);
    auto storedRow = parseJsonString(scrollbackRows(redis, owners[0].nid)[0]);
    auto liveRow = parseJsonString(streamRowsOldestFirst(redis, owners[0].uid)[$ - 1]);
    bool agree = true;
    string difference;
    foreach (key, want; ["n": "GURU", "x": row ~ " " ~ (FLOOD_LINES - 1).to!string, "ch": "#support",
            "fm": "@", "m": format("flood-%s-%d", piece, FLOOD_LINES - 1)]) {
        if (storedRow[key] == Json(want) && liveRow[key] == Json(want)) continue;
        agree = false;
        difference ~= key ~ "=" ~ storedRow[key].toString() ~ " / " ~ liveRow[key].toString() ~ "; ";
    }
    check!("art: scrollback row and live frame agree on the message")(agree, difference);
}

void cleanup(RedisStorage redis, ref Owner o) {
    try {
        auto db = redis.getDb();
        db.hdel(RedisKeys.networkAssignments(), o.nid);
        string[] keys;
        foreach (pattern; ["scrollback:*" ~ o.nid ~ "*", "dedup:*" ~ o.nid ~ "*"])
            foreach (k; db.keys(pattern)) keys ~= k.idup;
        keys ~= RedisKeys.userStream(o.uid);
        foreach (k; keys) db.del(k);
    } catch (Exception e) {
        stderr.writeln("cleanup (redis): ", e.msg);
    }
    try {
        AppMongoConnection.getDb()["messages"].deleteMany(Bson(["networkId": Bson(o.nid)]));
        AppMongoConnection.getDb()["networks"].deleteMany(Bson(["id": Bson(o.nid)]));
    } catch (Exception e) {
        stderr.writeln("cleanup (mongo): ", e.msg);
    }
}

int run() {
    stderr.writeln("Event processor shard/throughput integration suite");

    const redisUrl = environment.get("IRCFIBER_REDIS_URL", "redis://127.0.0.1:6379");
    RedisStorage redis;
    RedisStorage subRedis;
    try {
        redis = new RedisStorage();
        redis.connectFromUrl(redisUrl);
        redis.ping();
        subRedis = new RedisStorage();
        subRedis.connectFromUrl(redisUrl);
    } catch (Exception e) {
        stderr.writeln("FATAL: Redis unavailable: ", e.msg);
        return 2;
    }
    try {
        AppMongoConnection.connect(environment.get("PROCESSOR_TEST_MONGO_URL",
            "mongodb://127.0.0.1:27017/" ~ MONGO_DB), MONGO_DB);
        AppMongoConnection.getDb()["messages"].findOne(Bson(["_id": Bson("__probe__")]));
    } catch (Exception e) {
        stderr.writeln("FATAL: MongoDB unavailable: ", e.msg);
        return 2;
    }

    auto events = EngineEventChannel.create();
    auto mgr = new ConnectionManager(events, redis, SERVER_ID, null);

    Owner[] owners;
    foreach (i; 0 .. OWNERS) owners ~= addOwner(mgr, "ShardNet" ~ i.to!string);

    g_ctx.connManager = mgr;
    g_ctx.redis = redis;
    g_ctx.bufferManager = new BufferManager(redis);
    g_ctx.messageRepo = new MessageRepository();
    g_ctx.networkRepo = new NetworkRepository(redis);
    g_ctx.eventChannel = events;
    g_ctx.localServer.serverId = SERVER_ID;

    g_sub = subRedis.getClient().createSubscriber();
    g_sub.subscribe(RedisKeys.events(owners[0].uid));
    g_sub.listen((string channel, string message) @safe nothrow { published ~= message; });

    runTask(() nothrow {
        try startEventProcessor(g_ctx);
        catch (Exception e) {
            try stderr.writeln("processor crashed: ", e.msg); catch (Exception) {}
        }
    });

    // Build every event up front so timing covers the processor only.
    auto built = new IRCRawEvent[][](OWNERS);
    foreach (i, ref o; owners) {
        foreach (n; 0 .. EVENTS_PER_OWNER) {
            auto ev = parseIRCLineNamed(
                ":flood!u@h PRIVMSG #flood :line " ~ i.to!string ~ "-" ~ n.to!string,
                o.network, o.nid);
            ev.channel = "#flood";
            o.ids ~= ev.id;
            built[i] ~= ev;
        }
    }

    const expected = cast(long) OWNERS * EVENTS_PER_OWNER;
    const started = MonoTime.currTime;
    const streamed = feed(events, redis, owners, built);
    const elapsedMs = (MonoTime.currTime - started).total!"msecs";
    const rate = elapsedMs > 0 ? expected * 1000.0 / elapsedMs : 0.0;
    stderr.writeln("[bench] ", streamed, " events in ", elapsedMs, " ms = ",
        cast(long) rate, " ev/s");
    // Let in-flight tails (Mongo writes, late frames) land.
    sleep(500.msecs);

    stderr.writeln("\n[completeness] every event stored once");
    bool allComplete = true;
    string completeMsg;
    foreach (i, ref o; owners) {
        const sr = redis.getDb().llen(RedisKeys.userStream(o.uid));
        const sb = scrollbackRows(redis, o.nid).length;
        if (sr != EVENTS_PER_OWNER || sb != EVENTS_PER_OWNER) {
            allComplete = false;
            completeMsg ~= "owner " ~ i.to!string ~ " stream=" ~ sr.to!string
                ~ " scrollback=" ~ sb.to!string ~ "; ";
        }
    }
    check!("every owner has exactly EVENTS_PER_OWNER stream rows and scrollback rows")(
        allComplete, completeMsg);

    stderr.writeln("\n[order] per-owner order and eids");
    bool orderOk = true;
    bool eidsRise = true;
    string orderMsg;
    bool[long] seen;
    bool distinct = true;
    foreach (i, ref o; owners) {
        auto rows = streamRowsOldestFirst(redis, o.uid);
        if (rows.length != o.ids.length) {
            orderOk = false;
            orderMsg ~= "owner " ~ i.to!string ~ " rows=" ~ rows.length.to!string ~ "; ";
            continue;
        }
        long prev = 0;
        foreach (k, r; rows) {
            auto j = parseJsonString(r);
            if (j["i"].get!string != o.ids[k]) {
                if (orderOk) orderMsg ~= "owner " ~ i.to!string ~ " row " ~ k.to!string ~ " out of order; ";
                orderOk = false;
            }
            const eid = j["eid"].get!long;
            if (eid <= prev) {
                if (eidsRise) orderMsg ~= "owner " ~ i.to!string ~ " eid not rising at " ~ k.to!string ~ "; ";
                eidsRise = false;
            }
            prev = eid;
            if (eid in seen) distinct = false;
            seen[eid] = true;
        }
    }
    check!("stream order equals input order for every owner")(orderOk, orderMsg);
    check!("eids strictly increase within every owner")(eidsRise, orderMsg);
    check!("all eids distinct across owners")(distinct && seen.length == expected,
        seen.length.to!string);

    stderr.writeln("\n[live] owner 0 subscriber");
    check!("owner 0 received exactly EVENTS_PER_OWNER frames")(
        published.length == EVENTS_PER_OWNER, published.length.to!string);
    bool liveRise = true;
    long prevLive = 0;
    foreach (f; published) {
        const eid = parseJsonString(f)["eid"].get!long;
        if (eid <= prevLive) liveRise = false;
        prevLive = eid;
    }
    check!("owner 0 live eids strictly increase in arrival order")(liveRise);

    stderr.writeln("\n[saved channels] every channel of a burst");
    NetworkConfig saved;
    saved.id = UUID(owners[1].nid);
    saved.name = owners[1].network;
    g_ctx.networkRepo.save(saved, owners[1].userId);
    redis.getDb().hset(RedisKeys.networkAssignments(), owners[1].nid, SERVER_ID);
    enum BURST = 20;
    void burst(string verb, bool alreadySaved) {
        foreach (n; 0 .. BURST) {
            const channel = "#burst" ~ n.to!string;
            auto ev = parseIRCLineNamed(":me!u@h " ~ verb ~ " " ~ channel, owners[1].network, owners[1].nid);
            ev.channel = channel;
            ev.channelIntentCaptured = true;
            ev.channelIntentSaved = alreadySaved;
            ev.channelIntentCaseMapping = "rfc1459";
            events.put(ev);
        }
    }
    NetworkConfig storedAfter(size_t joined, size_t left) {
        NetworkConfig row;
        foreach (_; 0 .. 100) {
            row = g_ctx.networkRepo.findByIdWithUser(saved.id).config;
            if (row.autoJoinChannels.length == joined && row.partedChannels.length == left) break;
            sleep(50.msecs);
        }
        return row;
    }
    burst("JOIN", false);
    const joinedRow = storedAfter(BURST, 0);
    check!("channels joined together are all saved")(
        joinedRow.autoJoinChannels.length == BURST, joinedRow.autoJoinChannels.to!string);
    burst("PART", true);
    const leftRow = storedAfter(0, BURST);
    check!("channels left together are all saved as left")(
        !leftRow.autoJoinChannels.length && leftRow.partedChannels.length == BURST,
        leftRow.autoJoinChannels.to!string);

    stopEventSubscriber(g_sub, RedisKeys.events(owners[0].uid));
    check!("live-channel listener stopped")(!g_sub.isListening);
    artFlood(mgr, events, redis);
    foreach (ref o; owners) cleanup(redis, o);
    bool clean = true;
    foreach (ref o; owners)
        if (scrollbackRows(redis, o.nid).length != 0
                || redis.getDb().llen(RedisKeys.userStream(o.uid)) != 0) clean = false;
    check!("Redis scrollback and user streams cleaned up")(clean);

    writeln("\n", passed, " passed, ", failed, " failed");
    return failed == 0 ? 0 : 1;
}

int main() {
    runTask(() nothrow {
        int rc = 1;
        try rc = run();
        catch (Throwable e) {
            try stderr.writeln("FATAL: ", e.msg); catch (Exception) {}
            rc = 1;
        }
        try { stdout.flush(); stderr.flush(); } catch (Exception) {}
        // The processor fiber loops forever, so the event loop never drains;
        // leave without runtime teardown.
        _Exit(rc);
    });
    runApplication();
    return 1;
}
