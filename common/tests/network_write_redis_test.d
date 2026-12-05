/// Run from network_write_gate_test.py with an owned disposable Redis listener.
module network_write_redis_test;

version (NetworkWriteRedisTest):

import std.conv : to;
import std.exception : enforce;
import std.stdio : writeln;

import vibe.db.redis.redis : RedisDatabase, connectRedis;
import ircfiber.network_write_gate;

private enum fixtureKey = "irc:test:network-write:disposable";
private enum foreign = "preexisting-ack-unknown";
private enum fault = "fixture-private-error-must-not-be-logged";

private void requireRoster(RedisDatabase db, string own = null) {
    enforce(db.sisMember(NETWORK_WRITERS_KEY, foreign), "Foreign record was removed");
    enforce(db.scard(NETWORK_WRITERS_KEY) == (own.length ? 2 : 1), "Writer count changed unexpectedly");
    if (own.length) enforce(db.sisMember(NETWORK_WRITERS_KEY, own), "Uncertain own record was removed");
    enforce(db.ttl(NETWORK_WRITERS_KEY) == -1, "Retained writer records must not expire");
}

private enum CleanupFault { beforeFirst, afterFirst, both }

private void confirmedRelease(RedisDatabase db, CleanupFault mode) {
    string token;
    int executions, releases;
    networkMutationAdmittedForTest = (string id) { token = id; };
    networkWriterReleasingForTest = (string id) {
        enforce(id == token, "Release took a token not owned by this operation");
        ++releases;
        if (mode == CleanupFault.both || releases == 1) {
            if (mode == CleanupFault.afterFirst)
                enforce(db.srem(NETWORK_WRITERS_KEY, id) == 1, "Fixture could not remove owned token before losing reply");
            throw new Exception(fault);
        }
    };
    scope (exit) {
        networkMutationAdmittedForTest = null;
        networkWriterReleasingForTest = null;
    }
    const result = runNetworkWrite!int(db, (ref NetworkWriter writer) {
        ++executions;
        runNetworkRedisMutation!void(writer, (RedisDatabase store) { store.incr(fixtureKey ~ ":effects"); });
        return 42;
    });
    enforce(result == 42 && executions == 1 && db.get(fixtureKey ~ ":effects") == "1",
        "Release fault replayed the effect or masked the acknowledged result");
    enforce(releases == 2, "Confirmed cleanup must try its own token at most twice and retry once after a fault");
    requireRoster(db, mode == CleanupFault.both ? token : null);
    db.del(fixtureKey ~ ":effects");
    if (mode == CleanupFault.both) db.srem(NETWORK_WRITERS_KEY, token); // Fixture-owned only.
}

private void uncertainEffect(RedisDatabase db) {
    string token;
    int releases;
    networkMutationAdmittedForTest = (string id) { token = id; };
    networkWriterReleasingForTest = (string id) { ++releases; };
    networkRedisMutationRepliedForTest = () { throw new Exception(fault); };
    scope (exit) {
        networkMutationAdmittedForTest = null;
        networkWriterReleasingForTest = null;
        networkRedisMutationRepliedForTest = null;
    }
    // Swallow the failure inside the operation, as callers sometimes do.
    runNetworkWrite!void(db, (ref NetworkWriter writer) {
        bool failed;
        try runNetworkRedisMutation!void(writer, (RedisDatabase store) { store.incr(fixtureKey ~ ":effects"); });
        catch (NetworkWriteUnavailableException e) { failed = e.code == "network_write_incomplete"; }
        enforce(failed, "Missing effect acknowledgement did not surface as incomplete");
    });
    enforce(releases == 0 && db.get(fixtureKey ~ ":effects") == "1", "Uncertain effect was replayed or its writer was released");
    requireRoster(db, token);
    db.srem(NETWORK_WRITERS_KEY, token);
    db.del(fixtureKey ~ ":effects");
}

private void uncertainAdmission(RedisDatabase db) {
    string token;
    networkWriterAdmissionRepliedForTest = (string id) { token = id; throw new Exception(fault); };
    scope (exit) networkWriterAdmissionRepliedForTest = null;
    bool executed, refused;
    try runNetworkWrite!void(db, (ref NetworkWriter writer) { executed = true; });
    catch (NetworkWriteUnavailableException e) { refused = e.code == "network_write_unavailable"; }
    enforce(refused && !executed && token.length, "Unknown admission acknowledgement must not dispatch effects");
    requireRoster(db, token);
    db.srem(NETWORK_WRITERS_KEY, token);
}

void main(string[] args) {
    enforce(args.length == 3 && args[2].length, "Run via network_write_gate_test.py with the owned fixture marker");
    auto conn = connectRedis("127.0.0.1", args[1].to!ushort);
    scope (exit) conn.releaseUnusedConnections();
    auto db = conn.getDatabase(0);
    enforce(db.get(fixtureKey) == args[2] && db.scard(NETWORK_WRITERS_KEY) == 0
        && !db.exists(NETWORK_WRITE_EXCLUSION_KEY), "Expected an owned quiescent fixture Redis before writing");
    db.sadd(NETWORK_WRITERS_KEY, foreign);
    foreach (mode; [CleanupFault.beforeFirst, CleanupFault.afterFirst, CleanupFault.both]) confirmedRelease(db, mode);
    uncertainEffect(db);
    uncertainAdmission(db);
    requireRoster(db);
    writeln("Network writer Redis release test: PASS");
}
