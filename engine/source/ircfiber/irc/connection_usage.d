/// One snapshot and lease renewal per engine tick. No account identifiers,
/// server passwords, socket tuples or admission tokens leave the ledger.
module ircfiber.irc.connection_usage;

import ircfiber.irc.connection_admission : ConnectionLease, refreshConnectionLeases;
import ircfiber.irc.connection_limits : defaultExitLimit;
import ircfiber.redis.protocol : RedisKeys;
import ircfiber.storage.redis : RedisStorage;
import vibe.data.json : Json;

struct ConnectionUsage {
    private struct Waiters { int count; long since; }
    private Waiters[string] waiting;
    private ConnectionLease[] leases;

    void add(const ref ConnectionLease lease, string network, long since) {
        if (lease.token.length) leases ~= lease;
        if (!network.length || !since) return;
        auto w = waiting.get(network, Waiters.init);
        if (!w.count || since < w.since) w.since = since;
        w.count++;
        waiting[network] = w;
    }

    void publish(RedisStorage redis, string serverId, long now) {
        auto rules = refreshConnectionLeases(redis, leases).get!(Json[string]);
        if (!serverId.length) return;
        int[string][string] counts;
        foreach (ref lease; leases) counts[lease.network][lease.exit]++;
        foreach (network, rule; rules) {
            const exit = rule["exit"].get!string;
            if (network !in counts || exit !in counts[network]) counts[network][exit] = 0;
        }
        auto rows = Json.emptyArray;
        foreach (network, exits; counts) {
            long learned, blocked;
            long limit = defaultExitLimit;
            string blockedExit;
            if (auto r = network in rules) {
                learned = (*r)["learnedUntilMs"].get!long;
                if (learned > now) limit = (*r)["limit"].get!long;
                blocked = (*r)["blockedUntilMs"].get!long;
                blockedExit = (*r)["exit"].get!string;
            }
            foreach (exit, used; exits) {
                auto row = Json.emptyObject;
                row["network"] = network;
                row["exit"] = exit;
                row["used"] = used;
                row["limit"] = limit;
                row["learnedUntilMs"] = learned;
                row["blockedUntilMs"] = blocked;
                row["refusedHere"] = exit == blockedExit && blocked > now;
                rows ~= row;
            }
        }
        auto queue = Json.emptyArray;
        foreach (network, w; waiting) {
            auto row = Json.emptyObject;
            row["network"] = network;
            row["count"] = w.count;
            row["sinceMs"] = w.since;
            queue ~= row;
        }
        auto snapshot = Json.emptyObject;
        snapshot["version"] = 1;
        snapshot["updatedAtMs"] = now;
        snapshot["rows"] = rows;
        snapshot["waiting"] = queue;
        redis.getDb().setEX(RedisKeys.egressLimits(serverId), 60, snapshot.toString());
    }
}
