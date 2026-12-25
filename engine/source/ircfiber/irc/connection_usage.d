/// One snapshot and lease renewal per engine tick. No account identifiers,
/// server passwords, socket tuples or admission tokens leave the ledger.
module ircfiber.irc.connection_usage;

import ircfiber.irc.connection_admission : ConnectionLease, refreshConnectionLeases;
import ircfiber.irc.connection_limits : defaultExitLimit, sameAddress;
import ircfiber.redis.protocol : RedisKeys;
import ircfiber.storage.redis : RedisStorage;
import std.algorithm : max, min;
import vibe.data.json : Json;

struct ConnectionUsage {
    private struct Waiters { int count; long since, pausedUntil; }
    private Waiters[string] waiting;
    private ConnectionLease[] leases;

    package(ircfiber) long pausedUntil(string network) const {
        auto w = network in waiting;
        return w is null ? 0 : w.pausedUntil;
    }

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
        // Preserve the identity recorded at refusal, even if a holder takeover
        // can now tell which address family each surviving socket uses.
        int[string][string] counts;
        foreach (network, rule; rules) {
            const blocked = rule["blockedUntilMs"].get!long;
            if (blocked > now) {
                counts[network][rule["exit"].get!string] = 0;
                if (auto w = network in waiting) w.pausedUntil = blocked;
            }
            foreach (address, _; rule["limits"].get!(Json[string])) counts[network][address] = 0;
        }
        foreach (ref lease; leases) counts[lease.network][lease.exit]++;
        auto rows = Json.emptyArray;
        foreach (network, exits; counts) {
            long blocked;
            string blockedExit;
            Json[string] limits;
            if (auto r = network in rules) {
                blocked = (*r)["blockedUntilMs"].get!long;
                blockedExit = (*r)["exit"].get!string;
                limits = (*r)["limits"].get!(Json[string]);
            }
            foreach (exit, _; exits) {
                long learned, limit = defaultExitLimit;
                foreach (address, l; limits) if (sameAddress(address, exit)) {
                    learned = max(learned, l["untilMs"].get!long);
                    limit = min(limit, l["limit"].get!long);
                }
                // Connections dialed by name may be on either address of an
                // exit: add them to both. Their own row shows just them.
                int used;
                foreach (other, count; exits)
                    if (other == exit || other.length < exit.length && sameAddress(other, exit)) used += count;
                auto row = Json.emptyObject;
                row["network"] = network;
                row["exit"] = exit;
                row["used"] = used;
                row["limit"] = limit;
                row["learnedUntilMs"] = learned;
                row["blockedUntilMs"] = blocked;
                // A shared budget is not evidence of another refusal.
                row["refusedHere"] = blocked > now && exit == blockedExit;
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
