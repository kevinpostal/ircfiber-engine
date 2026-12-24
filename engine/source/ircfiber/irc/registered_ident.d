/// RFC 1413 is opt-in per written network registration. An exact hostname
/// alone is insufficient: verify the holder's actual IPv4 peer as well.
module ircfiber.irc.registered_ident;

import ircfiber.holder_client : DialResult;
import ircfiber.irc.connection_limits : ircNetworkOf;
import ircfiber.netaddr : canonicalHost;
import ircfiber.redis.protocol : RedisKeys;
import ircfiber.storage.redis : RedisStorage;
import std.algorithm.searching : canFind;
import std.conv : to;
import std.exception : enforce;
import std.process : environment;
import std.uuid : UUID, randomUUID;
import vibe.data.json : Json, parseJsonString;

private immutable string[][string] grants;

shared static this() {
    string[][string] approved;
    auto configured = parseJsonString(environment.get("IRCFIBER_REGISTERED_IRC_HOSTS", "{}"));
    foreach (host, peers; configured.get!(Json[string])) {
        enforce(host.length && canonicalHost(host) == host, "Expected a canonical registered IRC host");
        foreach (peer; peers.get!(Json[])) approved[host] ~= peer.get!string;
    }
    // Only this constructor owns the map and its peer arrays.
    grants = cast(immutable) approved;
}

bool hasIrcRegistration(string host) {
    return grants.length && canonicalHost(host) in grants;
}

/// Separate aliases by network. Reserve both halves of the mapping together
/// so two users cannot be assigned the same ident even on concurrent sign-on.
string accountIdent(RedisStorage redis, string network, UUID owner) {
    enforce(owner != UUID.init, "Registered IRC connections require an owner");
    enum allocate = `
local existing = redis.call('HGET',KEYS[1],ARGV[1])
if existing then return existing end
if redis.call('HEXISTS',KEYS[1],ARGV[2]) == 1 then return '' end
redis.call('HSET',KEYS[1],ARGV[1],ARGV[3],ARGV[2],ARGV[1])
return ARGV[3]`;
    const prefix = network ~ ":";
    enum alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    foreach (_; 0 .. 8) {
        const entropy = randomUUID();
        char[8] candidate;
        candidate[0] = 'u';
        foreach (i; 1 .. candidate.length) candidate[i] = alphabet[entropy.data[i] & 31];
        const ident = candidate.idup;
        auto r = redis.getDb().eval!string(allocate, [RedisKeys.identAccounts()],
            [prefix ~ owner.toString(), prefix ~ ident, ident]);
        enforce(!r.empty, "No IRC ident allocation response");
        if (r.front.length) return r.front.idup;
    }
    throw new Exception("Could not reserve a unique IRC ident");
}

/// Only the short-lived tuple is readable by the host's ident responder.
/// Do not export an account identifier, hostname or connection secret.
struct IdentBinding {
    string ident;
    private string tuple;
    private string value;

    void bind(RedisStorage redis, string serverId, string host, UUID owner,
              const ref DialResult socket, long now) {
        if (!grants.length) return;
        auto peers = canonicalHost(host) in grants;
        if (!peers || !(*peers).canFind(socket.peerIp) || socket.peerIp.canFind(':')
                || socket.localIp.canFind(':') || !socket.localPort || !socket.peerPort) return;
        enforce(serverId.length, "Ident registration requires an engine ID");
        ident = accountIdent(redis, ircNetworkOf(host), owner);
        tuple = socket.localIp ~ ":" ~ socket.localPort.to!string ~ ":" ~ socket.peerIp
            ~ ":" ~ socket.peerPort.to!string;
        value = ident ~ ":" ~ (now + 90_000).to!string;
        enum publish = `
local old = redis.call('HGETALL', KEYS[1])
for i=1,#old,2 do
  if tonumber(string.match(old[i+1],':(%d+)$')) <= tonumber(ARGV[3]) then
    redis.call('HDEL',KEYS[1],old[i])
  end
end
redis.call('HSET',KEYS[1],ARGV[1],ARGV[2])
redis.call('EXPIRE',KEYS[1],90)
return 'ok'`;
        auto result = redis.getDb().eval!string(publish, [RedisKeys.identBindings(serverId)],
            [tuple, value, now.to!string]);
        enforce(!result.empty && result.front == "ok", "Ident binding rejected");
    }

    void clear(RedisStorage redis, string serverId) {
        if (!tuple.length) return;
        const key = tuple, expected = value;
        this = IdentBinding.init;
        enum revoke = `
if redis.call('HGET',KEYS[1],ARGV[1]) == ARGV[2] then redis.call('HDEL',KEYS[1],ARGV[1]) end
return 'ok'`;
        redis.getDb().eval!string(revoke, [RedisKeys.identBindings(serverId)], [key, expected]);
    }
}
