module ircfiber.network_write_gate;

import std.conv : to;
import std.uuid : randomUUID;
import vibe.data.bson : Bson;
import vibe.db.redis.redis : RedisDatabase;
import ircfiber.db.mongo : AppMongoConnection;
import ircfiber.logging : logJsonMap;
import ircfiber.storage.redis : RedisStorage;

/// Shared with the offline collector. Uncertain writers have no lease: only
/// a positively acknowledged completion permits removal of their token.
enum NETWORK_WRITE_EXCLUSION_KEY = "irc:holder:maintenance:write-exclusion";
enum NETWORK_WRITERS_KEY = "irc:holder:maintenance:writers";
enum NETWORK_WRITER_LIMIT = 512;
enum NETWORK_CONNECTION_RESERVE = 16;

/// Only explicit connection lifecycle call sites can consume the bounded
/// reserve. All writers occupy the same roster for holder maintenance.
enum NetworkWriteAdmission { standard, connectionLifecycle }

enum NETWORK_WRITER_BEGIN_SCRIPT = q"LUA
if redis.call('EXISTS', KEYS[1]) ~= 0 then return {'maintenance'} end
local limit = tonumber(ARGV[2])
local ordinary = tonumber(ARGV[3])
if not limit or not ordinary then return {'invalid'} end
local writers = redis.call('SCARD', KEYS[2])
if writers >= limit then return {'saturated'} end
if redis.call('SADD', KEYS[2], ARGV[1]) ~= 1 then return {'collision'} end
if writers >= ordinary then return {'reserved'} end
return {'admitted'}
LUA";

/// A typed, consumer-visible refusal, never a routing-policy failure.
class NetworkWriteUnavailableException : Exception {
    immutable string code;
    this(string code = "network_maintenance") {
        super(code == "network_maintenance"
            ? "Network changes are temporarily excluded for holder maintenance"
            : code == "network_write_incomplete"
                ? "Network change acknowledgment is uncertain; do not assume it completed"
                : "Network write coordination is unavailable; a dispatched change may be incomplete");
        this.code = code;
    }
}

/// Preserve the server acknowledgement for typed storage consumers without
/// exposing command contents in the public exception message.
final class NetworkMutationException : NetworkWriteUnavailableException {
    Bson reply;
    this(Bson reply) {
        super("network_write_incomplete");
        this.reply = reply;
    }
}

/// One stack-owned logical write, including its Mongo, Redis and queue effects.
/// Only the scoped runner can confirm completion; uncertain steps remain sticky
/// even when a caller catches their exception and continues.
struct NetworkWriter {
    private RedisDatabase db;
    private string token;
    private bool confirmed;
    private bool reserved;
    private size_t unconfirmed;
    @disable this(this);

    /// True only when this operation could not have used an ordinary slot.
    bool borrowedConnectionSlot() const @property { return reserved; }

    private this(RedisDatabase db, NetworkWriteAdmission admission) {
        this.db = db;
        token = randomUUID().toString();
        const limit = admission == NetworkWriteAdmission.connectionLifecycle
            ? NETWORK_WRITER_LIMIT + NETWORK_CONNECTION_RESERVE : NETWORK_WRITER_LIMIT;
        string state;
        try {
            auto result = db.eval!string(NETWORK_WRITER_BEGIN_SCRIPT,
                [NETWORK_WRITE_EXCLUSION_KEY, NETWORK_WRITERS_KEY],
                [token, limit.to!string, NETWORK_WRITER_LIMIT.to!string]);
            version (RoutingPolicyTest) {
                if (networkWriterAdmissionRepliedForTest !is null) networkWriterAdmissionRepliedForTest(token);
            }
            if (!result.empty) state = result.front.idup;
        } catch (Exception) {
            // Treat a lost reply like any other unrecognized acknowledgement.
        }
        switch (state) {
            case "maintenance": throw new NetworkWriteUnavailableException();
            case "admitted": return;
            case "reserved": reserved = true; return;
            case "saturated", "collision", "invalid": break;
            default:
                // Did not establish ownership. Do not remove this token even
                // though no canonical effect has been dispatched yet.
                warnWriterUncertainty(token, "admission_ack_uncertain");
                break;
        }
        throw new NetworkWriteUnavailableException("network_write_unavailable");
    }

    private void beginStep() {
        if (token.length == 0)
            throw new NetworkWriteUnavailableException("network_write_unavailable");
        ++unconfirmed;
    }

    ~this() {
        if (!confirmed) {
            if (unconfirmed) warnWriterUncertainty(token, "effect_ack_uncertain");
            return;
        }
        // Releasing this exact token is idempotent; only retry bookkeeping,
        // never the effects. Zero removals is also a valid acknowledgement.
        foreach (attempt; 0 .. 2) {
            try {
                version (RoutingPolicyTest) {
                    if (networkWriterReleasingForTest !is null) networkWriterReleasingForTest(token);
                }
                db.srem(NETWORK_WRITERS_KEY, token);
                return;
            } catch (Exception) {
                // Do not mask an acknowledged application result.
            }
        }
        warnWriterUncertainty(token, "release_ack_uncertain");
    }
}

private void warnWriterUncertainty(string token, string reason) {
    // A missing acknowledgement is not proof that a token is still present.
    // Keep the underlying exception (which may contain payloads) out of logs.
    try logJsonMap("warn", "network-writer", "Network writer record may remain",
        ["writer": token, "reason": reason]);
    catch (Exception) {} // Diagnostics cannot change the application outcome.
}

/// Admit before the first effect and retain ownership across every fiber yield.
/// The collector atomically requires an empty writer set before exclusion, so
/// it cannot close the gate between this operation's acknowledged steps.
/// Canonical effects must use the tracked mutation helpers and must not escape
/// into a detached task. Validate consumer inputs before entering this scope.
T runNetworkWrite(T)(RedisStorage redis, scope T delegate(ref NetworkWriter) body,
        NetworkWriteAdmission admission = NetworkWriteAdmission.standard) {
    if (redis is null || redis.getClient() is null)
        throw new NetworkWriteUnavailableException("network_write_unavailable");
    static if (is(T == void)) {
        runNetworkWrite!T(redis.getDb(), body, admission);
    } else {
        return runNetworkWrite!T(redis.getDb(), body, admission);
    }
}

/// Reuse an already connected database without allocating another connection.
T runNetworkWrite(T)(RedisDatabase db, scope T delegate(ref NetworkWriter) body,
        NetworkWriteAdmission admission = NetworkWriteAdmission.standard) {
    auto writer = NetworkWriter(db, admission);
    // A domain/read failure is not an in-flight mutation. Only tracked,
    // unacknowledged effects retain evidence, including on exceptional exits.
    scope (exit) writer.confirmed = writer.unconfirmed == 0;
    version (RoutingPolicyTest) {
        if (networkMutationAdmittedForTest !is null) networkMutationAdmittedForTest(writer.token);
    }
    static if (is(T == void)) {
        body(writer);
    } else {
        auto result = body(writer);
        return result;
    }
}

/// Track one synchronous, non-swallowing Redis command or Lua acknowledgement.
/// Use RedisDatabase, not RedisStorage's best-effort convenience methods. An
/// exception leaves this step outstanding even if the outer operation catches.
T runNetworkRedisMutation(T)(ref NetworkWriter writer, scope T delegate(RedisDatabase) body) {
    writer.beginStep();
    try {
        static if (is(T == void)) {
            body(writer.db);
            confirmRedisStep(writer);
        } else {
            auto result = body(writer.db);
            confirmRedisStep(writer);
            return result;
        }
    } catch (NetworkWriteUnavailableException e) { throw e; }
    catch (Exception) {
        throw new NetworkWriteUnavailableException("network_write_incomplete");
    }
}

private void confirmRedisStep(ref NetworkWriter writer) {
    version (RoutingPolicyTest) {
        if (networkRedisMutationRepliedForTest !is null) networkRedisMutationRepliedForTest();
    }
    --writer.unconfirmed;
}

/// An external effect with an unproven outcome may only retain evidence.
/// There is deliberately no public success/confirmation operation.
void retainNetworkWriteUncertainty(ref NetworkWriter writer) {
    writer.beginStep();
}

private enum MutationKind { update, delete_, reserve }

private MutationKind mutationKind(Bson command) {
    const updating = command["update"].type == Bson.Type.string && command["update"].get!string == "networks";
    const deleting = command["delete"].type == Bson.Type.string && command["delete"].get!string == "networks";
    const reserving = command["findAndModify"].type == Bson.Type.string && command["findAndModify"].get!string == "networks";
    if (cast(int)updating + cast(int)deleting + cast(int)reserving != 1)
        throw new Exception("Invalid canonical network mutation command");
    return updating ? MutationKind.update : deleting ? MutationKind.delete_ : MutationKind.reserve;
}

/// A standalone canonical mutation validates its command before admission.
Bson runNetworkMutation(RedisStorage redis, Bson command) {
    const kind = mutationKind(command);
    return runNetworkWrite!Bson(redis, (ref NetworkWriter writer) {
        return runAdmittedNetworkMutation(writer, command, kind);
    });
}

/// Reuse the existing logical owner; never readmit halfway through its effects.
Bson runNetworkMutation(ref NetworkWriter writer, Bson command) {
    return runAdmittedNetworkMutation(writer, command, mutationKind(command));
}

private Bson runAdmittedNetworkMutation(ref NetworkWriter writer, Bson command, MutationKind kind) {
    command["writeConcern"] = Bson(["w": Bson("majority"), "j": Bson(true), "wtimeout": Bson(5000)]);
    writer.beginStep();
    Bson reply;
    try reply = AppMongoConnection.getDb().runCommandUnchecked(command);
    catch (NetworkWriteUnavailableException e) { throw e; }
    catch (Exception) {
        throw new NetworkWriteUnavailableException("network_write_incomplete");
    }
    version (RoutingPolicyTest) {
        if (networkMutationRepliedForTest !is null) networkMutationRepliedForTest();
        if (networkMutationReplyObservedForTest !is null) networkMutationReplyObservedForTest(reply);
    }
    bool cleanErrors = reply.type == Bson.Type.object;
    if (cleanErrors) foreach (key, value; reply.byKeyValue) {
        // Presence is uncertainty, including malformed/null concern errors.
        if (key == "writeConcernError"
                || (key == "writeErrors" && (value.type != Bson.Type.array || value.length != 0)))
            cleanErrors = false;
    }
    // A typed duplicate-key rejection is authoritative command completion:
    // no operation remains in flight. Preserve the allocator's retry protocol.
    if (kind == MutationKind.reserve && cleanErrors
            && numeric(reply["ok"]) && reply["ok"].to!double == 0
            && replyCodeIs(reply, 11000)) {
        --writer.unconfirmed;
        return reply;
    }
    if (!cleanErrors || !numeric(reply["ok"]) || reply["ok"].to!double != 1.0)
        throw new NetworkMutationException(reply);
    if ((kind == MutationKind.update && (!nonnegativeCount(reply["n"]) || !nonnegativeCount(reply["nModified"])))
            || (kind == MutationKind.delete_ && !nonnegativeCount(reply["n"]))
            || (kind == MutationKind.reserve && !hasKey(reply, "value")))
        throw new NetworkMutationException(reply);
    --writer.unconfirmed;
    return reply;
}

private bool numeric(Bson value) {
    return value.type == Bson.Type.int_ || value.type == Bson.Type.long_ || value.type == Bson.Type.double_;
}

/// True when `object` carries `key`, even with an explicit null value.
/// vibe-d's Bson.opIndex returns Bson(null), never undefined, for a missing
/// key, so `object[key].type == Bson.Type.undefined` can never detect absence.
bool hasKey(Bson object, string key) {
    if (object.type != Bson.Type.object) return false;
    foreach (k, v; object.byKeyValue)
        if (k == key) return true;
    return false;
}

/// True when a Mongo command reply's `code` is a numeric error code equal to
/// `code`. A missing, null or non-numeric code never matches.
bool replyCodeIs(Bson reply, int code) {
    const value = reply["code"];
    return numeric(value) && value.to!double == code;
}

private bool nonnegativeCount(Bson value) {
    switch (value.type) {
        case Bson.Type.int_: return value.get!int >= 0;
        case Bson.Type.long_: return value.get!long >= 0;
        case Bson.Type.double_:
            const count = value.get!double;
            return count >= 0 && count <= 9_007_199_254_740_991.0
                && count == cast(double)cast(long)count;
        default: return false;
    }
}

version (RoutingPolicyTest) {
    /// Deterministic fiber barrier after real Redis admission, before dispatch.
    void delegate(string token) networkMutationAdmittedForTest;
    void delegate(string token) networkWriterAdmissionRepliedForTest;
    void delegate(string token) networkWriterReleasingForTest;
    void delegate() networkMutationRepliedForTest;
    void delegate(ref Bson reply) networkMutationReplyObservedForTest;
    void delegate() networkRedisMutationRepliedForTest;
}

@("hasKey tells a missing key from an explicit null")
unittest {
    auto reply = Bson.emptyObject;
    reply["ok"] = Bson(1.0);
    reply["value"] = Bson(null);
    assert(hasKey(reply, "value"));
    assert(hasKey(reply, "ok"));
    assert(!hasKey(reply, "code"));
    assert(reply["code"].type == Bson.Type.null_); // why `== undefined` cannot work
    assert(!hasKey(Bson(null), "value"));
}

@("replyCodeIs matches only a numeric code equal to the expectation")
unittest {
    auto reply = Bson.emptyObject;
    assert(!replyCodeIs(reply, 11000)); // missing code
    reply["code"] = Bson(null);
    assert(!replyCodeIs(reply, 11000));
    reply["code"] = Bson("11000");
    assert(!replyCodeIs(reply, 11000)); // numeric text is not a code
    reply["code"] = Bson(11001);
    assert(!replyCodeIs(reply, 11000));
    reply["code"] = Bson(11000);
    assert(replyCodeIs(reply, 11000));
    reply["code"] = Bson(11000L);
    assert(replyCodeIs(reply, 11000));
    reply["code"] = Bson(11000.0);
    assert(replyCodeIs(reply, 11000));
}
