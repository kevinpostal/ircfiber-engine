module ircfiber.irc.bnc_ownership;

import ircfiber.models.irc_event : IRCRawEvent;
import ircfiber.redis.protocol : IRCCommand, RedisKeys;
import ircfiber.storage.redis : RedisStorage;
import vibe.data.json : Json, parseJsonString;
import vibe.core.core : yield;
import std.uuid : randomUUID, parseUUID;
import std.string : split, join, indexOf, startsWith, strip, stripLeft;
import std.algorithm : sort;
import std.conv : to;

/// UUID routing, never a downstream label. The deadline is fixed at acceptance;
/// only the rows of a legacy reply extend it.
struct BncCommandOwner {
    string session, binding, request;
    long deadlineMs;
    bool legacy;
}

/// Admitted but not emitted paced traffic, retained only with its original socket.
struct BncPendingWrite {
    string line;
    BncCommandOwner owner;
    string epoch;
    string wireLabel;
    long acceptedAtMs;
    /// Ownership of a queued registration AWAY resend only; never inferred from its text.
    string awayResendSource;
    // Ephemeral effects are cancelled at a socket or settings boundary, never snapshotted.
    bool fromModule;
    uint networkRevision, accountRevision;
}

struct MonitorStatus {
    string nick, onlineMask;
    bool online;
    string epoch;
}

/// All callbacks execute on the owning connection's serialized command fiber.
struct BncEngineHooks {
    string delegate() epoch;
    bool delegate() connected;
    bool delegate() labeled;
    bool delegate() monitorSupported;
    size_t delegate() monitorLimit;
    string delegate() ownNick;
    string delegate(string) fold;
    string[] delegate() webNicks;
    string[] delegate(string, const string[], size_t) monitorLines;
    void delegate(string) write;
    void delegate(IRCRawEvent) emit;
    void delegate(string) warning;
    /// True while an untracked confusable read (an emitted but unanswered
    /// WHO/WHOIS/NAMES/LIST, engine channel list, or recent WHO probe) is
    /// in flight. Legacy private queries wait on it; unowned confusables
    /// wait on an active legacy op. Null means none in flight.
    bool delegate() confusableInflight;
}

private struct Operation {
    BncCommandOwner owner;
    string id, epoch, root;
    long seq;
    bool terminal;
    Json result;
    string[] waiting;
    string group;
    string dispatchEpoch;
}
private struct OwnedBatch { string parent, operation; bool quarantined; }
private struct OwnedGroup {
    Operation response;
    string[] children;
    bool[string] dispatched;
    size_t remaining;
}
/// One unlabeled private query on an upstream without labeled-response.
/// The internal command label is the operation id only and is never
/// emitted on the legacy wire.
private struct LegacyPrivateOp {
    BncCommandOwner owner;
    string operation, command, target, wire, epoch, dispatchEpoch;
    string[] targets;
    long sentAtMs, seq;
    bool sent, terminal;
}
/// Targets of failed private work that never saw its terminator: late
/// replies stay swallowed (never fanned out to any client) until the
/// terminator arrives, the physical socket goes away or the reply has been
/// silent for LEGACY_QUARANTINE_MS. Reissues are refused explicitly while
/// attribution is ambiguous. Some servers never finish a reply, and every
/// other query of the network waits for this one.
private struct LegacyQuarantine {
    string command;
    string[] folds;
    long untilMs;
}
private enum long LEGACY_QUARANTINE_MS = 60_000;
/// Each row gives its query this long for the next one, up to a total. A
/// LIST of a large network takes longer than a request normally may.
private enum long LEGACY_ROW_MS = 30_000;
private enum long LEGACY_READ_MAX_MS = 5 * 60_000;
private struct MonitorLease {
    string binding;
    long revision, expiresAtMs, seq;
    string[] nicks;
}

/// Socket response ownership and the authoritative, per-network MONITOR union.
/// No fibers are spawned here: a Redis commit precedes the corresponding wire diff.
final class BncEngineState {
    private RedisStorage redis;
    private BncEngineHooks h;
    private string network, nid, uid, serverId;
    private Operation[string] operations;
    private OwnedGroup[string] groups;
    private string[string] childGroups;
    private OwnedBatch[string] batches;
    private MonitorLease[string] leases;
    private MonitorStatus[string] statuses;
    private string[string] activeUnion;
    private bool[string] unconfirmed;
    private bool restoredLeases;
    private bool busy;
    private string[] reportedWebRejection;
    private BncPendingWrite[string] retainedWrites;
    private LegacyPrivateOp[string] legacyOps;
    private string[] legacyOrder;
    private string legacyActiveOp;
    private LegacyQuarantine[] legacyQuarantine;

    this(RedisStorage redis, string network, string nid, string uid,
            string serverId, BncEngineHooks hooks) {
        this.redis = redis; this.network = network; this.nid = nid;
        this.uid = uid; this.serverId = serverId; h = hooks;
    }

    static BncCommandOwner ownerOf(IRCCommand c) {
        return BncCommandOwner(c.bncSession, c.bncBinding, c.bncRequest, c.deadlineMs);
    }
    private static bool uuid(string s) {
        if (s.length != 36) return false;
        try { parseUUID(s); return true; } catch (Exception) { return false; }
    }
    private static bool validOwner(BncCommandOwner o) {
        return uuid(o.session) && uuid(o.binding) && uuid(o.request) && o.deadlineMs > 0;
    }
    private Json envelope(ref Operation op, string kind) {
        auto j = Json.emptyObject;
        j["nid"] = nid; j["sid"] = op.owner.session;
        j["binding"] = op.owner.binding; j["request"] = op.owner.request;
        j["operation"] = op.id; j["epoch"] = op.epoch;
        j["seq"] = ++op.seq; j["kind"] = kind;
        return j;
    }
    private void publish(Json j) {
        auto e = IRCRawEvent(network, "BNC_RESPONSE");
        e.networkId = nid; e.bncResponsePayload = j.toString(); h.emit(e);
    }
    private static Json publicTags(string encoded) {
        auto tags = parseJsonString(encoded);
        auto clean = Json.emptyObject;
        if (tags.type == Json.Type.object)
            foreach (string k, Json v; tags) if (k != "label") clean[k] = v;
        return clean;
    }
    private void line(ref Operation op, ref IRCRawEvent e) {
        if (op.terminal) return;
        if (op.group.length) {
            if (auto g = op.group in groups)
                if (e.command != "ACK") line(g.response, e);
            return;
        }
        auto j = envelope(op, "line"); auto l = Json.emptyObject;
        if (e.prefix.length) l["prefix"] = e.prefix;
        l["command"] = e.command;
        l["params"] = parseJsonString(e.paramsJson);
        l["tags"] = publicTags(e.tagsJson); j["line"] = l; publish(j);
    }
    private void complete(ref Operation op) {
        if (op.terminal) return;
        if (op.group.length) {
            op.terminal = true;
            if (auto g = op.group in groups) {
                if (g.remaining) --g.remaining;
                if (!g.remaining) complete(g.response);
            }
            return;
        }
        auto j = envelope(op, "complete");
        j["result"] = op.result.type == Json.Type.object ? op.result : Json.emptyObject;
        op.terminal = true; publish(j);
    }
    private void fail(ref Operation op, string code, string text) {
        if (op.terminal) return;
        if (op.group.length) {
            op.terminal = true;
            if (auto g = op.group in groups) fail(g.response, code, text);
            return;
        }
        auto j = envelope(op, "error"); j["code"] = code; j["text"] = text;
        if (op.result.type == Json.Type.object) j["result"] = op.result;
        op.terminal = true; publish(j);
    }
    void reject(BncCommandOwner owner, string code, string text, string operation = "", string expectedEpoch = "") {
        if (!validOwner(owner)) return;
        if (auto existing = operation in operations) {
            if (existing.owner == owner) fail(*existing, code, text);
            return;
        }
        if (auto existing = operation in groups) {
            if (existing.response.owner == owner) fail(existing.response, code, text);
            return;
        }
        if (auto parent = operation in childGroups) {
            if (auto g = *parent in groups) {
                if (g.response.owner != owner) return;
                g.dispatched[operation] = true;
                fail(g.response, code, text);
            }
            return;
        }
        Operation op; op.owner = owner;
        op.id = operation.length ? operation : "bnc-" ~ owner.request;
        op.epoch = expectedEpoch.length ? expectedEpoch : h.epoch();
        fail(op, code, text);
    }

    /// Preflight a split logical response without emitting a label or wire data.
    /// Child wire labels become active only at each child's actual writeOwned.
    bool prepareOwnedGroup(BncCommandOwner owner, string parentLabel,
            const string[] childLabels, string expectedEpoch, long nowMs) {
        if (!validOwner(owner)) return false;
        if (!parentLabel.startsWith("bnc-") || !uuid(parentLabel[4 .. $])
                || !childLabels.length || childLabels.length > 2_000) {
            reject(owner, "INVALID_COMMAND", "Invalid private operation group", parentLabel, expectedEpoch);
            return false;
        }
        if (parentLabel in groups) return false;
        bool[string] seen;
        foreach (label; childLabels) {
            if (!label.startsWith("bnc-") || !uuid(label[4 .. $]) || label == parentLabel
                    || label in seen || label in operations || label in childGroups) {
                reject(owner, "INVALID_COMMAND", "Invalid private operation group", parentLabel, expectedEpoch);
                return false;
            }
            seen[label] = true;
        }
        string code, text;
        if (expectedEpoch.length && expectedEpoch != h.epoch()) {
            code = "STALE_EPOCH"; text = "Upstream connection changed";
        } else if (owner.deadlineMs <= nowMs) {
            code = "RESPONSE_TIMEOUT"; text = "Upstream response timed out";
        } else if (!h.connected() || !h.epoch().length) {
            code = "UPSTREAM_UNAVAILABLE"; text = "No connected upstream";
        } else if (!h.labeled()) {
            code = "LABELED_RESPONSE_UNAVAILABLE"; text = "Upstream does not support labeled responses";
        }
        size_t count;
        foreach (ref op; operations)
            if (!op.terminal && !op.group.length && op.owner.session == owner.session
                    && op.owner.binding == owner.binding) ++count;
        foreach (ref g; groups)
            if (!g.response.terminal && g.response.owner.session == owner.session
                    && g.response.owner.binding == owner.binding) ++count;
        if (!code.length && count >= 256) {
            code = "TOO_MANY_PENDING"; text = "Too many outstanding labeled requests";
        }
        if (code.length) { reject(owner, code, text, parentLabel, expectedEpoch); return false; }
        OwnedGroup g; g.response.owner = owner; g.response.id = parentLabel;
        g.response.epoch = expectedEpoch.length ? expectedEpoch : h.epoch();
        g.response.dispatchEpoch = h.epoch();
        g.children = childLabels.dup; g.remaining = childLabels.length;
        groups[parentLabel] = g;
        foreach (label; childLabels) childGroups[label] = parentLabel;
        return true;
    }

    /// Trusted retained-socket adoption only: authorize exactly one captured
    /// queued write, never an arbitrary command carrying an older epoch.
    void restorePendingWrite(BncPendingWrite write) {
        if (write.owner == BncCommandOwner.init) return;
        if (!validOwner(write.owner) || !write.epoch.length || !write.line.length
                || !write.wireLabel.startsWith("bnc-") || !uuid(write.wireLabel[4 .. $]))
            throw new Exception("Invalid retained BNC write");
        retainedWrites[write.wireLabel] = write;
    }

    /// Called only at actual wire emission AFTER raw command recognition/security.
    /// Returns the private label, or empty without writing on rejection.
    string writeOwned(string wire, BncCommandOwner owner, long nowMs,
            string expectedEpoch = "", string wireLabel = "") {
        if (!validOwner(owner)) return "";
        if (wireLabel in operations) return "";
        bool retained;
        if (auto saved = wireLabel in retainedWrites) {
            retained = saved.line == wire && saved.owner == owner && saved.epoch == expectedEpoch;
            if (retained) retainedWrites.remove(wireLabel);
        }
        string group;
        if (auto parent = wireLabel in childGroups) {
            group = *parent;
            auto g = group in groups;
            if (g is null || g.response.owner != owner || wireLabel in g.dispatched) return "";
            g.dispatched[wireLabel] = true;
            if (g.response.terminal) return "";
        }
        const operation = wireLabel.length ? wireLabel : "bnc-" ~ owner.request;
        if (wireLabel.length && (!wireLabel.startsWith("bnc-") || !uuid(wireLabel[4 .. $]))) {
            reject(owner, "INVALID_COMMAND", "Invalid private operation label", operation, expectedEpoch); return "";
        }
        if (expectedEpoch.length && expectedEpoch != h.epoch() && !retained) {
            reject(owner, "STALE_EPOCH", "Upstream connection changed", operation, expectedEpoch); return "";
        }
        if (owner.deadlineMs <= nowMs) {
            reject(owner, "RESPONSE_TIMEOUT", "Upstream response timed out", operation, expectedEpoch); return "";
        }
        if (!h.connected() || !h.epoch().length) {
            reject(owner, "UPSTREAM_UNAVAILABLE", "No connected upstream", operation, expectedEpoch); return "";
        }
        if (!h.labeled()) {
            reject(owner, "LABELED_RESPONSE_UNAVAILABLE", "Upstream does not support labeled responses", operation, expectedEpoch); return "";
        }
        size_t count;
        foreach (ref op; operations) if (!op.terminal) {
            if (!op.group.length && op.owner.session == owner.session && op.owner.binding == owner.binding) ++count;
            if (!group.length && op.owner.session == owner.session && op.owner.request == owner.request)
                return ""; // Never re-execute a transferred/duplicated queue item.
        }
        foreach (ref g; groups) if (!g.response.terminal
                && g.response.owner.session == owner.session && g.response.owner.binding == owner.binding) ++count;
        if (!group.length && count >= 256) {
            reject(owner, "TOO_MANY_PENDING", "Too many outstanding labeled requests", operation, expectedEpoch); return "";
        }
        const label = wireLabel.length ? wireLabel : "bnc-" ~ randomUUID().toString();
        Operation op; op.owner = owner; op.id = label;
        op.epoch = expectedEpoch.length ? expectedEpoch : h.epoch();
        op.dispatchEpoch = h.epoch();
        op.group = group;
        operations[label] = op;
        // Existing client tags stay intact. No caller-controlled label reaches here.
        string tagged;
        if (wire.startsWith("@")) {
            const space = wire.indexOf(' ');
            if (space < 0) { fail(operations[label], "INVALID_COMMAND", "Invalid upstream command"); return ""; }
            tagged = "@label=" ~ label ~ ";" ~ wire[1 .. $];
        } else tagged = "@label=" ~ label ~ " " ~ wire;
        try h.write(tagged);
        catch (Exception) {
            fail(operations[label], "UPSTREAM_UNAVAILABLE", "No connected upstream");
            return "";
        }
        return label;
    }

    // ── Legacy (unlabeled) private queries ──────────────────────────
    // Upstreams without labeled-response cannot tag replies, so the six
    // confusable queries (WHO, WHOIS, WHOWAS, NAMES, LIST, USERHOST) from
    // every issuer share one wire slot: at most one is emitted while
    // another confusable read is in flight, and unowned confusables wait
    // while a private one is outstanding. Matching replies route
    // privately to the originating session and binding; nothing leaks to
    // another client, and private replies never mutate authoritative
    // engine state (the engine's own sweeps maintain roster/identity).

    private enum LEGACY_MAX_OPS = 64;
    private enum LEGACY_MAX_TARGETS = 64;

    static bool isLegacyCommand(string command) {
        import std.uni : toUpper;
        switch (command.toUpper()) {
            case "WHO": case "WHOIS": case "WHOWAS":
            case "NAMES": case "LIST": case "USERHOST": return true;
            default: return false;
        }
    }

    private static string stripWireTags(string wire) {
        if (!wire.startsWith("@")) return wire;
        const space = wire.indexOf(' ');
        if (space < 0) return "";
        return wire[space + 1 .. $].stripLeft();
    }

    static string legacyCommandOf(string wire) {
        import std.uni : toUpper;
        auto stripped = stripWireTags(wire);
        const space = stripped.indexOf(' ');
        const command = space < 0 ? stripped : stripped[0 .. space];
        return isLegacyCommand(command) ? command.toUpper() : "";
    }

    private static bool wireHasBncLabel(string wire) {
        if (!wire.startsWith("@")) return false;
        const space = wire.indexOf(' ');
        if (space < 0) return false;
        foreach (tag; wire[1 .. space].split(";"))
            if (tag.startsWith("label=bnc-")) return true;
        return false;
    }

    private string foldLegacy(string s) {
        return h.fold is null ? s : h.fold(s);
    }

    bool isLegacyOperation(string operation) {
        return (operation in legacyOps) !is null;
    }

    bool legacyReading() const nothrow { return legacyActiveOp.length || legacyQuarantine.length; }

    private bool quarantined(long nowMs) {
        if (legacyQuarantine.length && nowMs >= legacyQuarantine[0].untilMs) legacyQuarantine = null;
        return legacyQuarantine.length != 0;
    }

    /// Register one legacy private query. Admission only: the caller
    /// queues the wire on the paced lane, and drain emits it via
    /// gatePacedEntry + writeLegacyOwned through the single shared gate.
    bool enqueueLegacy(BncCommandOwner owner, string operation, string wire,
            string epoch, long nowMs) {
        if (!validOwner(owner) || !operation.startsWith("bnc-") || !uuid(operation[4 .. $])) {
            reject(owner, "INVALID_COMMAND", "Invalid private operation", operation, epoch);
            return false;
        }
        if (operation in legacyOps) return true; // already admitted; paced entry still draining
        const stripped = stripWireTags(wire).strip();
        const command = legacyCommandOf(stripped);
        if (!command.length || wireHasBncLabel(wire)) {
            reject(owner, "INVALID_COMMAND", "Invalid private query", operation, epoch);
            return false;
        }
        if (!epoch.length || epoch != h.epoch()) {
            reject(owner, "STALE_EPOCH", "Upstream connection changed", operation, epoch);
            return false;
        }
        if (owner.deadlineMs <= nowMs) {
            reject(owner, "RESPONSE_TIMEOUT", "Upstream response timed out", operation, epoch);
            return false;
        }
        if (!h.connected()) {
            reject(owner, "UPSTREAM_UNAVAILABLE", "No connected upstream", operation, epoch);
            return false;
        }
        if (h.labeled()) {
            reject(owner, "LABELED_RESPONSE_UNAVAILABLE",
                "Upstream supports labeled responses", operation, epoch);
            return false;
        }
        if (legacyOps.length >= LEGACY_MAX_OPS) {
            reject(owner, "TOO_MANY_PENDING", "Too many outstanding private requests", operation, epoch);
            return false;
        }
        const space = stripped.indexOf(' ');
        const args = space < 0 ? "" : stripped[space + 1 .. $].strip();
        string target = "*";
        string[] targets;
        if (command == "WHOIS") {
            // Optional server prefix: the target is the last token, comma-separated.
            auto parts = args.split();
            const last = parts.length ? parts[$ - 1] : "";
            foreach (nick; last.split(",")) if (nick.length) targets ~= nick;
            if (!targets.length || targets.length > LEGACY_MAX_TARGETS) {
                reject(owner, "INVALID_COMMAND", "Invalid private query", operation, epoch);
                return false;
            }
            target = targets[0]; targets = targets[1 .. $];
        } else if (command == "WHOWAS") {
            // Unlike WHOIS the nick is the FIRST argument: `WHOWAS nick [count [server]]`.
            auto parts = args.split();
            const first = parts.length ? parts[0] : "";
            foreach (nick; first.split(",")) if (nick.length) targets ~= nick;
            if (!targets.length || targets.length > LEGACY_MAX_TARGETS) {
                reject(owner, "INVALID_COMMAND", "Invalid private query", operation, epoch);
                return false;
            }
            target = targets[0]; targets = targets[1 .. $];
        } else if (command == "USERHOST") {
            foreach (nick; args.split()) if (nick.length) targets ~= nick;
            if (!targets.length || targets.length > LEGACY_MAX_TARGETS) {
                reject(owner, "INVALID_COMMAND", "Invalid private query", operation, epoch);
                return false;
            }
            target = targets[0]; targets = targets[1 .. $];
        } else if (command == "NAMES") {
            // A bare NAMES fans out per visible channel with no single
            // terminator to attribute: refuse explicitly, never swallow.
            if (!args.length) {
                reject(owner, "INVALID_COMMAND", "Invalid private query", operation, epoch);
                return false;
            }
            foreach (chan; args.split(",")) if (chan.length) targets ~= chan;
            if (!targets.length || targets.length > LEGACY_MAX_TARGETS) {
                reject(owner, "INVALID_COMMAND", "Invalid private query", operation, epoch);
                return false;
            }
            target = targets[0]; targets = targets[1 .. $];
        } else if (command == "WHO") {
            if (args.length) target = args.split()[0];
        } else if (command == "LIST") {
            target = args.length ? args.split(",")[0] : "";
        }
        if (quarantined(nowMs)) {
            reject(owner, "TRY_AGAIN",
                "Upstream is still answering a previous private query; try again shortly",
                operation, epoch);
            return false;
        }
        LegacyPrivateOp op;
        op.owner = owner; op.operation = operation; op.command = command;
        op.target = target; op.targets = targets; op.wire = stripped;
        op.epoch = epoch;
        legacyOps[operation] = op;
        legacyOrder ~= operation;
        return true;
    }

    /// Gate one paced entry BEFORE it leaves: 0 emits, 1 waits for the
    /// confusable slot, 2 drops a terminal leftover (its failure was
    /// already published) so it never reaches a new socket.
    int gatePacedEntry(string line, bool owned, string wireLabel, long nowMs) {
        const late = quarantined(nowMs);
        if (!owned || !wireLabel.length) {
            if (legacyReading && legacyCommandOf(line).length) return late ? 2 : 1;
            return 0;
        }
        auto op = wireLabel in legacyOps;
        if (op is null) return 0; // labeled path owns its own admission
        if (op.terminal) {
            legacyOps.remove(wireLabel);
            retainedWrites.remove(wireLabel);
            return 2;
        }
        if (legacyActiveOp.length || late) return 1;
        if (h.confusableInflight !is null && h.confusableInflight()) return 1;
        return 0;
    }

    /// Emit one gated legacy query with NO wire label. Returns the
    /// operation id, or "" after publishing the failure. A second
    /// concurrent emission is refused without emitting: the gate owns
    /// serialization, this is only the fail-closed backstop.
    string writeLegacyOwned(string wire, BncCommandOwner owner, long nowMs,
            string expectedEpoch, string operation) {
        auto op = operation in legacyOps;
        if (op is null || op.owner != owner || op.terminal) return "";
        if (legacyActiveOp.length) {
            failLegacyOp(*op, "INVALID_RESPONSE", "Malformed upstream response batch", nowMs);
            return "";
        }
        if (expectedEpoch != h.epoch()) {
            bool retained = false;
            if (auto saved = operation in retainedWrites)
                retained = saved.line == wire && saved.owner == owner && saved.epoch == expectedEpoch;
            if (!retained) {
                failLegacyOp(*op, "STALE_EPOCH", "Upstream connection changed", nowMs);
                return "";
            }
            retainedWrites.remove(operation);
        }
        if (owner.deadlineMs <= nowMs) {
            failLegacyOp(*op, "RESPONSE_TIMEOUT", "Upstream response timed out", nowMs);
            return "";
        }
        if (!h.connected() || !h.epoch().length) {
            failLegacyOp(*op, "UPSTREAM_UNAVAILABLE", "No connected upstream", nowMs);
            return "";
        }
        if (h.labeled()) {
            failLegacyOp(*op, "LABELED_RESPONSE_UNAVAILABLE",
                "Upstream supports labeled responses", nowMs);
            return "";
        }
        op.sent = true; op.sentAtMs = nowMs; op.dispatchEpoch = h.epoch();
        legacyActiveOp = operation;
        try h.write(wire);
        catch (Exception) {
            failLegacyOp(*op, "UPSTREAM_UNAVAILABLE", "No connected upstream", nowMs);
            return "";
        }
        return operation;
    }

    /// True only for the stripped wire of the currently emitted legacy
    /// query, so the transport boundary can keep it out of WHO/LIST
    /// tracking while the reply path below still attributes it privately.
    bool isLegacyWire(string commandLine) {
        if (!legacyActiveOp.length) return false;
        auto op = legacyActiveOp in legacyOps;
        return op !is null && op.sent && !op.terminal && op.wire == commandLine;
    }

    /// Match one inbound line against the active legacy op. True means
    /// privately consumed: forwarded via the standard private envelope
    /// and never fanned out. With no active op only quarantined late
    /// replies are swallowed; anything else flows through untouched.
    bool observeLegacyResponse()(auto ref IRCRawEvent e, long nowMs) {
        // With no active op a matching late reply is quarantined work, not
        // an unowned answer: swallow it so neither the requester nor any
        // other device sees it. Anything else flows through untouched.
        if (quarantined(nowMs)) return quarantineSwallows(e, nowMs);
        if (!legacyActiveOp.length) return false;
        if (legacyOps[legacyActiveOp].owner.deadlineMs <= nowMs) {
            expireLegacy(nowMs);
            return legacyQuarantine.length && quarantineSwallows(e, nowMs);
        }
        auto op = legacyActiveOp in legacyOps;
        if (op is null || !op.sent || op.terminal) {
            legacyActiveOp = "";
            return false;
        }
        bool terminalNow;
        if (!legacyCaptures(*op, e, terminalNow)) return false;
        Operation tmp;
        tmp.owner = op.owner; tmp.id = op.operation; tmp.epoch = op.epoch; tmp.seq = op.seq;
        line(tmp, e);
        e.bncSession = op.owner.session; e.bncBinding = op.owner.binding; e.bncRequest = op.owner.request;
        op.seq = tmp.seq;
        const alive = nowMs + LEGACY_ROW_MS, last = op.sentAtMs + LEGACY_READ_MAX_MS;
        if (alive > op.owner.deadlineMs) op.owner.deadlineMs = alive < last ? alive : last;
        if (terminalNow) completeLegacyOp(*op);
        return true;
    }

    void expireLegacy(long nowMs) {
        quarantined(nowMs);
        foreach (key; legacyOrder) {
            auto op = key in legacyOps;
            if (op is null || op.terminal) continue;
            if (op.owner.deadlineMs <= nowMs)
                failLegacyOp(*op, "RESPONSE_TIMEOUT", "Upstream response timed out", nowMs);
            else if (!h.connected() || (op.sent && op.dispatchEpoch != h.epoch()))
                failLegacyOp(*op, "UPSTREAM_UNAVAILABLE", "No connected upstream", nowMs);
            else if (h.labeled())
                failLegacyOp(*op, "LABELED_RESPONSE_UNAVAILABLE",
                    "Upstream supports labeled responses", nowMs);
        }
        size_t kept;
        foreach (key; legacyOrder) if (key in legacyOps) legacyOrder[kept++] = key;
        legacyOrder.length = kept;
    }

    void failLegacyAll(string code, string text, long nowMs) {
        foreach (key; legacyOrder) {
            auto op = key in legacyOps;
            if (op is null || op.terminal) continue;
            Operation tmp;
            tmp.owner = op.owner; tmp.id = op.operation; tmp.epoch = op.epoch; tmp.seq = op.seq;
            fail(tmp, code, text);
            op.terminal = true;
        }
        if (legacyActiveOp.length) legacyActiveOp = "";
        // The socket is gone and the paced lane is filtered on reset, so
        // no terminal leftover can reference these operations afterwards.
        // A new physical socket cannot deliver the old replies either, so
        // the quarantine goes with it; retained adoption instead restores
        // quarantine from the snapshot.
        foreach (key; legacyOps.keys) legacyOps.remove(key);
        legacyOrder = null;
        legacyQuarantine = null;
    }

    /// The paced lane was full after admission: publish the failure and
    /// release the slot for a query that never left.
    void failLegacyQueued(string operation, string code, string text) {
        auto op = operation in legacyOps;
        if (op is null || op.terminal || op.sent) return;
        Operation tmp;
        tmp.owner = op.owner; tmp.id = op.operation; tmp.epoch = op.epoch; tmp.seq = op.seq;
        fail(tmp, code, text);
        legacyOps.remove(operation);
    }

    private void failLegacyOp(ref LegacyPrivateOp op, string code, string text, long nowMs) {
        if (op.terminal) return;
        Operation tmp;
        tmp.owner = op.owner; tmp.id = op.operation; tmp.epoch = op.epoch; tmp.seq = op.seq;
        fail(tmp, code, text);
        op.seq = tmp.seq; op.terminal = true;
        if (legacyActiveOp == op.operation) legacyActiveOp = "";
        // Only work that reached the wire can still be answered late: hold
        // its targets until the terminator arrives or the socket goes away.
        // Queued leftovers never left, so they stay only for the gate drop.
        if (op.sent) {
            legacyQuarantine ~= LegacyQuarantine(op.command, legacyFolds(op), nowMs + LEGACY_QUARANTINE_MS);
            legacyOps.remove(op.operation);
        }
    }

    private void completeLegacyOp(ref LegacyPrivateOp op) {
        Operation tmp;
        tmp.owner = op.owner; tmp.id = op.operation; tmp.epoch = op.epoch; tmp.seq = op.seq;
        complete(tmp);
        op.terminal = true;
        if (legacyActiveOp == op.operation) legacyActiveOp = "";
        legacyOps.remove(op.operation);
    }

    /// Swallow late replies of failed (quarantined) work so neither the
    /// requester nor any other device sees them. A matching terminator
    /// settles that target and lifts its quarantine; anything else flows
    /// through untouched so engine sweeps keep their state.
    private bool quarantineSwallows(ref IRCRawEvent e, long nowMs) {
        // A single unresolved stream owns the slot until the terminator.
        // Reuse the live matcher, including multi-target advancement.
        auto q = &legacyQuarantine[0];
        LegacyPrivateOp op;
        op.command = q.command;
        op.target = q.folds[0];
        op.targets = q.folds[1 .. $];
        bool terminal;
        if (!legacyCaptures(op, e, terminal)) return false;
        if (terminal) legacyQuarantine = null;
        else {
            q.untilMs = nowMs + LEGACY_QUARANTINE_MS;
            if (op.targets.length + 1 < q.folds.length) q.folds = legacyFolds(op);
        }
        return true;
    }

    private string[] legacyFolds(ref LegacyPrivateOp op) {
        string[] folds = [foldLegacy(op.target)];
        foreach (t; op.targets) folds ~= foldLegacy(t);
        return folds;
    }

    private bool legacyTargetHit(ref LegacyPrivateOp op, string v) {
        if (!v.length) return false;
        const f = foldLegacy(v);
        if (f == foldLegacy(op.target)) return true;
        foreach (t; op.targets) if (f == foldLegacy(t)) return true;
        return false;
    }

    private void legacyConsumeTarget(ref LegacyPrivateOp op, string raw) {
        const f = foldLegacy(raw);
        if (f == foldLegacy(op.target)) {
            if (op.targets.length) {
                op.target = op.targets[0];
                op.targets = op.targets[1 .. $];
            } else op.target = "";
            return;
        }
        size_t keep;
        foreach (t; op.targets)
            if (foldLegacy(t) != f) op.targets[keep++] = t;
        op.targets.length = keep;
    }

    private bool legacyHasTargets(ref LegacyPrivateOp op) {
        return op.target.length != 0 || op.targets.length != 0;
    }

    private bool legacyCaptures(ref LegacyPrivateOp op, ref IRCRawEvent e, out bool terminalNow) {
        import std.uni : toUpper;
        // Standard-reply shrouds for a private query stream as lines only.
        if (e.command == "FAIL" || e.command == "WARN" || e.command == "NOTE") {
            const outer = e.getParams();
            if (!outer.length || outer[0].toUpper() != op.command) return false;
            terminalNow = e.command == "FAIL";
            return true;
        }
        const p = e.getParams();
        bool commandHit(string v) { return v.toUpper() == op.command; }
        switch (op.command) {
            case "WHO":
                if (e.command == "352" || e.command == "354") {
                    if (p.length < 6) return false;
                    return legacyTargetHit(op, p[1]) || legacyTargetHit(op, p[5])
                        || foldLegacy(op.target) == "*";
                }
                if (e.command == "315")
                    return (terminalNow = p.length > 1 && legacyTargetHit(op, p[1]));
                if ((e.command == "403" || e.command == "263" || e.command == "421" || e.command == "461")
                        && p.length > 1 && (legacyTargetHit(op, p[1]) || commandHit(p[1])))
                    return (terminalNow = true);
                return false;
            case "WHOIS":
                switch (e.command) {
                    case "311": case "312": case "313": case "317":
                    case "319": case "320": case "330": case "301": case "671":
                        return p.length > 1 && legacyTargetHit(op, p[1]);
                    case "401":
                        // No such nick is still an answer line; 318 ends it.
                        return p.length > 1 && legacyTargetHit(op, p[1]);
                    case "318":
                        if (p.length > 1 && legacyTargetHit(op, p[1])) {
                            legacyConsumeTarget(op, p[1]);
                            terminalNow = !legacyHasTargets(op);
                            return true;
                        }
                        return false;
                    case "263": case "421": case "461":
                        if (p.length > 1 && commandHit(p[1])) {
                            terminalNow = true;
                            return true;
                        }
                        return false;
                    default: return false;
                }
            case "WHOWAS":
                switch (e.command) {
                    case "314": case "312":
                        return p.length > 1 && legacyTargetHit(op, p[1]);
                    case "406":
                        return p.length > 1 && legacyTargetHit(op, p[1]);
                    case "369":
                        if (p.length > 1 && legacyTargetHit(op, p[1])) {
                            legacyConsumeTarget(op, p[1]);
                            terminalNow = !legacyHasTargets(op);
                            return true;
                        }
                        return false;
                    case "263": case "421": case "461":
                        if (p.length > 1 && commandHit(p[1])) {
                            terminalNow = true;
                            return true;
                        }
                        return false;
                    default: return false;
                }
            case "NAMES":
                if (e.command == "353")
                    return p.length > 2 && legacyTargetHit(op, p[2]);
                if (e.command == "366") {
                    if (p.length < 2) return false;
                    bool hit;
                    foreach (chan; p[1].split(","))
                        if (legacyTargetHit(op, chan)) {
                            legacyConsumeTarget(op, chan);
                            hit = true;
                        }
                    if (hit) terminalNow = !legacyHasTargets(op);
                    return hit;
                }
                if (e.command == "403" && p.length > 1 && legacyTargetHit(op, p[1])) {
                    legacyConsumeTarget(op, p[1]);
                    terminalNow = !legacyHasTargets(op);
                    return true;
                }
                return false;
            case "LIST":
                if (e.command == "321" || e.command == "322") return true;
                if (e.command == "323" || e.command == "416") {
                    terminalNow = true;
                    return true;
                }
                if ((e.command == "263" || e.command == "421" || e.command == "461")
                        && p.length > 1 && commandHit(p[1])) {
                    terminalNow = true;
                    return true;
                }
                return false;
            case "USERHOST":
                if (e.command == "302") {
                    terminalNow = true;
                    return true;
                }
                if (e.command == "461" && p.length > 1 && commandHit(p[1])) {
                    terminalNow = true;
                    return true;
                }
                return false;
            default: return false;
        }
    }

    /// Observe BEFORE semantic early returns, AFTER sensitive services interception.
    /// true means private query/control output: do not fold or broadcast it.
    bool observeResponse(ref IRCRawEvent e, bool historical = false) {
        string id = e.getTag("label");
        if (id.startsWith("bnc-")) e.tagsJson = publicTags(e.tagsJson).toString();
        const parent = e.getTag("batch");
        auto bp = parent in batches;
        const params = e.getParams();
        bool ownedHistorical = bp !is null && !bp.quarantined && bp.operation.startsWith("bnc-");
        if (historical && e.command == "BATCH" && params.length && params[0].startsWith("-")) {
            if (auto closed = params[0][1 .. $] in batches)
                ownedHistorical = !closed.quarantined && closed.operation.startsWith("bnc-");
        }
        // Historical descendants of a LIVE-established owned root are still
        // part of that response. A historical standalone label cannot acquire
        // ownership or settle a current operation.
        if (historical && !ownedHistorical) return false;
        if (bp !is null && bp.operation.length && id.length && bp.operation != id) {
            bp.quarantined = true;
            return true;
        }
        if (!id.length && bp !is null) id = bp.operation;
        auto p = id in operations;
        bool closing;
        string ref_;
        if (e.command == "BATCH" && params.length && params[0].length > 1) {
            ref_ = params[0][1 .. $]; closing = params[0][0] == '-';
            if (closing) {
                if (auto b = ref_ in batches) { id = b.operation; p = id in operations; }
            } else {
                // The connection already tracks ordinary replay batches.
                // Their lifetime must not exhaust the private response budget.
                if (auto existing = ref_ in batches) {
                    existing.quarantined = true;
                    if (auto original = existing.operation in operations)
                        fail(*original, "INVALID_RESPONSE", "Malformed upstream response batch");
                    if (p !is null) fail(*p, "INVALID_RESPONSE", "Malformed upstream response batch");
                    return true;
                }
                if (!id.startsWith("bnc-")) return false;
                const bad = batches.length >= 256
                    || (bp !is null && bp.quarantined);
                // A directly labeled root may sit inside a non-private batch.
                // Unknown or historical parents were rejected by replayContext.
                const ownedParent = bp is null ? "" : parent;
                size_t depth; string walk = ownedParent;
                while (walk.length && depth <= 16) {
                    auto ancestor = walk in batches;
                    if (ancestor is null) break;
                    walk = ancestor.parent; ++depth;
                }
                if (bad || depth >= 16) {
                    if (p !is null) fail(*p, "INVALID_RESPONSE", "Malformed upstream response batch");
                    if (batches.length < 256) batches[ref_] = OwnedBatch(ownedParent, id, true);
                    return true;
                }
                batches[ref_] = OwnedBatch(ownedParent, id, false);
                if (p !is null && !p.root.length) p.root = ref_;
            }
        }
        if (p is null) {
            const hidden = id.startsWith("bnc-") || (bp !is null && bp.quarantined);
            if (closing) {
                foreach (ref b; batches) if (b.parent == ref_) b.quarantined = true;
                batches.remove(ref_);
            }
            return hidden;
        }
        const privateOnly = e.command == "BATCH" || e.command == "ACK"
            || e.command == "FAIL" || e.command == "WARN" || e.command == "NOTE"
            || (e.command.length == 3 && e.command[0] >= '0' && e.command[0] <= '9');
        if (closing) {
            bool unclosedChild;
            foreach (ref b; batches) if (b.parent == ref_) {
                b.quarantined = true; unclosedChild = true;
            }
            if (unclosedChild) {
                fail(*p, "INVALID_RESPONSE", "Malformed upstream response batch");
                batches.remove(ref_);
                return true;
            }
        }
        if (!p.terminal && p.dispatchEpoch == h.epoch()) {
            line(*p, e);
            e.bncSession = p.owner.session; e.bncBinding = p.owner.binding; e.bncRequest = p.owner.request;
            // Remove the private label from the ordinary semantic copy.
            e.tagsJson = publicTags(e.tagsJson).toString();
            if (closing && ref_ == p.root) complete(*p);
            else if (!p.root.length && e.command != "BATCH") complete(*p);
        }
        if (closing) {
            foreach (ref b; batches) if (b.parent == ref_) b.quarantined = true;
            batches.remove(ref_);
        }
        return privateOnly;
    }

    void expireOperations(long nowMs) {
        expireLegacy(nowMs);
        foreach (ref g; groups) if (!g.response.terminal) {
            if (g.response.owner.deadlineMs <= nowMs)
                fail(g.response, "RESPONSE_TIMEOUT", "Upstream response timed out");
            else if (!h.connected() || g.response.dispatchEpoch != h.epoch())
                fail(g.response, "UPSTREAM_UNAVAILABLE", "No connected upstream");
            else if (!h.labeled())
                fail(g.response, "LABELED_RESPONSE_UNAVAILABLE", "Upstream does not support labeled responses");
        }
        foreach (ref op; operations) {
            if (op.terminal) continue;
            if (op.owner.deadlineMs <= nowMs) fail(op, "RESPONSE_TIMEOUT", "Upstream response timed out");
            else if (op.id == "monitor" && op.waiting.length
                    && (!h.connected() || op.dispatchEpoch != h.epoch()))
                fail(op, "UPSTREAM_UNAVAILABLE", "Monitor status is unavailable");
            else if (op.id != "monitor" && (!h.connected() || op.dispatchEpoch != h.epoch()))
                fail(op, "UPSTREAM_UNAVAILABLE", "No connected upstream");
            else if (op.id != "monitor" && !h.labeled())
                fail(op, "LABELED_RESPONSE_UNAVAILABLE", "Upstream does not support labeled responses");
        }
        // Late private labels are recognized by namespace even after their
        // completed record is released. Open ancestry stays until its close.
        foreach (key; operations.keys) if (operations[key].terminal) operations.remove(key);
        foreach (key; groups.keys) {
            auto g = &groups[key];
            if (!g.response.terminal || g.dispatched.length != g.children.length) continue;
            foreach (child; g.children) { childGroups.remove(child); operations.remove(child); }
            groups.remove(key);
        }
    }

    void tick(long nowMs) {
        expireOperations(nowMs);
        expireBncMonitorSessions(nowMs);
    }
    void newSocket(long nowMs) {
        failLegacyAll("UPSTREAM_UNAVAILABLE", "No connected upstream", nowMs);
        foreach (ref g; groups) if (!g.response.terminal)
            fail(g.response, "UPSTREAM_UNAVAILABLE", "No connected upstream");
        foreach (ref op; operations) if (!op.terminal)
            fail(op, "UPSTREAM_UNAVAILABLE", "No connected upstream");
        operations = null; batches = null; statuses = null;
        groups = null; childGroups = null;
        retainedWrites = null;
        activeUnion = null; unconfirmed = null;
        expireBncMonitorSessions(nowMs);
    }

    private Json leaseJson(MonitorLease lease) {
        auto j = Json.emptyObject; j["binding"] = lease.binding;
        j["revision"] = lease.revision; j["expiresAtMs"] = lease.expiresAtMs;
        j["nicks"] = strings(lease.nicks); return j;
    }
    private static Json strings(const string[] values) {
        auto a = Json.emptyArray; foreach (v; values) a ~= Json(v); return a;
    }
    private static string[] stringArray(Json a) {
        string[] values;
        if (a.type != Json.Type.array) throw new Exception("invalid array");
        foreach (v; a) { if (v.type != Json.Type.string) throw new Exception("invalid nick"); values ~= v.get!string; }
        return values;
    }
    private MonitorLease decodeLease(string raw) {
        auto j = parseJsonString(raw); MonitorLease l;
        l.binding = j["binding"].get!string; l.revision = j["revision"].get!long;
        l.expiresAtMs = j["expiresAtMs"].get!long; l.nicks = stringArray(j["nicks"]);
        if (!uuid(l.binding) || l.revision < 0 || l.nicks.length > 100) throw new Exception("invalid lease");
        return l;
    }
    /// Owner+assignment fenced CAS. Redis I/O may yield; no in-memory state changes before success.
    private bool commit(string sid, string previous, string next) {
        auto r = redis.getDb().eval!string(
            "if redis.call('HGET',KEYS[1],ARGV[1]) ~= ARGV[2] or redis.call('EXISTS',KEYS[2]) ~= 0 then return '0' end "
            ~ "if (redis.call('HGET',KEYS[3],ARGV[3]) or '') ~= ARGV[4] then return '0' end "
            ~ "if ARGV[5] == '' then redis.call('HDEL',KEYS[3],ARGV[3]) else redis.call('HSET',KEYS[3],ARGV[3],ARGV[5]) end return '1'",
            [RedisKeys.networkAssignments(), RedisKeys.routingMove(nid), RedisKeys.bncMonitorSessions(nid)],
            [nid, serverId, sid, previous, next]);
        return !r.empty && r.front == "1";
    }
    private bool presenceValid(string sid, long nowMs) {
        string[] ids;
        foreach (v; redis.getDb().smembers(RedisKeys.bncClients())) ids ~= v.idup;
        foreach (id; ids) {
            const raw = redis.getDb().get(RedisKeys.bncClient(id));
            if (!raw.length) continue;
            try {
                auto j = parseJsonString(raw);
                if (j["holderSessionId"].type != Json.Type.string || j["holderSessionId"].get!string != sid) continue;
                const stamp = j["updatedAtMs"].get!long;
                return j["userId"].get!string == uid && j["networkId"].get!string == nid
                    && stamp <= nowMs + 5_000 && nowMs - stamp <= 60_000;
            } catch (Exception) {}
        }
        return false;
    }
    private void restoreLeases(long nowMs) {
        if (restoredLeases) return;
        if (redis is null) { restoredLeases = true; return; }
        string[] fields;
        MonitorLease[string] loaded;
        foreach (v; redis.getDb().hkeys(RedisKeys.bncMonitorSessions(nid))) fields ~= v.idup;
        foreach (sid; fields) {
            const raw = redis.getDb().hget(RedisKeys.bncMonitorSessions(nid), sid);
            try {
                auto l = decodeLease(raw);
                if (uuid(sid) && l.expiresAtMs > nowMs) {
                    if (auto old = sid in leases)
                        if (old.binding == l.binding) l.seq = old.seq;
                    loaded[sid] = l;
                }
                else commit(sid, raw, "");
            } catch (Exception) { commit(sid, raw, ""); }
        }
        leases = loaded;
        restoredLeases = true;
    }
    private bool validNick(string n) {
        if (!n.length || n.length > 128 || n[0] == ':' || n[0] == '#') return false;
        foreach (ubyte c; cast(const(ubyte)[])n)
            if (c <= 32 || c == 127 || c == ',' || c == '!' || c == '@') return false;
        return true;
    }
    private string[] unique(const string[] nicks) {
        bool[string] seen; string[] result;
        foreach (n; nicks) if (validNick(n) && h.fold(n) !in seen) { seen[h.fold(n)] = true; result ~= n; }
        return result;
    }
    private void pruneLeases(long nowMs) {
        foreach (sid; leases.keys) if (leases[sid].expiresAtMs <= nowMs) {
            const raw = redis.getDb().hget(RedisKeys.bncMonitorSessions(nid), sid);
            if (commit(sid, raw, "")) leases.remove(sid);
        }
    }

    private void notifyLeaseChange(string sid, MonitorLease l, string[] rejected) {
        bool pendingOwner;
        bool[string] removed;
        foreach (n; rejected) removed[h.fold(n)] = true;
        foreach (ref pending; operations) {
            if (pending.id != "monitor" || pending.terminal
                    || pending.owner.session != sid || pending.owner.binding != l.binding) continue;
            pendingOwner = true;
            string[] allRejected;
            if (pending.result.type == Json.Type.object && pending.result["rejected"].type == Json.Type.array)
                allRejected = stringArray(pending.result["rejected"]);
            allRejected ~= rejected;
            pending.result = result(l, unique(allRejected));
            full(pending, rejected);
            string[] waiting;
            foreach (n; pending.waiting) if (n !in removed) waiting ~= n;
            pending.waiting = waiting;
            if (!waiting.length) complete(pending);
        }
        if (pendingOwner) return;
        Operation op; op.id = "monitor_update"; op.epoch = h.epoch();
        op.owner = BncCommandOwner(sid, l.binding, "", 0); op.seq = l.revision - 1;
        op.result = result(l, rejected); complete(op);
    }

    private Json result(MonitorLease l, string[] rejected = null) {
        auto j = Json.emptyObject; j["revision"] = l.revision;
        j["nicks"] = strings(l.nicks); j["rejected"] = strings(rejected); return j;
    }
    private void numeric(ref Operation op, string code, string[] params) {
        auto e = IRCRawEvent(network, code);
        e.setParams(params); line(op, e);
    }
    private void full(ref Operation op, string[] rejected) {
        if (rejected.length) numeric(op, "734", [h.ownNick(), to!string(h.monitorLimit() ? h.monitorLimit() : 100), rejected.join(","), "Monitor list is full."]);
    }
    private bool statusLine(ref Operation op, string nick) {
        auto p = h.fold(nick) in statuses;
        if (p is null || p.epoch != h.epoch() || !h.connected()) return false;
        numeric(op, p.online ? "730" : "731", [h.ownNick(), p.online ? p.onlineMask : p.nick]); return true;
    }
    private string monitorKey(BncCommandOwner o) { return "monitor:" ~ o.session ~ ":" ~ o.request; }

    void handleBncMonitor(IRCCommand c, long nowMs) {
        auto owner = ownerOf(c);
        if (!validOwner(owner)) return;
        if (redis is null) {
            reject(owner, "MONITOR_UNAVAILABLE", "Monitor state is unavailable", "monitor");
            return;
        }
        while (busy) yield();
        busy = true; scope(exit) busy = false;
        Operation op; op.id = "monitor"; op.owner = owner; op.epoch = h.epoch();
        op.dispatchEpoch = h.epoch();
        try {
            auto payload = parseJsonString(c.bncPayload);
            if (payload["epoch"].type == Json.Type.string && payload["epoch"].get!string.length)
                op.epoch = payload["epoch"].get!string;
            if (c.userId != uid) { fail(op, "STALE_BINDING", "Monitor binding is no longer active"); return; }
            if (owner.deadlineMs <= nowMs) { fail(op, "RESPONSE_TIMEOUT", "Upstream response timed out"); return; }
            restoreLeases(nowMs);
            pruneLeases(nowMs);
            const key = RedisKeys.bncMonitorSessions(nid);
            const raw = redis.getDb().hget(key, owner.session);
            MonitorLease old; bool exists;
            if (raw.length) { old = decodeLease(raw); exists = old.expiresAtMs > nowMs; }
            const verb = payload["verb"].get!string;
            const revision = payload["revision"].get!long;
            auto requested = unique(stringArray(payload["nicks"]));
            if (verb != "+" && verb != "-" && verb != "C" && verb != "L" && verb != "S"
                    && verb != "replace" && verb != "detach" && verb != "refresh") {
                fail(op, "INVALID_COMMAND", "Invalid monitor command"); return;
            }
            const creating = verb == "replace" && revision == 0;
            if (creating) {
                if ((exists && old.binding != owner.binding) || !presenceValid(owner.session, nowMs)) {
                    fail(op, "STALE_BINDING", "Monitor binding is no longer active"); return;
                }
                // Replaying initial admission is idempotent, never reset an existing list.
                if (exists && old.binding == owner.binding) { op.result = result(old); complete(op); return; }
            } else if (!exists || old.binding != owner.binding) {
                fail(op, "STALE_BINDING", "Monitor binding is no longer active"); return;
            }
            const mutation = verb == "+" || verb == "-" || verb == "C" || verb == "replace";
            if (!creating && verb != "detach" && revision != old.revision + (mutation ? 1 : 0)) {
                fail(op, "STALE_REVISION", "Monitor revision is no longer current"); return;
            }
            if (payload["epoch"].type == Json.Type.string && payload["epoch"].get!string.length
                    && payload["epoch"].get!string != h.epoch()) {
                fail(op, "STALE_EPOCH", "Upstream connection changed"); return;
            }
            if (verb == "detach") {
                if (!commit(owner.session, raw, "")) { fail(op, "STALE_BINDING", "Monitor binding is no longer active"); return; }
                leases.remove(owner.session); old.nicks = null; op.result = result(old); complete(op); reconcileMonitorUnionImpl(); return;
            }
            auto next = old; next.binding = owner.binding; next.expiresAtMs = nowMs + 60_000;
            string[] rejected, accepted;
            if ((verb == "+" || verb == "S" || (verb == "replace" && requested.length))
                    && (!h.connected() || !h.monitorSupported())) {
                fail(op, !h.monitorSupported() ? "MONITOR_UNAVAILABLE" : "UPSTREAM_UNAVAILABLE", "Monitor status is unavailable"); return;
            }
            if (verb == "replace") next.nicks = null;
            if (verb == "C") next.nicks = null;
            if (verb == "-") {
                bool[string] remove; foreach (n; requested) remove[h.fold(n)] = true;
                next.nicks = null; foreach (n; old.nicks) if (h.fold(n) !in remove) next.nicks ~= n;
            }
            if (verb == "+" || verb == "replace") {
                bool[string] union_; foreach (n; h.webNicks()) union_[h.fold(n)] = true;
                foreach (sid, l; leases) if (sid != owner.session && l.expiresAtMs > nowMs)
                    foreach (n; l.nicks) union_[h.fold(n)] = true;
                foreach (n; next.nicks) union_[h.fold(n)] = true;
                bool[string] own; foreach (n; next.nicks) own[h.fold(n)] = true;
                foreach (n; requested) {
                    const folded = h.fold(n);
                    if (folded in own) { accepted ~= n; continue; }
                    if (!h.monitorSupported() || next.nicks.length >= 100
                            || (h.monitorLimit() && folded !in union_ && union_.length >= h.monitorLimit())) { rejected ~= n; continue; }
                    if (!h.connected() && folded !in statuses) { fail(op, "UPSTREAM_UNAVAILABLE", "No connected upstream"); return; }
                    next.nicks ~= n; accepted ~= n; own[folded] = true; union_[folded] = true;
                }
            }
            if ((verb == "+" || verb == "S") && (!h.connected() || !h.monitorSupported())) {
                fail(op, !h.monitorSupported() ? "MONITOR_UNAVAILABLE" : "UPSTREAM_UNAVAILABLE", "Monitor status is unavailable"); return;
            }
            if (mutation) next.revision = revision;
            if (!commit(owner.session, raw, leaseJson(next).toString())) {
                fail(op, "STALE_BINDING", "Monitor binding is no longer active"); return;
            }
            leases[owner.session] = next; op.result = result(next, rejected);
            // Install waiter BEFORE MONITOR + can synchronously deliver initial state.
            if (verb == "+" || verb == "S" || (verb == "replace" && accepted.length)) {
                auto targets = verb == "S" ? next.nicks : accepted;
                foreach (n; targets) if (!statusLine(op, n)) op.waiting ~= h.fold(n);
            }
            if (verb == "L") {
                if (next.nicks.length) numeric(op, "732", [h.ownNick(), next.nicks.join(",")]);
                numeric(op, "733", [h.ownNick(), "End of MONITOR list"]);
            }
            full(op, rejected);
            const operationKey = monitorKey(owner);
            operations[operationKey] = op;
            reconcileMonitorUnionImpl();
            auto pending = operationKey in operations;
            if (pending !is null && !pending.terminal) {
                if (!pending.waiting.length) complete(*pending);
                else h.write("MONITOR S");
            }
        } catch (Exception) {
            if (auto pending = monitorKey(owner) in operations)
                fail(*pending, "UPSTREAM_UNAVAILABLE", "Monitor state is unavailable");
            else fail(op, "UPSTREAM_UNAVAILABLE", "Monitor state is unavailable");
        }
    }

    void expireBncMonitorSessions(long nowMs) {
        if (redis is null) return;
        if (busy) return;
        busy = true; scope(exit) busy = false;
        restoreLeases(nowMs);
        pruneLeases(nowMs);
        reconcileMonitorUnionImpl();
    }

    /// Web interests first, then stable holder UUID/list order. The persisted web
    /// desired list is never truncated when the upstream capacity shrinks.
    void reconcileMonitorUnion() {
        if (redis is null) return;
        if (busy) return;
        busy = true; scope(exit) busy = false;
        reconcileMonitorUnionImpl();
    }

    private void reconcileMonitorUnionImpl() {
        string[string] desired;
        const limit = h.monitorLimit();
        string[] rejectedWeb;
        foreach (n; h.webNicks()) {
            const key = h.fold(n);
            if (key in desired) continue;
            if (limit && desired.length >= limit) rejectedWeb ~= n;
            else desired[key] = n;
        }
        if (rejectedWeb != reportedWebRejection) {
            reportedWebRejection = rejectedWeb.dup;
            if (rejectedWeb.length && h.warning !is null)
                h.warning("MONITOR capacity rejected web targets: " ~ rejectedWeb.join(","));
        }
        auto sids = leases.keys; sort(sids);
        foreach (sid; sids) {
            auto l = leases[sid]; string[] kept, rejected;
            foreach (n; l.nicks) {
                const key = h.fold(n);
                if (key !in desired && limit && desired.length >= limit) rejected ~= n;
                else { desired[key] = n; kept ~= n; }
            }
            if (rejected.length) {
                const previous = redis.getDb().hget(RedisKeys.bncMonitorSessions(nid), sid);
                l.nicks = kept; ++l.revision;
                if (!commit(sid, previous, leaseJson(l).toString())) continue;
                leases[sid] = l;
                notifyLeaseChange(sid, l, rejected);
            }
        }
        if (!h.connected() || !h.monitorSupported()) return;
        string[] removed, added;
        foreach (k, n; activeUnion) if (k !in desired) removed ~= n;
        foreach (k, n; desired) if (k !in activeUnion) { added ~= n; unconfirmed[k] = true; }
        foreach (wire; h.monitorLines("-", removed, limit)) h.write(wire);
        foreach (wire; h.monitorLines("+", added, limit)) h.write(wire);
        activeUnion = desired;
    }

    /// Returns true for union-only numerics that MUST NOT reach generic fanout.
    /// 730/731 ordinary copies contain only web-persisted interests.
    bool observeMonitorNumeric(ref IRCRawEvent e) {
        while (busy) yield();
        busy = true; scope(exit) busy = false;
        const p = e.getParams();
        if (e.command == "732" || e.command == "733") return true;
        if (e.command == "734") {
            if (p.length >= 3) foreach (mask; p[2].split(",")) {
                const k = h.fold(mask);
                if (k !in unconfirmed) continue;
                unconfirmed.remove(k); activeUnion.remove(k);
                foreach (sid; leases.keys) {
                    auto l = leases[sid]; string[] kept, rejected;
                    foreach (n; l.nicks) { if (h.fold(n) == k) rejected ~= n; else kept ~= n; }
                    if (!rejected.length) continue;
                    const raw = redis.getDb().hget(RedisKeys.bncMonitorSessions(nid), sid);
                    l.nicks = kept; ++l.revision;
                    if (commit(sid, raw, leaseJson(l).toString())) {
                        leases[sid] = l;
                        notifyLeaseChange(sid, l, rejected);
                    }
                }
            }
            return true;
        }
        if (e.command != "730" && e.command != "731") return false;
        if (p.length < 2) return false;
        bool[string] web;
        foreach (nick; h.webNicks()) web[h.fold(nick)] = true;
        string[] webMasks;
        foreach (mask; p[1].split(",")) {
            const bang = mask.indexOf('!'); const nick = bang < 0 ? mask : mask[0 .. bang];
            const key = h.fold(nick); if (!key.length) continue;
            if (key in web) webMasks ~= mask;
            MonitorStatus value = MonitorStatus(nick, e.command == "730" ? mask : "", e.command == "730", h.epoch());
            auto old = key in statuses;
            const changed = old is null || old.epoch != value.epoch || old.online != value.online || old.onlineMask != value.onlineMask;
            statuses[key] = value; unconfirmed.remove(key);
            bool[string] initialOwners;
            foreach (ref op; operations) if (op.id == "monitor" && !op.terminal) {
                string[] remaining; bool answered;
                foreach (waiting; op.waiting) { if (waiting == key) answered = true; else remaining ~= waiting; }
                if (!answered) continue;
                initialOwners[op.owner.session] = true; statusLine(op, nick); op.waiting = remaining;
                if (!remaining.length) complete(op);
            }
            if (!changed) continue;
            foreach (sid; leases.keys) {
                auto l = &leases[sid]; bool interested;
                foreach (n; l.nicks) if (h.fold(n) == key) { interested = true; break; }
                if (!interested || sid in initialOwners) continue;
                Operation op; op.id = "monitor_presence"; op.epoch = h.epoch();
                op.owner = BncCommandOwner(sid, l.binding, "", 0); op.seq = l.seq;
                numeric(op, e.command, [h.ownNick(), value.online ? value.onlineMask : value.nick]); l.seq = op.seq;
            }
        }
        if (!webMasks.length) return true;
        auto webParams = p.dup;
        webParams[1] = webMasks.join(",");
        e.setParams(webParams);
        if (p.length == 2) e.text = webParams[1];
        return false;
    }

    /// Call once per live AWAY/ACCOUNT/CHGHOST/SETNAME before roster mutation.
    void publishPresence(ref IRCRawEvent e, string[] sharedChannels, bool historical) {
        if (historical || (e.command != "AWAY" && e.command != "ACCOUNT"
                && e.command != "CHGHOST" && e.command != "SETNAME")) return;
        auto j = Json.emptyObject; j["nid"] = nid;
        auto v = Json.emptyObject; v["c"] = e.command; v["n"] = e.nick;
        v["px"] = e.prefix; v["p"] = parseJsonString(e.paramsJson);
        j["event"] = v; j["sharedChannels"] = strings(sharedChannels);
        auto out_ = IRCRawEvent(network, "BNC_PRESENCE"); out_.networkId = nid;
        out_.bncPresencePayload = j.toString(); h.emit(out_);
    }

    /// Complete semantic handoff, including terminal quarantine and all ancestors.
    string snapshot() {
        auto j = Json.emptyObject; j["version"] = 1;
        auto ops = Json.emptyObject;
        foreach (key, op; operations) {
            auto v = Json.emptyObject;
            v["sid"] = op.owner.session; v["binding"] = op.owner.binding;
            v["request"] = op.owner.request; v["deadlineMs"] = op.owner.deadlineMs;
            v["id"] = op.id; v["epoch"] = op.epoch; v["root"] = op.root;
            v["seq"] = op.seq; v["terminal"] = op.terminal;
            v["result"] = op.result.type == Json.Type.object ? op.result : Json.emptyObject;
            v["group"] = op.group;
            v["waiting"] = strings(op.waiting); ops[key] = v;
        }
        j["operations"] = ops;
        auto gs = Json.emptyObject;
        foreach (key, g; groups) {
            auto v = Json.emptyObject; auto op = g.response;
            v["sid"] = op.owner.session; v["binding"] = op.owner.binding;
            v["request"] = op.owner.request; v["deadlineMs"] = op.owner.deadlineMs;
            v["epoch"] = op.epoch; v["seq"] = op.seq; v["terminal"] = op.terminal;
            v["children"] = strings(g.children); v["dispatched"] = strings(g.dispatched.keys);
            v["remaining"] = cast(long)g.remaining; gs[key] = v;
        }
        j["groups"] = gs;
        auto bs = Json.emptyObject;
        foreach (key, b; batches) {
            auto v = Json.emptyObject; v["parent"] = b.parent;
            v["operation"] = b.operation; v["quarantined"] = b.quarantined; bs[key] = v;
        }
        j["batches"] = bs;
        auto legacy = Json.emptyArray;
        foreach (key; legacyOrder) {
            auto op = key in legacyOps;
            if (op is null) continue;
            auto v = Json.emptyObject;
            v["sid"] = op.owner.session; v["binding"] = op.owner.binding;
            v["request"] = op.owner.request; v["deadlineMs"] = op.owner.deadlineMs;
            v["operation"] = op.operation; v["command"] = op.command;
            v["target"] = op.target; v["targets"] = strings(op.targets);
            v["wire"] = op.wire; v["epoch"] = op.epoch;
            v["sentAtMs"] = op.sentAtMs; v["sent"] = op.sent;
            v["seq"] = op.seq; v["terminal"] = op.terminal;
            legacy ~= v;
        }
        j["legacy"] = legacy;
        j["legacyActive"] = legacyActiveOp;
        auto legacyQuarantineJson = Json.emptyArray;
        foreach (q; legacyQuarantine) {
            auto v = Json.emptyObject;
            v["command"] = q.command; v["folds"] = strings(q.folds); v["untilMs"] = q.untilMs;
            legacyQuarantineJson ~= v;
        }
        j["legacyQuarantine"] = legacyQuarantineJson;
        auto ls = Json.emptyObject;
        foreach (sid, l; leases) { auto v = leaseJson(l); v["seq"] = l.seq; ls[sid] = v; }
        j["leases"] = ls;
        auto ss = Json.emptyObject;
        foreach (key, s; statuses) {
            auto v = Json.emptyObject; v["nick"] = s.nick; v["onlineMask"] = s.onlineMask;
            v["online"] = s.online; v["epoch"] = s.epoch; ss[key] = v;
        }
        j["statuses"] = ss;
        auto union_ = Json.emptyObject; foreach (k, n; activeUnion) union_[k] = n;
        j["activeUnion"] = union_; j["unconfirmed"] = strings(unconfirmed.keys);
        return j.toString();
    }
    /// Restore only for the retained socket, before reading attach backlog.
    /// Malformed state fails closed; caller must abort retained-socket adoption.
    void restore(string payload) {
        if (!payload.length) return;
        auto j = parseJsonString(payload);
        if (j["version"].get!int != 1) throw new Exception("incompatible BNC engine ownership");
        Operation[string] nextOps; OwnedBatch[string] nextBatches;
        foreach (string key, Json v; j["operations"]) {
            Operation op; op.owner = BncCommandOwner(v["sid"].get!string, v["binding"].get!string,
                v["request"].get!string, v["deadlineMs"].get!long);
            if (!validOwner(op.owner)) throw new Exception("invalid BNC operation owner");
            op.id = v["id"].get!string; op.epoch = v["epoch"].get!string;
            op.dispatchEpoch = h.epoch();
            op.root = v["root"].get!string; op.seq = v["seq"].get!long;
            op.terminal = v["terminal"].get!bool; op.result = v["result"];
            op.waiting = stringArray(v["waiting"]); nextOps[key] = op;
            if (v["group"].type == Json.Type.string) nextOps[key].group = v["group"].get!string;
        }
        OwnedGroup[string] nextGroups;
        string[string] nextChildren;
        if (j["groups"].type != Json.Type.undefined) foreach (string key, Json v; j["groups"]) {
            OwnedGroup g;
            g.response.owner = BncCommandOwner(v["sid"].get!string, v["binding"].get!string,
                v["request"].get!string, v["deadlineMs"].get!long);
            if (!validOwner(g.response.owner)) throw new Exception("Invalid BNC group owner");
            g.response.id = key; g.response.epoch = v["epoch"].get!string;
            g.response.dispatchEpoch = h.epoch();
            g.response.seq = v["seq"].get!long; g.response.terminal = v["terminal"].get!bool;
            g.children = stringArray(v["children"]);
            const remaining = v["remaining"].get!long;
            if (remaining < 0 || remaining > g.children.length || !g.children.length || g.children.length > 2_000)
                throw new Exception("Invalid BNC group progress");
            g.remaining = cast(size_t)remaining;
            foreach (child; g.children) {
                if (child in nextChildren || !child.startsWith("bnc-") || !uuid(child[4 .. $]))
                    throw new Exception("Invalid BNC child operation");
                nextChildren[child] = key;
            }
            foreach (child; stringArray(v["dispatched"])) {
                if (nextChildren.get(child, "") != key) throw new Exception("Invalid BNC child progress");
                g.dispatched[child] = true;
            }
            nextGroups[key] = g;
        }
        foreach (key, op; nextOps) if (op.group.length) {
            if (op.group !in nextGroups || nextChildren.get(key, "") != op.group)
                throw new Exception("Missing BNC operation group");
        }
        foreach (string key, Json v; j["batches"]) {
            if (nextBatches.length >= 256) throw new Exception("too many BNC batches");
            nextBatches[key] = OwnedBatch(v["parent"].get!string, v["operation"].get!string, v["quarantined"].get!bool);
        }
        foreach (key, b; nextBatches) {
            string walk = b.parent; size_t depth;
            bool[string] seen;
            while (walk.length) {
                if (walk == key || walk in seen || ++depth > 16)
                    throw new Exception("Invalid BNC batch ancestry");
                seen[walk] = true;
                auto ancestor = walk in nextBatches;
                if (ancestor is null) {
                    if (!b.quarantined) throw new Exception("Missing BNC batch parent");
                    break;
                }
                walk = ancestor.parent;
            }
        }
        // Older retained snapshots also included unrelated replay batches.
        foreach (ref batch; nextBatches)
            if (auto ancestor = batch.parent in nextBatches)
                if (!ancestor.operation.startsWith("bnc-")) batch.parent = "";
        foreach (key; nextBatches.keys)
            if (!nextBatches[key].operation.startsWith("bnc-")) nextBatches.remove(key);
        if (j["legacy"].type != Json.Type.undefined) {
            LegacyPrivateOp[string] nextLegacy;
            string[] nextOrder;
            foreach (Json v; j["legacy"]) {
                LegacyPrivateOp op;
                op.owner = BncCommandOwner(v["sid"].get!string, v["binding"].get!string,
                    v["request"].get!string, v["deadlineMs"].get!long);
                if (!validOwner(op.owner)) throw new Exception("invalid BNC legacy owner");
                op.operation = v["operation"].get!string;
                if (!op.operation.startsWith("bnc-") || !uuid(op.operation[4 .. $])
                        || (op.operation in nextLegacy) !is null)
                    throw new Exception("invalid BNC legacy operation");
                op.command = v["command"].get!string;
                if (!isLegacyCommand(op.command)) throw new Exception("invalid BNC legacy command");
                op.target = v["target"].get!string;
                op.targets = stringArray(v["targets"]);
                if (op.targets.length > 64) throw new Exception("invalid BNC legacy targets");
                op.wire = v["wire"].get!string;
                if (legacyCommandOf(op.wire) != op.command)
                    throw new Exception("invalid BNC legacy wire");
                op.epoch = v["epoch"].get!string;
                if (!op.epoch.length) throw new Exception("invalid BNC legacy epoch");
                op.sentAtMs = v["sentAtMs"].get!long;
                op.sent = v["sent"].get!bool;
                op.seq = v["seq"].get!long;
                op.terminal = v["terminal"].get!bool;
                // Re-fenced to this socket's reading; the accepted epoch is
                // preserved for matching the private envelopes.
                op.dispatchEpoch = h.epoch();
                nextLegacy[op.operation] = op;
                nextOrder ~= op.operation;
                if (nextOrder.length > 64) throw new Exception("too many BNC legacy operations");
            }
            string active;
            if (j["legacyActive"].type == Json.Type.string) active = j["legacyActive"].get!string;
            if (active.length) {
                auto a = active in nextLegacy;
                if (a is null || !a.sent || a.terminal)
                    throw new Exception("invalid BNC legacy active operation");
            } else {
                foreach (key, ref op; nextLegacy)
                    if (op.sent && !op.terminal)
                        throw new Exception("missing BNC legacy active operation");
            }
            legacyOps = nextLegacy;
            legacyOrder = nextOrder;
            legacyActiveOp = active;
            legacyQuarantine = null;
            if (j["legacyQuarantine"].type != Json.Type.undefined) {
                foreach (Json v; j["legacyQuarantine"]) {
                    if (active.length || legacyQuarantine.length)
                        throw new Exception("too many BNC legacy quarantines");
                    auto folds = stringArray(v["folds"]);
                    if (!isLegacyCommand(v["command"].get!string) || !folds.length || folds.length > LEGACY_MAX_TARGETS)
                        throw new Exception("invalid BNC legacy quarantine");
                    legacyQuarantine ~= LegacyQuarantine(v["command"].get!string, folds, v["untilMs"].get!long);
                }
            }
        }
        foreach (string sid, Json v; j["leases"]) {
            auto l = decodeLease(v.toString()); l.seq = v["seq"].get!long; leases[sid] = l;
        }
        foreach (string key, Json v; j["statuses"])
            statuses[key] = MonitorStatus(v["nick"].get!string, v["onlineMask"].get!string,
                v["online"].get!bool, h.epoch());
        foreach (string key, Json v; j["activeUnion"]) activeUnion[key] = v.get!string;
        foreach (key; stringArray(j["unconfirmed"])) unconfirmed[key] = true;
        operations = nextOps; batches = nextBatches;
        groups = nextGroups; childGroups = nextChildren;
        // Redis remains authoritative; restoreLeases checks lease expiry on first tick.
        restoredLeases = false;
    }
}

/// Callable from the standalone connection protocol registry; performs no I/O.
void runBncOwnershipProtocolChecks() {
    import std.uni : toLower;
    string[] writes;
    Json[] replies;
    Json[] presences;
    string epoch = "socket-1";
    BncEngineHooks hooks;
    hooks.epoch = () => epoch;
    hooks.connected = () => true;
    hooks.labeled = () => true;
    hooks.write = (string s) { writes ~= s; };
    hooks.emit = (IRCRawEvent e) {
        if (e.bncResponsePayload.length) replies ~= parseJsonString(e.bncResponsePayload);
        else if (e.bncPresencePayload.length) presences ~= parseJsonString(e.bncPresencePayload);
    };
    hooks.fold = (string s) => s.toLower();
    auto state = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    auto owner = BncCommandOwner("11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "33333333-3333-4333-8333-333333333333", 30_000);
    auto label = state.writeOwned("WHO #test", owner, 1, epoch);
    assert(label.startsWith("bnc-") && writes.length == 1);
    assert(writes[0] == "@label=" ~ label ~ " WHO #test");
    IRCRawEvent event(string command, string[] params, string label_ = "", string batch = "") {
        auto e = IRCRawEvent("test", command); e.setParams(params);
        if (label_.length) e.addTag("label", label_);
        if (batch.length) e.addTag("batch", batch);
        return e;
    }
    auto open = event("BATCH", ["+outer", "labeled-response"], label);
    assert(state.observeResponse(open));
    auto inner = event("BATCH", ["+inner", "chathistory", "#test"], "", "outer");
    assert(state.observeResponse(inner, true));
    // Preserve arbitrary ancestry through retained-socket adoption.
    auto adopted = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    epoch = "socket-2";
    adopted.restore(state.snapshot());
    const beforeHistoricalLabel = replies.length;
    auto forged = event("315", ["me", "#test", "Historical end"], label);
    assert(!adopted.observeResponse(forged, true));
    assert(replies.length == beforeHistoricalLabel);
    auto member = event("FAIL", ["WHO", "TRY_AGAIN", "Safe failure"], "", "inner");
    assert(adopted.observeResponse(member, true));
    assert(replies[$ - 1]["kind"].get!string == "line");
    auto innerClose = event("BATCH", ["-inner"]);
    assert(adopted.observeResponse(innerClose, true));
    assert(replies[$ - 1]["kind"].get!string == "line");
    auto outerClose = event("BATCH", ["-outer"]);
    assert(adopted.observeResponse(outerClose));
    assert(replies[$ - 1]["kind"].get!string == "complete");
    foreach (i, reply; replies) assert(reply["seq"].get!long == i + 1);
    assert(replies[$ - 1]["epoch"].get!string == "socket-1",
        "retained adoption must preserve the accepted response epoch");
    const completed = replies.length;
    adopted.expireOperations(30_001);
    auto late = event("315", ["me", "#test", "End"], label);
    assert(adopted.observeResponse(late) && replies.length == completed);
    owner.request = "44444444-4444-4444-8444-444444444444";
    adopted.writeOwned("WHO #other", owner, 1, epoch);
    adopted.expireOperations(30_001);
    assert(replies[$ - 1]["kind"].get!string == "error");
    assert(replies[$ - 1]["code"].get!string == "RESPONSE_TIMEOUT");

    owner.request = randomUUID().toString();
    auto whoState = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    // Unrelated open replay batches may outlive a response. They must not
    // prevent an independent WHO from receiving its private 352 and 315.
    foreach (i; 0 .. 256) {
        auto unrelated = event("BATCH", ["+public-" ~ i.to!string, "netsplit"]);
        assert(!whoState.observeResponse(unrelated));
    }
    const whoLabel = whoState.writeOwned("WHO #test", owner, 1, epoch);
    const beforeWho = replies.length;
    auto whoOpen = event("BATCH", ["+who", "labeled-response"], whoLabel);
    auto whoRow = event("352", ["me", "#test", "ident", "host", "server", "nick", "H", "0 Nick"], "", "who");
    auto whoEnd = event("315", ["me", "#test", "End of WHO"], "", "who");
    auto whoClose = event("BATCH", ["-who"]);
    assert(whoState.observeResponse(whoOpen) && whoState.observeResponse(whoRow)
        && whoState.observeResponse(whoEnd) && whoState.observeResponse(whoClose));
    assert(replies.length == beforeWho + 5);
    assert(replies[beforeWho + 1]["line"]["command"].get!string == "352");
    assert(replies[beforeWho + 2]["line"]["command"].get!string == "315");
    assert(replies[$ - 1]["kind"].get!string == "complete");
    owner.request = randomUUID().toString();
    const malformedLabel = whoState.writeOwned("WHO #broken", owner, 1, epoch);
    auto brokenOpen = event("BATCH", ["+broken", "labeled-response"], malformedLabel);
    auto brokenChild = event("BATCH", ["+unterminated", "example.com/nested"], "", "broken");
    auto brokenClose = event("BATCH", ["-broken"]);
    assert(whoState.observeResponse(brokenOpen) && whoState.observeResponse(brokenChild)
        && whoState.observeResponse(brokenClose));
    assert(replies[$ - 1]["kind"].get!string == "error"
        && replies[$ - 1]["code"].get!string == "INVALID_RESPONSE");


    owner.request = "55555555-5555-4555-8555-555555555555";
    auto groupState = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    const parentLabel = "bnc-" ~ randomUUID().toString();
    const children = ["bnc-" ~ randomUUID().toString(), "bnc-" ~ randomUUID().toString()];
    const beforePrepare = writes.length;
    assert(groupState.prepareOwnedGroup(owner, parentLabel, children, epoch, 1));
    assert(writes.length == beforePrepare, "group preparation must not write");
    assert(groupState.writeOwned("PRIVMSG nick :one", owner, 1, epoch, children[0]) == children[0]);
    const groupReplies = replies.length;
    auto ack = event("ACK", [], children[0]);
    assert(groupState.observeResponse(ack));
    assert(replies.length == groupReplies, "child-only ACK must not finish the parent");
    const acceptedEpoch = epoch;
    const capturedGroup = groupState.snapshot();
    epoch = "socket-3";
    auto transferred = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    transferred.restore(capturedGroup);
    auto pendingWrite = BncPendingWrite("PRIVMSG nick :two", owner, acceptedEpoch, children[1]);
    transferred.restorePendingWrite(pendingWrite);
    assert(transferred.writeOwned(pendingWrite.line, owner, 1, acceptedEpoch, children[1]) == children[1]);
    auto echo = event("PRIVMSG", ["nick", "two"], children[1]);
    assert(!transferred.observeResponse(echo));
    assert(replies.length == groupReplies + 2);
    assert(replies[$ - 2]["kind"].get!string == "line");
    assert(replies[$ - 1]["kind"].get!string == "complete");
    foreach (r; replies[groupReplies .. $]) {
        assert(r["operation"].get!string == parentLabel);
        assert(r["epoch"].get!string == acceptedEpoch);
    }
    assert(replies[$ - 2]["seq"].get!long == 1 && replies[$ - 1]["seq"].get!long == 2);
    owner.request = "66666666-6666-4666-8666-666666666666";
    transferred.writeOwned("WHO #unrelated", owner, 1, acceptedEpoch, "bnc-" ~ randomUUID().toString());
    assert(replies[$ - 1]["code"].get!string == "STALE_EPOCH",
        "retained admission must not authorize an unrelated old-epoch command");
    auto away = event("AWAY", ["Gone"]);
    away.nick = "watched"; away.prefix = "watched!user@host";
    transferred.publishPresence(away, [], true);
    assert(presences.length == 0);
    transferred.publishPresence(away, [], false);
    assert(presences.length == 1 && presences[0]["sharedChannels"].toString() == "[]");
    assert(presences[0]["event"]["c"].get!string == "AWAY");
    owner.request = randomUUID().toString();
    const failedLabel = "bnc-" ~ randomUUID().toString();
    hooks.write = (string line) { throw new Exception("fixture write failure"); };
    auto failed = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    assert(failed.writeOwned("WHO #broken", owner, 1, epoch, failedLabel) == "");
    const failedReplies = replies.length;
    failed.reject(owner, "UPSTREAM_UNAVAILABLE", "No connected upstream", failedLabel, epoch);
    assert(replies.length == failedReplies, "existing operation rejection must be exactly once");
    failed.newSocket(2); // A no-MONITOR-backend protocol harness is valid.

    // ── Legacy (unlabeled) private queries ──────────────────────────
    hooks.labeled = () => false;
    hooks.write = (string s) { writes ~= s; };
    hooks.confusableInflight = () => false;
    BncCommandOwner newLegacyOwner(long deadline) {
        return BncCommandOwner(randomUUID().toString(), randomUUID().toString(),
            randomUUID().toString(), deadline);
    }
    auto lstate = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    auto lowner = newLegacyOwner(60_000);
    const lepoch = epoch;
    const lop = "bnc-" ~ randomUUID().toString();
    const legacyBase = writes.length;
    assert(lstate.enqueueLegacy(lowner, lop, "WHO #test", lepoch, 1));
    assert(writes.length == legacyBase, "admission must not write; drain emits");
    assert(lstate.gatePacedEntry("WHO #test", true, lop, 1) == 0);
    assert(lstate.writeLegacyOwned("WHO #test", lowner, 1, lepoch, lop) == lop);
    assert(writes.length == legacyBase + 1 && writes[$ - 1] == "WHO #test",
        "legacy wires carry no label");
    assert(lstate.isLegacyWire("WHO #test") && !lstate.isLegacyWire("WHO #other"));
    // A second confusable query waits while the first is outstanding, and
    // unowned confusables wait while a private one is active.
    auto lowner2 = newLegacyOwner(60_000);
    const lop2 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner2, lop2, "WHOIS bob", lepoch, 1));
    assert(lstate.gatePacedEntry("WHOIS bob", true, lop2, 1) == 1);
    assert(lstate.gatePacedEntry("WHO #test", false, "", 1) == 1,
        "unowned confusables wait on an active private op");
    assert(lstate.gatePacedEntry("PRIVMSG #test :hi", false, "", 1) == 0);
    const rbase = replies.length;
    assert(lstate.observeLegacyResponse(event("352",
        ["me", "#test", "ident", "host", "server", "nick", "H", "0 Nick"]), 1));
    assert(replies.length == rbase + 1 && replies[rbase]["kind"].get!string == "line"
        && replies[rbase]["line"]["command"].get!string == "352"
        && replies[rbase]["operation"].get!string == lop
        && replies[rbase]["epoch"].get!string == lepoch);
    // Another channel's rows are not ours: normal handling keeps them.
    assert(!lstate.observeLegacyResponse(event("352",
        ["me", "#other", "u", "h", "s", "n", "H", "0 x"]), 1));
    assert(lstate.observeLegacyResponse(event("315", ["me", "#test"]), 1));
    assert(replies[$ - 2]["kind"].get!string == "line"
        && replies[$ - 2]["line"]["command"].get!string == "315");
    assert(replies[$ - 1]["kind"].get!string == "complete"
        && replies[$ - 1]["operation"].get!string == lop);
    foreach (i, reply; replies[rbase .. $]) assert(reply["seq"].get!long == i + 1);
    // The queued WHOIS emits once the slot frees; 401 is a line, 318 ends it.
    assert(lstate.gatePacedEntry("WHOIS bob", true, lop2, 1) == 0);
    assert(lstate.writeLegacyOwned("WHOIS bob", lowner2, 1, lepoch, lop2) == lop2);
    const wstart = replies.length;
    assert(lstate.observeLegacyResponse(event("401", ["me", "bob"]), 1));
    assert(replies[$ - 1]["kind"].get!string == "line");
    assert(lstate.observeLegacyResponse(event("311", ["me", "bob", "u", "h", "*", "Bob"]), 1));
    assert(lstate.observeLegacyResponse(event("318", ["me", "bob"]), 1));
    assert(replies[$ - 2]["line"]["command"].get!string == "318");
    assert(replies[$ - 1]["kind"].get!string == "complete"
        && replies[$ - 1]["operation"].get!string == lop2);
    assert(replies.length == wstart + 4);
    // Multi-target WHOIS completes only after every nick's terminator.
    auto lowner3 = newLegacyOwner(60_000);
    const lop3 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner3, lop3, "WHOIS alice,bob", lepoch, 1));
    assert(lstate.writeLegacyOwned("WHOIS alice,bob", lowner3, 1, lepoch, lop3) == lop3);
    const mstart = replies.length;
    assert(lstate.observeLegacyResponse(event("401", ["me", "alice"]), 1));
    assert(lstate.observeLegacyResponse(event("318", ["me", "alice"]), 1));
    assert(replies.length == mstart + 2 && replies[$ - 1]["kind"].get!string == "line");
    assert(lstate.observeLegacyResponse(event("311", ["me", "bob", "u", "h", "*", "Bob"]), 1));
    assert(lstate.observeLegacyResponse(event("318", ["me", "bob"]), 1));
    assert(replies[$ - 1]["kind"].get!string == "complete"
        && replies[$ - 1]["operation"].get!string == lop3);
    // NAMES captures only its own channel; LIST/USERHOST/403 terminate.
    auto lowner4 = newLegacyOwner(60_000);
    const lop4 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner4, lop4, "NAMES #test", lepoch, 1));
    assert(lstate.writeLegacyOwned("NAMES #test", lowner4, 1, lepoch, lop4) == lop4);
    assert(!lstate.observeLegacyResponse(event("353", ["me", "=", "#other", "a"]), 1));
    const nstart = replies.length;
    assert(lstate.observeLegacyResponse(event("353", ["me", "=", "#test", "a b"]), 1));
    assert(lstate.observeLegacyResponse(event("366", ["me", "#test"]), 1));
    assert(replies.length == nstart + 3);
    assert(replies[nstart]["line"]["command"].get!string == "353");
    assert(replies[nstart + 1]["line"]["command"].get!string == "366");
    assert(replies[$ - 1]["kind"].get!string == "complete"
        && replies[$ - 1]["operation"].get!string == lop4);
    auto lowner5 = newLegacyOwner(60_000);
    const lop5 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner5, lop5, "LIST", lepoch, 1));
    assert(lstate.writeLegacyOwned("LIST", lowner5, 1, lepoch, lop5) == lop5);
    const lstart = replies.length;
    assert(lstate.observeLegacyResponse(event("321", ["me", "Channel", "Users"]), 1));
    assert(lstate.observeLegacyResponse(event("322", ["me", "#test", "3", "topic"]), 1));
    assert(lstate.observeLegacyResponse(event("323", ["me"]), 1));
    assert(replies.length == lstart + 4 && replies[$ - 1]["kind"].get!string == "complete");
    auto lowner6 = newLegacyOwner(60_000);
    const lop6 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner6, lop6, "USERHOST bob", lepoch, 1));
    assert(lstate.writeLegacyOwned("USERHOST bob", lowner6, 1, lepoch, lop6) == lop6);
    const ustart = replies.length;
    assert(lstate.observeLegacyResponse(event("302", ["me", "bob=+u@h"]), 1));
    assert(replies.length == ustart + 2 && replies[$ - 1]["kind"].get!string == "complete");
    auto lowner7 = newLegacyOwner(60_000);
    const lop7 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner7, lop7, "WHO #missing", lepoch, 1));
    assert(lstate.writeLegacyOwned("WHO #missing", lowner7, 1, lepoch, lop7) == lop7);
    const fstart = replies.length;
    assert(lstate.observeLegacyResponse(event("403", ["me", "#missing"]), 1));
    assert(replies.length == fstart + 2 && replies[$ - 1]["kind"].get!string == "complete"
        && replies[fstart]["line"]["command"].get!string == "403");
    // Explicit labels, bare NAMES, malformed operations and labeled
    // upstreams are refused explicitly, never emitted.
    const rejStart = replies.length;
    const rejBase = writes.length;
    auto lowner8 = newLegacyOwner(60_000);
    assert(!lstate.enqueueLegacy(lowner8, "bnc-" ~ randomUUID().toString(),
        "@label=bnc-" ~ randomUUID().toString() ~ " WHO #test", lepoch, 1));
    assert(!lstate.enqueueLegacy(lowner8, "bnc-" ~ randomUUID().toString(), "NAMES", lepoch, 1));
    assert(!lstate.enqueueLegacy(lowner8, "not-an-op", "WHO #test", lepoch, 1));
    assert(replies.length == rejStart + 3 && writes.length == rejBase
        && replies[rejStart]["kind"].get!string == "error"
        && replies[rejStart]["code"].get!string == "INVALID_COMMAND");
    hooks.labeled = () => true;
    auto lstateLabeled = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    assert(!lstateLabeled.enqueueLegacy(newLegacyOwner(60_000),
        "bnc-" ~ randomUUID().toString(), "WHO #test", lepoch, 1));
    assert(replies[$ - 1]["code"].get!string == "LABELED_RESPONSE_UNAVAILABLE");
    hooks.labeled = () => false;
    // A timed-out op quarantines its target: late replies are swallowed so
    // neither the requester nor any other device sees them, and a
    // same-target reissue is refused until the late terminator settles it.
    auto lowner9 = newLegacyOwner(70_000);
    const lop9 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner9, lop9, "WHOWAS ghost", lepoch, 60_000));
    assert(lstate.writeLegacyOwned("WHOWAS ghost", lowner9, 60_000, lepoch, lop9) == lop9);
    const tstart = replies.length;
    lstate.expireOperations(70_001);
    assert(replies.length == tstart + 1 && replies[$ - 1]["kind"].get!string == "error"
        && replies[$ - 1]["code"].get!string == "RESPONSE_TIMEOUT");
    assert(lstate.observeLegacyResponse(event("314",
        ["me", "ghost", "u", "h", "*", "Ghost"]), 70_002));
    assert(replies.length == tstart + 1, "late rows stay invisible to every client");
    auto lowner10 = newLegacyOwner(200_000);
    const lop10 = "bnc-" ~ randomUUID().toString();
    const qstart = replies.length;
    assert(!lstate.enqueueLegacy(lowner10, lop10, "WHOWAS ghost", lepoch, 72_000));
    assert(replies.length == qstart + 1 && replies[$ - 1]["kind"].get!string == "error"
        && replies[$ - 1]["code"].get!string == "TRY_AGAIN");
    assert(lstate.observeLegacyResponse(event("369", ["me", "ghost"]), 72_001));
    assert(replies.length == qstart + 1, "the late terminator settles silently");
    assert(lstate.enqueueLegacy(lowner10, lop10, "WHOWAS ghost", lepoch, 73_000));
    assert(lstate.gatePacedEntry("WHOWAS ghost", true, lop10, 73_000) == 0);
    assert(lstate.writeLegacyOwned("WHOWAS ghost", lowner10, 73_000, lepoch, lop10) == lop10);
    const qdone = replies.length;
    assert(lstate.observeLegacyResponse(event("369", ["me", "ghost"]), 73_000));
    assert(replies.length == qdone + 2 && replies[$ - 1]["kind"].get!string == "complete"
        && replies[$ - 1]["operation"].get!string == lop10);
    // An already-queued same-target reissue waits for the late stream,
    // then emits once the terminator settles it.
    auto lownerA = newLegacyOwner(70_000);
    const lopA = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lownerA, lopA, "WHO #q", lepoch, 60_000));
    assert(lstate.writeLegacyOwned("WHO #q", lownerA, 60_000, lepoch, lopA) == lopA);
    auto lownerB = newLegacyOwner(200_000);
    const lopB = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lownerB, lopB, "WHO #q", lepoch, 61_000));
    assert(lstate.gatePacedEntry("WHO #q", true, lopB, 61_000) == 1);
    lstate.expireOperations(70_001);
    assert(lstate.gatePacedEntry("WHO #q", true, lopB, 70_002) == 1,
        "queued reissue holds while the late stream is unresolved");
    assert(lstate.observeLegacyResponse(event("315", ["me", "#q"]), 70_003));
    assert(lstate.gatePacedEntry("WHO #q", true, lopB, 70_004) == 0);
    assert(lstate.writeLegacyOwned("WHO #q", lownerB, 70_004, lepoch, lopB) == lopB);
    assert(lstate.observeLegacyResponse(event("315", ["me", "#q"]), 70_005));
    assert(replies[$ - 1]["kind"].get!string == "complete"
        && replies[$ - 1]["operation"].get!string == lopB);
    // A reply that never ends holds other queries only until it has been
    // silent for a minute. Rows still arriving extend that.
    {
        auto sstate = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
        string id() { return "bnc-" ~ randomUUID().toString(); }
        auto sowner = newLegacyOwner(30_000);
        const sop = id();
        assert(sstate.enqueueLegacy(sowner, sop, "LIST", lepoch, 1));
        assert(sstate.writeLegacyOwned("LIST", sowner, 1, lepoch, sop) == sop);
        sstate.expireOperations(30_001);
        assert(!sstate.enqueueLegacy(newLegacyOwner(300_000), id(), "WHO #a", lepoch, 80_000));
        assert(sstate.gatePacedEntry("WHO #a", false, "", 80_000) == 2);
        assert(sstate.observeLegacyResponse(event("322", ["me", "#late", "3", "topic"]), 80_000));
        assert(!sstate.enqueueLegacy(newLegacyOwner(300_000), id(), "WHO #a", lepoch, 139_999));
        auto adoptedList = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
        adoptedList.restore(sstate.snapshot());
        assert(!adoptedList.enqueueLegacy(newLegacyOwner(300_000), id(), "WHO #a", lepoch, 139_999));
        assert(adoptedList.enqueueLegacy(newLegacyOwner(300_000), id(), "WHO #a", lepoch, 140_000));
        assert(sstate.gatePacedEntry("WHO #a", false, "", 140_000) == 0);
        assert(!sstate.observeLegacyResponse(event("322", ["me", "#later", "3", "topic"]), 140_001));
        assert(sstate.enqueueLegacy(newLegacyOwner(300_000), id(), "WHO #a", lepoch, 140_002));
    }
    // Rows keep a long reply alive past its first deadline, up to a total.
    {
        import std.algorithm : all;
        auto rstate = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
        auto rowner = newLegacyOwner(30_000);
        const rop = "bnc-" ~ randomUUID().toString();
        assert(rstate.enqueueLegacy(rowner, rop, "LIST", lepoch, 1));
        assert(rstate.writeLegacyOwned("LIST", rowner, 1, lepoch, rop) == rop);
        auto row() { return event("322", ["me", "#many", "3", "topic"]); }
        const before = replies.length;
        for (long at = 29_000; at < 300_000; at += 29_000) {
            assert(rstate.observeLegacyResponse(row(), at));
            rstate.expireOperations(at + 28_000 < 300_000 ? at + 28_000 : 300_000);
        }
        assert(replies[before .. $].all!(r => r["kind"].get!string == "line"), "a reply in progress is not cut off");
        rstate.expireOperations(300_001);
        assert(replies[$ - 1]["code"].get!string == "RESPONSE_TIMEOUT", "an endless reply ends after five minutes");
    }
    // A physical disconnect clears quarantines: the new socket cannot
    // deliver the old replies, so the same target is admittable again.
    auto nstate = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    auto nowner = newLegacyOwner(500_000);
    const nop = "bnc-" ~ randomUUID().toString();
    assert(nstate.enqueueLegacy(nowner, nop, "WHO #gone", lepoch, 90_000));
    assert(nstate.writeLegacyOwned("WHO #gone", nowner, 90_000, lepoch, nop) == nop);
    nstate.expireOperations(500_001);
    assert(!nstate.enqueueLegacy(newLegacyOwner(600_000),
        "bnc-" ~ randomUUID().toString(), "WHO #gone", lepoch, 500_002));
    assert(replies[$ - 1]["code"].get!string == "TRY_AGAIN");
    nstate.newSocket(500_003);
    assert(nstate.enqueueLegacy(newLegacyOwner(600_000),
        "bnc-" ~ randomUUID().toString(), "WHO #gone", lepoch, 500_004));
    // Retained-socket adoption preserves the active op and its accepted
    // epoch (WHOWAS takes its nick first: `WHOWAS nick [count [server]]`);
    // the queued op re-emits under that epoch afterwards.
    auto lowner11 = newLegacyOwner(300_000);
    const lop11 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner11, lop11, "WHOWAS ghost 2", lepoch, 80_000));
    assert(lstate.writeLegacyOwned("WHOWAS ghost 2", lowner11, 80_000, lepoch, lop11) == lop11);
    auto lowner12 = newLegacyOwner(300_000);
    const lop12 = "bnc-" ~ randomUUID().toString();
    assert(lstate.enqueueLegacy(lowner12, lop12, "WHO #queued", lepoch, 80_000));
    const capturedLegacy = lstate.snapshot();
    const transferLegacyEpoch = lepoch;
    epoch = "socket-legacy";
    auto movedLegacy = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    movedLegacy.restore(capturedLegacy);
    movedLegacy.restorePendingWrite(BncPendingWrite("WHO #queued", lowner12, transferLegacyEpoch, lop12));
    assert(movedLegacy.gatePacedEntry("WHO #queued", true, lop12, 80_000) == 1,
        "active operation keeps the slot across adoption");
    const hstart = replies.length;
    assert(movedLegacy.observeLegacyResponse(event("314",
        ["me", "ghost", "u", "h", "*", "Ghost"]), 80_000));
    assert(movedLegacy.observeLegacyResponse(event("369", ["me", "ghost"]), 80_000));
    assert(replies.length == hstart + 3);
    assert(replies[hstart]["epoch"].get!string == transferLegacyEpoch);
    assert(replies[$ - 1]["kind"].get!string == "complete"
        && replies[$ - 1]["operation"].get!string == lop11);
    assert(movedLegacy.gatePacedEntry("WHO #queued", true, lop12, 80_000) == 0);
    assert(movedLegacy.writeLegacyOwned("WHO #queued", lowner12, 80_000, transferLegacyEpoch, lop12) == lop12);
    assert(writes[$ - 1] == "WHO #queued");
    // The queue is bounded and terminal leftovers drop instead of emitting.
    auto bstate = new BncEngineState(null, "test", "network", "owner", "engine", hooks);
    string firstBounded;
    foreach (i; 0 .. 64) {
        const id = "bnc-" ~ randomUUID().toString();
        if (i == 0) firstBounded = id;
        assert(bstate.enqueueLegacy(newLegacyOwner(500_000), id, "WHO #c" ~ i.to!string, epoch, 90_000));
    }
    const bstart = replies.length;
    assert(!bstate.enqueueLegacy(newLegacyOwner(500_000),
        "bnc-" ~ randomUUID().toString(), "WHO #full", epoch, 90_000));
    assert(replies.length == bstart + 1 && replies[$ - 1]["code"].get!string == "TOO_MANY_PENDING");
    bstate.expireOperations(500_001);
    assert(bstate.gatePacedEntry("WHO #c0", true, firstBounded, 500_001) == 2);
    assert(bstate.gatePacedEntry("WHO #c0", true, firstBounded, 500_001) == 0);
}

/// Real Redis lease/union regression hook for the isolated fixture, not production.
/// The caller supplies its fixture Redis and engine identity; all created keys
/// have fresh UUIDs and are removed on exit. This hook is not run at module load.
void runBncMonitorProtocolChecks(RedisStorage redis, string engineId) {
    import std.uni : toLower;
    const nid = randomUUID().toString(), uid = randomUUID().toString();
    const sid = randomUUID().toString(), sid2 = randomUUID().toString();
    const binding = randomUUID().toString(), binding2 = randomUUID().toString();
    const long start = 1_800_000_000_000;
    bool connected = true;
    size_t capacity = 3;
    string[] writes;
    Json[] replies;
    BncEngineHooks hooks;
    hooks.epoch = () => connected ? "monitor-socket" : "";
    hooks.connected = () => connected;
    hooks.labeled = () => true;
    hooks.monitorSupported = () => true;
    hooks.monitorLimit = () => capacity;
    hooks.ownNick = () => "me";
    hooks.fold = (string s) => s.toLower();
    hooks.webNicks = () => ["web"];
    hooks.monitorLines = (string verb, const string[] nicks, size_t limit) {
        string[] result;
        if (nicks.length) result ~= "MONITOR " ~ verb ~ " " ~ nicks.join(",");
        return result;
    };
    hooks.write = (string s) { writes ~= s; };
    hooks.emit = (IRCRawEvent e) { replies ~= parseJsonString(e.bncResponsePayload); };
    auto state = new BncEngineState(redis, "fixture", nid, uid, engineId, hooks);
    auto db = redis.getDb();
    db.hset(RedisKeys.networkAssignments(), nid, engineId);
    scope(exit) {
        db.hdel(RedisKeys.networkAssignments(), nid);
        db.del(RedisKeys.bncMonitorSessions(nid));
        foreach (s; [sid, sid2]) {
            db.srem(RedisKeys.bncClients(), s);
            db.del(RedisKeys.bncClient(s));
        }
    }
    foreach (s; [sid, sid2]) {
        auto p = Json.emptyObject;
        p["holderSessionId"] = s; p["networkId"] = nid; p["userId"] = uid;
        p["updatedAtMs"] = start;
        redis.setJson(RedisKeys.bncClient(s), p, 60);
        db.sadd(RedisKeys.bncClients(), s);
    }
    void submit(string s, string b, string verb, long revision, string[] nicks, long now) {
        IRCCommand c; c.cmd = "bnc_monitor"; c.userId = uid;
        c.bncSession = s; c.bncBinding = b; c.bncRequest = randomUUID().toString();
        c.deadlineMs = now + 30_000;
        auto p = Json.emptyObject; p["verb"] = verb; p["revision"] = revision;
        auto a = Json.emptyArray; foreach (n; nicks) a ~= Json(n);
        p["nicks"] = a; c.bncPayload = p.toString();
        state.handleBncMonitor(c, now);
    }
    submit(sid, binding, "replace", 0, [], start);
    assert(replies[$ - 1]["kind"].get!string == "complete");
    submit(sid, binding, "+", 1, ["Alice", "Bob", "Carol"], start);
    assert(state.leases[sid].nicks == ["Alice", "Bob"]);
    assert(state.activeUnion.length == 3);
    auto online = IRCRawEvent("fixture", "730"); online.setParams(["me", "Alice!user@host"]);
    assert(state.observeMonitorNumeric(online),
        "BNC-only interests must not escape onto the web numeric path");
    auto offline = IRCRawEvent("fixture", "731"); offline.setParams(["me", "Bob"]);
    state.observeMonitorNumeric(offline);
    assert(replies[$ - 1]["kind"].get!string == "complete");
    assert(replies[$ - 1]["result"]["revision"].get!long == 1);
    assert(replies[$ - 1]["result"]["rejected"][0].get!string == "Carol");
    foreach (r; replies) assert(r["operation"].get!string != "monitor_presence",
        "initial statuses must not be duplicated as transitions");
    submit(sid2, binding2, "replace", 0, [], start + 5_000);
    submit(sid2, binding2, "+", 1, ["ALICE"], start + 5_000);
    assert(state.leases[sid2].nicks == ["ALICE"] && state.activeUnion.length == 3);
    submit(sid2, binding2, "+", 1, ["Bob"], start + 5_000);
    assert(replies[$ - 1]["code"].get!string == "STALE_REVISION");
    submit(sid, binding, "-", 2, ["Bob"], start + 5_000);
    submit(sid, binding, "+", 3, ["Dave"], start + 5_000);
    auto upstreamFull = IRCRawEvent("fixture", "734");
    upstreamFull.setParams(["me", "3", "Dave", "Monitor list is full."]);
    assert(state.observeMonitorNumeric(upstreamFull));
    assert(state.leases[sid].revision == 4 && state.leases[sid].nicks == ["Alice"]);
    assert(replies[$ - 1]["kind"].get!string == "complete");
    assert(replies[$ - 1]["result"]["rejected"][0].get!string == "Dave");
    connected = false;
    submit(sid2, binding2, "L", 1, [], start + 5_000);
    assert(replies[$ - 2]["line"]["command"].get!string == "733");
    assert(replies[$ - 1]["result"]["nicks"][0].get!string == "ALICE");
    submit(sid2, binding2, "C", 2, [], start + 5_000);
    assert(state.leases[sid2].nicks.length == 0 && state.leases[sid].nicks.length == 1);
    connected = true; capacity = 1;
    state.reconcileMonitorUnion();
    assert(state.leases[sid].nicks.length == 0 && state.activeUnion.length == 1);
    assert(replies[$ - 1]["operation"].get!string == "monitor_update");
    assert(replies[$ - 1]["result"]["rejected"][0].get!string == "Alice");
    submit(sid2, binding2, "refresh", 2, [], start + 10_000);
    state.expireBncMonitorSessions(start + 65_001);
    assert(sid !in state.leases && sid2 in state.leases);
    submit(sid, binding, "refresh", 4, [], start + 65_001);
    assert(replies[$ - 1]["code"].get!string == "STALE_BINDING");
}
