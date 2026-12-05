module ircfiber.storage.buffer;

import std.array;
import std.algorithm;
import std.conv;
import std.utf;
import std.uuid : randomUUID;

import vibe.core.log;
import vibe.data.json;
import vibe.db.redis.redis;

import ircfiber.models.irc_event : IRCRawEvent;
import ircfiber.models.network : normalizeChannelName;
import ircfiber.storage.redis : RedisStorage;
import ircfiber.db.history_visibility : HistoryReadScope, HistoryReadBatch, historyReadScope;

/// Redis keys prove the network for old rows; explicit row identity must agree.
/// Classify the ORIGINAL row, never the buffer name after a rename.
bool historyHotRowVisible(Json row, ref HistoryReadScope view) @trusted {
    if (row.type != Json.Type.object) return false;
    static immutable string[] identityKeys = ["nid", "networkId"];
    foreach (key; identityKeys) {
        if (auto id = key in row)
            if (id.type != Json.Type.string || id.get!string != view.networkId()) return false;
    }
    if (auto owner = "historyOwnerId" in row)
        if (owner.type != Json.Type.string || owner.get!string != view.ownerId()) return false;
    long timestamp;
    if (auto t = "t" in row) {
        if (t.type == Json.Type.int_) timestamp = t.get!long;
    } else if (auto t = "timestamp" in row) {
        if (t.type == Json.Type.int_) timestamp = t.get!long;
    }
    if (timestamp <= 0) return false;
    bool direct;
    if (auto original = "historyWasDirect" in row) {
        if (original.type != Json.Type.bool_) return false;
        direct = original.get!bool;
    } else {
        auto channel = "ch" in row;
        if (channel is null) channel = "channel" in row;
        if (channel is null || channel.type != Json.Type.string) return false;
        const name = channel.get!string;
        direct = name.length && name != "_server" && !canFind("#&+!", name[0]);
    }
    return view.allows(timestamp, direct);
}

/// A reconnect stream contains both history and current protocol state. Only
/// explicit state commands bypass the archive time boundary; chat never does.
bool historyReplayStateEvent(Json row) @trusted {
    if (row.type != Json.Type.object) return false;
    // Engine isHistorical uses batch=chathistory, and toCompactJson preserves
    // that provenance in the user stream. Historical state-shaped events are
    // archive replay, not live state reconstruction.
    if (auto batch = "batch" in row)
        if (batch.type != Json.Type.string || batch.get!string == "chathistory") return false;
    auto c = "c" in row;
    if (c is null || c.type != Json.Type.string) return false;
    static immutable string[] stateCommands = ["CAP", "JOIN", "PART", "QUIT", "KICK", "NICK", "MODE", "TOPIC",
        "RENAME", "AWAY", "ACCOUNT", "CHGHOST", "SETNAME", "CONNECTED",
        "DISCONNECTED", "CONNECTION_RETRY_STATUS", "CONNECTION_FAIL",
        "you_join", "you_part", "you_kick", "you_nickchange"];
    return stateCommands.canFind(c.get!string);
}

bool historyReplayEventVisible(Json row, HistoryReadBatch batch,
                              bool[string] ownedNetworks) @trusted {
    if (row.type != Json.Type.object) return false;
    auto id = "nid" in row;
    if (id is null || id.type != Json.Type.string || id.get!string !in ownedNetworks) return false;
    // Current state must remain recoverable during an archive-policy outage.
    if (batch is null) return historyReplayStateEvent(row);
    if (!batch.contains(id.get!string)) return false;
    auto view = batch.network(id.get!string);
    if (auto owner = "historyOwnerId" in row)
        if (owner.type != Json.Type.string || owner.get!string != view.ownerId()) return false;
    return historyReplayStateEvent(row) || historyHotRowVisible(row, view);
}

private HistoryReadScope hotHistoryScope(string networkId, HistoryReadScope* view) @trusted {
    if (view is null) return historyReadScope(networkId);
    if (view.networkId() != networkId) throw new Exception("History scope network mismatch");
    return *view;
}

private long hotHistoryNumber(Json row, string key) @trusted {
    auto value = key in row;
    if (value is null && key == "t") value = "timestamp" in row;
    return value !is null && value.type == Json.Type.int_ ? value.get!long : 0;
}

/// Merge already-visible hot/cold unread pages, preferring the hot copy of a
/// duplicate. Both sources selected their newest page before this bounded merge.
Json[] mergeVisibleHistoryTails(Json[] hot, Json[] cold, size_t limit) @trusted {
    if (!limit) return [];
    Json[] rows;
    rows.reserve(hot.length + cold.length);
    bool[string] messageIds;
    bool[long] eventIds;
    foreach (pass; 0 .. 2) {
        auto source = pass == 0 ? hot : cold;
        foreach (row; source) {
            const eid = hotHistoryNumber(row, "eid");
            string id;
            if (auto m = "m" in row)
                if (m.type == Json.Type.string) id = m.get!string;
            if (!id.length)
                if (auto i = "i" in row)
                    if (i.type == Json.Type.string) id = i.get!string;
            if ((eid > 0 && eid in eventIds) || (id.length && id in messageIds)) continue;
            if (eid > 0) eventIds[eid] = true;
            if (id.length) messageIds[id] = true;
            rows ~= row;
        }
    }
    rows.sort!((a, b) {
        const at = hotHistoryNumber(a, "t"), bt = hotHistoryNumber(b, "t");
        return at != bt ? at < bt : hotHistoryNumber(a, "eid") < hotHistoryNumber(b, "eid");
    });
    return rows.length > limit ? rows[$ - limit .. $] : rows;
}

/// Shared by append/rename and the engine's journal-bound cutoff purge. Tokens
/// identify physical list incarnations, not reusable channel names. Pending
/// journal purges pin metadata without expiry until positive checkpoint.
enum archiveBufferLineageLua = q"LUA
local function lineageLocator(token) return 'irc:archive:lineage:id:' .. token end
local function lineageCompanion(key) return 'irc:archive:lineage:buffer:' .. key end
local function lineageValidate(key)
    local token = redis.call('GET', lineageCompanion(key))
    if not token then return nil end
    local locator = lineageLocator(token)
    if redis.call('HGET', locator, 'key') ~= key or redis.call('HGET', locator, 'empty') ~= '0' then
        error('archive lineage mismatch')
    end
    local rawRefs = redis.call('HGET', locator, 'refs')
    local refs = tonumber(rawRefs)
    if not rawRefs or not string.match(rawRefs, '^%d+$') or not refs
        or refs < 0 or refs > 128 or tostring(refs) ~= rawRefs then
        error('archive lineage pin mismatch')
    end
    return token
end
-- An expiring companion without its locator cannot authorize destructive
-- work. Detach it and allocate a NEW incarnation for an absent/list buffer,
-- preserving surviving rows and dedup. Never reconstruct the old locator:
-- every retained old pin/freeze must continue to see missing proof and retry.
-- Persistent companions (possible pins), wrong types and existing mismatched
-- locators still require operator recovery.
local function lineageReconcile(key)
    local companion = lineageCompanion(key)
    local token = redis.call('GET', companion)
    if token and redis.call('EXISTS', lineageLocator(token)) == 0
        and redis.call('PTTL', companion) >= 0 then
        local kind = redis.call('TYPE', key).ok
        if kind ~= 'none' and kind ~= 'list' then return lineageValidate(key) end
        redis.call('DEL', companion)
        return nil
    end
    return lineageValidate(key)
end
local function lineageRetire(key)
    local token = lineageValidate(key)
    if token then
        local locator = lineageLocator(token)
        if tonumber(redis.call('HGET', locator, 'refs')) > 0 then
            redis.call('HSET', locator, 'empty', '1', 'key', '')
            redis.call('PERSIST', locator)
        else redis.call('DEL', locator) end
        redis.call('DEL', lineageCompanion(key))
    end
end
local function lineageRefresh(key, token)
    local locator, companion = lineageLocator(token), lineageCompanion(key)
    if tonumber(redis.call('HGET', locator, 'refs')) > 0 then
        redis.call('PERSIST', locator); redis.call('PERSIST', companion)
    else
        local ttl = redis.call('PTTL', key)
        if ttl == -2 then ttl = 2592000000 end -- bounded preparation before first LPUSH
        if ttl >= 0 then
            redis.call('PEXPIRE', locator, ttl); redis.call('PEXPIRE', companion, ttl)
        else redis.call('PERSIST', locator); redis.call('PERSIST', companion) end
    end
end
local function lineageEnsure(key, preparingAppend)
    local token = lineageReconcile(key)
    if token then lineageRefresh(key, token); return token end
    if not preparingAppend and redis.call('EXISTS', key) == 0 then return '' end
    local serial = redis.call('INCR', 'irc:archive:lineage:serial')
    local clock = redis.call('TIME')
    local hash = redis.sha1hex(key .. ':' .. tostring(serial) .. ':' .. clock[1] .. ':' .. clock[2])
    token = string.sub(hash,1,8) .. '-' .. string.sub(hash,9,12) .. '-4' ..
        string.sub(hash,14,16) .. '-8' .. string.sub(hash,18,20) .. '-' .. string.sub(hash,21,32)
    redis.call('SET', lineageCompanion(key), token)
    redis.call('HSET', lineageLocator(token), 'key', key, 'empty', '0', 'refs', '0')
    lineageRefresh(key, token)
    return token
end
LUA";

/**
 * Sanitize a string to valid UTF-8. Valid UTF-8 sequences pass through
 * unchanged. Single-byte sequences that are not valid UTF-8 lead bytes
 * are remapped through CP437 (Code Page 437), the standard encoding for
 * IRC ASCII art and box-drawing characters. Multi-byte sequences that
 * start with a valid lead byte but contain an invalid continuation byte
 * still produce U+FFFD — those are genuinely malformed and rare in IRC.
 *
 * IRC is a byte protocol — servers may send CP437, ISO-8859-1, or
 * UTF-8. This function reconciles all three into valid D strings.
 */
string sanitizeUtf8(string input) @safe {
    if (input.length == 0) return input;

    // CP437 → Unicode mapping for bytes 0x80–0xFF. IRC ASCII art
    // (box-drawing, blocks, shading) lives in this range.
    static immutable dchar[128] CP437 = [
        // 0x80
        '\u00C7','\u00FC','\u00E9','\u00E2','\u00E4','\u00E0','\u00E5','\u00E7',
        '\u00EA','\u00EB','\u00E8','\u00EF','\u00EE','\u00EC','\u00C4','\u00C5',
        // 0x90
        '\u00C9','\u00E6','\u00C6','\u00F4','\u00F6','\u00F2','\u00FB','\u00F9',
        '\u00FF','\u00D6','\u00DC','\u00A2','\u00A3','\u00A5','\u20A7','\u0192',
        // 0xA0
        '\u00E1','\u00ED','\u00F3','\u00FA','\u00F1','\u00D1','\u00AA','\u00BA',
        '\u00BF','\u2310','\u00AC','\u00BD','\u00BC','\u00A1','\u00AB','\u00BB',
        // 0xB0
        '\u2591','\u2592','\u2593','\u2502','\u2524','\u2561','\u2562','\u2556',
        '\u2555','\u2563','\u2551','\u2557','\u255D','\u255C','\u255B','\u2510',
        // 0xC0
        '\u2514','\u2534','\u252C','\u251C','\u2500','\u253C','\u255E','\u255F',
        '\u255A','\u2554','\u2569','\u2566','\u2560','\u2550','\u256C','\u2567',
        // 0xD0
        '\u2568','\u2564','\u2565','\u2559','\u2558','\u2552','\u2553','\u256B',
        '\u256A','\u2518','\u250C','\u2588','\u2584','\u258C','\u2590','\u2580',
        // 0xE0
        '\u03B1','\u00DF','\u0393','\u03C0','\u03A3','\u03C3','\u00B5','\u03C4',
        '\u03A6','\u0398','\u03A9','\u03B4','\u221E','\u03C6','\u03B5','\u2229',
        // 0xF0
        '\u2261','\u00B1','\u2265','\u2264','\u2320','\u2321','\u00F7','\u2248',
        '\u00B0','\u2219','\u00B7','\u221A','\u207F','\u00B2','\u25A0','\u00A0',
    ];

    char[] result;
    result.reserve(input.length);
    size_t i = 0;
    while (i < input.length) {
        try {
            auto d = decode(input, i);
            encode(result, d);
        } catch (Exception e) {
            // Single-byte fallback: map the raw byte through CP437.
            // This handles IRC servers that send Latin-1/CP437 bytes
            // (e.g. ASCII-art block/box-drawing characters) without
            // a negotiated UTF-8 capability.
            ubyte b = cast(ubyte)input[i];
            if (b >= 0x80) {
                encode(result, CP437[b - 0x80]);
            } else {
                result ~= '\uFFFD';
            }
            i++;
        }
    }
    return () @trusted { return cast(string)result; } ();
}

/// Preserve message state on both Redis write paths, matching toCompactJson.
private void appendReplyReactionTags(ref Json msg, ref const(IRCRawEvent) event) @trusted {
    Json tags;
    try tags = parseJsonString(event.tagsJson);
    catch (Exception) { return; }
    if (tags.type != Json.Type.object) return;
    static immutable string[3][3] fields = [
        ["rp", "+reply", "+draft/reply"],
        ["rx", "+react", "+draft/react"],
        ["ux", "+unreact", "+draft/unreact"],
    ];
    foreach (ref field; fields) {
        foreach (tag; field[1 .. $]) {
            auto value = tag in tags;
            if (!value || value.type != Json.Type.string) continue;
            auto text = value.get!string;
            if (!text.length) continue;
            msg[field[0]] = Json(sanitizeUtf8(text));
            break;
        }
    }
}

/**
 * Decentralized Buffer Manager
 * 
 * All buffer keys are namespaced by server ID to prevent collision:
 * scrollback:<serverId>:<networkId>:<channel>
 * 
 * This is the critical fix for the IRCCloud 2020 data leak vulnerability.
 * Without server namespacing, buffer IDs from different servers collide
 * in shared Redis storage, causing cross-user log leakage.
 */
/// An oversized inherited filter is never treated as a successful duplicate.
class DedupMigrationUnavailableException : Exception {
    this(string reason) { super("Dedup migration unavailable: " ~ reason); }
}
final class BufferManager {
    private {
        RedisStorage redis;
        // Hot-list rows per (network, buffer). Application Redis is `noeviction` and capped, and
        // these lists dominated its dataset (~76% at 5000 rows); older history is served from the
        // Mongo archive, so only the replay tail is kept hot.
        enum MAX_SCROLLBACK = 2500;
        enum KEY_PREFIX = "scrollback:";
        enum TTL_DAYS = 30;
        static immutable string[] UNREAD_COMMANDS = ["PRIVMSG", "NOTICE", "INVITE", "WALLOPS"];
        // Dedup-set key namespace: `dedup:<networkId>:<channel>`.
        //
        // Each buffer has a paired Redis SET holding the dedup key (msgid
        // or content hash) of every message stored for it. SADD returns 1
        // for a new key and 0 for an existing one — that is the check.
        //
        // Deliberately NOT namespaced by serverId, unlike the scrollback
        // list. networkId is a UUID, so there is no collision to defend
        // against, and a server segment made the set per-engine: after a
        // reassignment or failover the new engine started with an empty
        // set and re-published every event it had already seen — to the
        // live WebSocket stream and to Mongo, both of which are
        // network-scoped, so the client saw duplicate rows. The old
        // `dedup:<serverId>:<networkId>:<channel>` sets are adopted atomically
        // with append only when the network-scoped destination is absent.
        //
        // Bounded by generation rotation, not by TTL: every append refreshes
        // the TTL, so on a busy channel it never fires. When the live set
        // reaches DEDUP_MAX / 2 it is RENAMEd over `<key>:prev`, and lookups
        // consult both, so the newest >= DEDUP_MAX / 2 identities are always
        // retained and the pair never exceeds DEDUP_MAX. (`:` cannot occur
        // in an IRC channel or nick, so the suffix cannot collide.) The
        // unenforced bound grew one Rizon channel's set to 1.6M members and
        // drove Redis to maxmemory on 2026-11-17.
        enum DEDUP_PREFIX = "dedup:";
        enum DEDUP_PREV_SUFFIX = ":prev";
        enum DEDUP_MAX = 10_000;
        enum DEDUP_TTL_SECS = 30 * 86_400;  // 30 days, same as scrollback
    }


    /// Creates a new buffer manager.
    this(RedisStorage redisStorage) {
        this.redis = redisStorage;
    }

    /**
     * Append message to namespaced buffer.
     * 
     * Precondition: serverId is non-empty.
     * Postcondition: Message is stored in server-namespaced key.
     */
    /// Normalize channel name via the canonical helper in
    /// ircfiber.models.network so Redis buffer keys, Mongo message
    /// keys, and the in-memory channel lists all agree.
    private alias normalizeChannel = ircfiber.models.network.normalizeChannelName;

    /// Appends a message to the server-namespaced buffer.
    void appendMessage(string serverId, string networkId, string channel, Json message) @trusted {
        if (serverId.length == 0) {
            logError("appendMessage: serverId is empty, cannot namespace buffer");
            return;
        }
        
        channel = normalizeChannel(channel);
        auto key = KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ channel;
        auto db = redis.getDb();
        auto msgStr = message.toString();

        auto result = db.eval!string(archiveBufferLineageLua ~ q"LUA
local kind = redis.call('TYPE', KEYS[1]).ok
if kind ~= 'none' and kind ~= 'list' then return redis.error_reply('Scrollback key is not a list') end
lineageReconcile(KEYS[1])
if kind == 'none' then lineageRetire(KEYS[1]) end
local token = lineageEnsure(KEYS[1], true)
redis.call('LPUSH', KEYS[1], ARGV[1])
redis.call('LTRIM', KEYS[1], 0, tonumber(ARGV[3]))
redis.call('EXPIRE', KEYS[1], ARGV[2])
lineageRefresh(KEYS[1], token)
return '1'
LUA", [key], [msgStr, (86_400 * TTL_DAYS).to!string, (MAX_SCROLLBACK - 1).to!string]);
        if (result.empty || result.front != "1") throw new Exception("Missing atomic scrollback verdict");
    }

    /**
     * Filter and collect messages from a Redis list key.
     *
     * Supports two filtering strategies:
     * - Timestamp-based (before / after): skips messages whose timestamp
     *   falls at/after `before` or at/before `after`. Used when no
     *   msgid cursor is available.
     * - A resolved beforeIdx disambiguates rows at the cursor's timestamp.
     *   Physical arrival order alone is not chronology: CHATHISTORY backfill
     *   is LPUSHed above newer live traffic.
     */
    /// Commands the chat UI cannot render (mirrors the frontend's
    /// `isSkippedCommand` list). Reading them back from a channel's
    /// scrollback only pushes the user's real messages out of the
    /// visible window — a busy channel whose history is dominated by
    /// WHO 315 / NAMES 353 / TAGMSG rows would otherwise render as
    /// "a few messages + Load more backlog…" even though the full
    /// conversation is sitting in Redis. The server log (`_server`)
    /// is exempt: its timeline renders numerics/MOTD, so callers pass
    /// filterNoise=false for it.
    static bool isScrollbackNoiseCommand(string cmd) @safe {
        static immutable string[] NOISE = [
            // WHO / WHOIS / NAMES / TOPIC / MOTD / ban-list chains
            "315", "352", "332", "333", "353", "354", "366", "367", "368",
            "376", "422",
            // WHOIS replies
            "311", "312", "313", "317", "318", "319", "330",
            // misc noise the chat UI never shows
            "301", "671", "401", "PONG", "TAGMSG", "QUIT", "you_nickchange",
            // Replies to the MODE #chan / ISON probes every bouncer client
            // fires on attach (324 RPL_CHANNELMODEIS, 329 RPL_CREATIONTIME,
            // 303 RPL_ISON): rendered as blank rows otherwise.
            "324", "329", "303",
        ];
        import std.algorithm : canFind;
        return NOISE.canFind(cmd);
    }

    /// Whether a stored scrollback ROW is noise, which the command alone
    /// cannot decide for TAGMSG. A reaction TAGMSG (IRCv3
    /// `+draft/react` / `+draft/unreact`, compact keys `rx` / `ux`) is
    /// message STATE, not an event the timeline renders: it names the
    /// row it belongs to with `rp` and the client folds it into that
    /// row's reaction chips. Dropping it here is what made a Discord
    /// heart vanish on reload while the live TAGMSG had rendered it.
    /// Every other TAGMSG — `+typing` above all — stays noise.
    static bool isScrollbackNoiseRow(Json msg) @trusted {
        string cmd;
        if (auto c = "c" in msg) {
            if (c.type == Json.Type.string) cmd = c.get!string;
        }
        if (cmd.length == 0) {
            if (auto c = "command" in msg) {
                if (c.type == Json.Type.string) cmd = c.get!string;
            }
        }
        if (cmd == "TAGMSG")
            return !isReactionRow(msg);
        return isScrollbackNoiseCommand(cmd);
    }

    /// A TAGMSG row carrying an emoji for the msgid in `rp`.
    static bool isReactionRow(Json msg) @trusted {
        static bool hasString(Json m, string key) @trusted {
            if (auto v = key in m)
                return v.type == Json.Type.string && v.get!string.length > 0;
            return false;
        }
        if (!hasString(msg, "rp")) return false;
        return hasString(msg, "rx") || hasString(msg, "ux");
    }

    /// Millisecond `t` of a stored scrollback row, read from the raw bytes
    /// without parsing. Rows are compact JSON whose leading keys are
    /// `"i":"<id>"` (optional) then `"t":<digits>`; anything else (other key
    /// order, escapes in the id, a non-integer `t`) returns false so the
    /// caller falls back to a full parse.
    ///
    /// The connect-time unread tail scans every buffer's hot list and
    /// almost every row is older than lastSeen; parsing them all built a Json
    /// tree per row and OOM-killed the gateway when several users reconnected.
    static bool peekRowTimestamp(const(ubyte)[] raw, out long ts) @safe pure nothrow @nogc {
        enum scanLimit = 96;
        const n = raw.length < scanLimit ? raw.length : scanLimit;
        size_t i = 1;
        if (n < 2 || raw[0] != '{') return false;
        if (n >= 6 && raw[1] == '"' && raw[2] == 'i' && raw[3] == '"' && raw[4] == ':' && raw[5] == '"') {
            i = 6;
            while (i < n && raw[i] != '"' && raw[i] != '\\') i++;
            // `"i":"<id>","t":` — the id's closing quote, then a comma.
            if (i + 1 >= n || raw[i] != '"' || raw[i + 1] != ',') return false;
            i += 2;
        }
        if (i + 4 > n || raw[i] != '"' || raw[i + 1] != 't' || raw[i + 2] != '"' || raw[i + 3] != ':')
            return false;
        i += 4;
        long value;
        size_t digits;
        while (i < raw.length && raw[i] >= '0' && raw[i] <= '9') {
            if (++digits > 18) return false;
            value = value * 10 + (raw[i] - '0');
            i++;
        }
        if (digits == 0 || i >= raw.length || (raw[i] != ',' && raw[i] != '}')) return false;
        ts = value;
        return true;
    }

    /// Millisecond `t` (else `timestamp`) of a stored row, read from the raw
    /// bytes without building a Json tree. Unlike `peekRowTimestamp` it walks the
    /// whole row (string/escape and nesting aware), so key order does not
    /// matter and a nested `"t"` is never mistaken for the row's own. Returns
    /// false unless the winning key holds a plain non-negative integer and
    /// neither key repeats or hides behind an escape; callers then take the
    /// full-parse path, so a false never changes results.
    static bool scanRowTimestamp(const(ubyte)[] raw, out long ts) @safe pure nothrow @nogc {
        static bool ws(ubyte c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
        immutable(ubyte)[9] timestampKey = [cast(ubyte) 't', 'i', 'm', 'e', 's', 't', 'a', 'm', 'p'];
        const n = raw.length;
        size_t i = 0;
        while (i < n && ws(raw[i])) i++;
        if (i >= n || raw[i] != '{') return false;
        int depth = 0;
        bool expectKey = false, haveT = false, haveTimestamp = false;
        long tValue, timestampValue;
        while (i < n) {
            const c = raw[i];
            if (c == '"') {
                const start = i + 1;
                size_t j = start;
                bool escaped = false;
                while (j < n && raw[j] != '"') {
                    if (raw[j] == '\\') { escaped = true; j++; }
                    j++;
                }
                if (j >= n) return false;
                i = j + 1;
                if (depth == 1 && expectKey) {
                    expectKey = false;
                    if (escaped) return false;
                    const len = j - start;
                    const isT = len == 1 && raw[start] == 't';
                    const isTimestamp = len == 9 && raw[start .. j] == timestampKey[];
                    if (isT || isTimestamp) {
                        size_t k = i;
                        while (k < n && ws(raw[k])) k++;
                        if (k >= n || raw[k] != ':') return false;
                        k++;
                        while (k < n && ws(raw[k])) k++;
                        long value;
                        size_t digits;
                        while (k < n && raw[k] >= '0' && raw[k] <= '9') {
                            if (++digits > 18) return false;
                            value = value * 10 + (raw[k] - '0');
                            k++;
                        }
                        if (digits == 0 || k >= n || !(raw[k] == ',' || raw[k] == '}' || ws(raw[k]))) return false;
                        if (isT) {
                            if (haveT) return false;
                            haveT = true;
                            tValue = value;
                        } else {
                            if (haveTimestamp) return false;
                            haveTimestamp = true;
                            timestampValue = value;
                        }
                        i = k;
                    }
                }
                continue;
            }
            if (c == '{' || c == '[') {
                if (++depth == 1) expectKey = true;
            } else if (c == '}' || c == ']') {
                if (--depth <= 0) { i++; break; }
            } else if (c == ',' && depth == 1) {
                expectKey = true;
            }
            i++;
        }
        if (depth != 0) return false;
        if (haveT) { ts = tValue; return true; }
        if (haveTimestamp) { ts = timestampValue; return true; }
        return false;
    }

    /// Newest `count` visible rows of a hot list, oldest-first. Rows whose
    /// timestamp `scanRowTimestamp` can read are ranked without parsing and
    /// fully processed newest-first only until `count` are accepted, so a latest
    /// page parses roughly `count` rows instead of the whole 2500-row list.
    /// Rows it cannot read are always fully processed. Output is identical to
    /// parsing every row.
    static Json[] selectHotRows(const(ubyte[])[] rows, scope bool delegate(Json) visible,
                                long count, long before, long after, long beforeIdx,
                                bool filterNoise, bool unreadOnly) @trusted {
        if (count <= 0) return [];
        struct StoredRow {
            Json message;
            long timestamp;
            long index;
        }
        struct Candidate {
            long timestamp;
            size_t index;
        }
        static bool newer(StoredRow a, StoredRow b) {
            return a.timestamp != b.timestamp ? a.timestamp > b.timestamp : a.index < b.index;
        }
        const keep = cast(size_t) min(count, MAX_SCROLLBACK);
        StoredRow[] accepted;

        // The cursor checks shared by the cheap and the parsed path.
        bool cursorSkips(long timestamp, size_t curIdx) @safe nothrow @nogc {
            if (beforeIdx >= 0) {
                if (before > 0) {
                    if (timestamp > before || (timestamp == before && cast(long) curIdx <= beforeIdx)) return true;
                } else if (cast(long) curIdx <= beforeIdx) return true;
            } else if (before > 0 && timestamp >= before) return true;
            if ((after > 0 || unreadOnly) && timestamp <= after) return true;
            return false;
        }

        void process(size_t curIdx) @trusted {
            string r;
            try {
                r = cast(string) rows[curIdx].idup;
                r = sanitizeUtf8(r);
            } catch (Exception e) {
                logWarn("Invalid UTF-8 in scrollback entry, skipping: %s", e.msg);
                return;
            }
            try {
                auto msg = parseJson(r);
                if (msg.type != Json.Type.object) return;
                if (!visible(msg)) return;
                long timestamp;
                if (auto t = "t" in msg) timestamp = t.get!long;
                else if (auto t = "timestamp" in msg) timestamp = t.get!long;
                if (cursorSkips(timestamp, curIdx)) return;
                if (filterNoise && isScrollbackNoiseRow(msg)) return;
                if (unreadOnly) {
                    auto command = "c" in msg;
                    if (command is null || command.type != Json.Type.string
                            || !UNREAD_COMMANDS.canFind(command.get!string)) return;
                }
                accepted ~= StoredRow(msg, timestamp, cast(long) curIdx);
            } catch (Exception e) {
                logWarn("Failed to parse scrollback message: %s", e.msg);
            }
        }

        Candidate[] candidates;
        size_t[] unreadable;
        foreach (i, raw; rows) {
            long ts;
            if (!scanRowTimestamp(raw, ts)) {
                unreadable ~= i;
                continue;
            }
            if (cursorSkips(ts, i)) continue;
            candidates ~= Candidate(ts, i);
        }
        candidates.sort!((a, b) => a.timestamp != b.timestamp ? a.timestamp > b.timestamp : a.index < b.index);
        foreach (c; candidates) {
            if (accepted.length >= keep) break;
            process(c.index);
        }
        foreach (i; unreadable) process(i);

        auto newest = accepted;
        if (newest.length > keep) {
            topN!newer(newest, keep);
            newest = newest[0 .. keep];
        }
        // Index disambiguates equal timestamps without a stable-sort allocation.
        newest.sort!((a, b) => newer(b, a));
        auto messages = new Json[newest.length];
        foreach (i, row; newest) messages[i] = row.message;
        return messages;
    }

    private Json[] _getRecentFiltered(string key, ref HistoryReadScope view,
                                      long count, long before, long after,
                                      long beforeIdx = -1, bool filterNoise = false,
                                      bool unreadOnly = false) @trusted {
        if (count <= 0) return [];
        auto db = redis.getDb();
        const(ubyte[])[] rows;
        foreach (raw; db.lrange!(ubyte[])(key, 0, MAX_SCROLLBACK - 1)) rows ~= raw;
        auto scope_ = &view;
        return selectHotRows(rows, (Json m) => historyHotRowVisible(m, *scope_),
                             count, before, after, beforeIdx, filterNoise, unreadOnly);
    }

    /**
     * Get recent messages from namespaced buffer.
     * 
     * Precondition: serverId is non-empty.
     * Returns: Messages from server-specific buffer.
     */
    Json[] getRecent(string serverId, string networkId, string channel,
                     long count = 50, long before = 0, long after = 0,
                     long beforeIdx = -1, HistoryReadScope* view = null) @trusted {
        if (serverId.length == 0) {
            logError("getRecent: serverId is empty");
            return [];
        }
        auto historyView = hotHistoryScope(networkId, view);
        auto norm = normalizeChannel(channel);
        const filterNoise = norm != "_server";
        auto key = KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ norm;
        auto res = _getRecentFiltered(key, historyView, count, before, after, beforeIdx, filterNoise);
        if (res.length == 0 && norm.length > 0 && norm[0] != '#' && norm[0] != '&' && norm[0] != '+' && norm[0] != '!') {
            import std.uni : toLower;
            auto legacyKey = KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ ("#" ~ norm.toLower());
            auto legacyRes = _getRecentFiltered(legacyKey, historyView, count, before, after, beforeIdx, filterNoise);
            if (legacyRes.length > 0) return legacyRes;
        }
        return res;
    }

    /// Chat entries (PRIVMSG / NOTICE / INVITE / WALLOPS) strictly newer than
    /// `afterTs` (ms), oldest-first, at most `limit` — the NEWEST `limit` when
    /// more exist. Feeds the connect-time sync's per-buffer unread tail
    /// (IRCCloud OOB backlog). Scan the bounded hot buffer, including live rows
    /// beneath arbitrarily sized older CHATHISTORY batches. Empty `serverId`
    /// reads the legacy non-namespaced key. Never throws on bad rows.
    Json[] getUnreadTail(string serverId, string networkId, string channel, long afterTs, long limit,
                         HistoryReadScope* view = null) @trusted {
        auto historyView = hotHistoryScope(networkId, view);
        auto norm = normalizeChannel(channel);
        auto key = serverId.length
            ? KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ norm
            : KEY_PREFIX ~ networkId ~ ":" ~ norm;
        return _getRecentFiltered(key, historyView, limit, 0, afterTs, -1, false, true);
    }

    /**
     * Get recent messages from namespaced buffer with msgid cursor support.
     * 
     * Resolves beforeMsgid/afterMsgid to timestamps by scanning the buffer,
     * then delegates to timestamp-based filtering.
     */
    Json[] getRecent(string serverId, string networkId, string channel,
                     long count, long before, long after,
                     string beforeMsgid, string afterMsgid, HistoryReadScope* view = null) @trusted {
        if (serverId.length == 0) {
            logError("getRecent: serverId is empty");
            return [];
        }
        auto historyView = hotHistoryScope(networkId, view);

        long beforeTs = before;
        long afterTs = after;
        long beforeIdx = -1;

        if (beforeMsgid.length > 0 || afterMsgid.length > 0) {
            channel = normalizeChannel(channel);
            auto key = KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ channel;
            auto db = redis.getDb();
            auto results = db.lrange!(ubyte[])(key, 0, MAX_SCROLLBACK - 1);
            long idx;
            foreach (raw; results) {
                const curIdx = idx++;
                string r;
                try {
                    r = () @trusted { return cast(string)raw.idup; } ();
                    r = sanitizeUtf8(r);
                } catch (Exception e) { continue; }
                try {
                    auto msg = parseJson(r);
                    if (!historyHotRowVisible(msg, historyView)) continue;
                    if (msg.type == Json.Type.object && "m" in msg) {
                        const msgMsgid = msg["m"].get!string;
                        if (beforeMsgid.length > 0 && msgMsgid == beforeMsgid && "t" in msg) {
                            beforeTs = msg["t"].get!long;
                            beforeIdx = curIdx;
                        }
                        if (afterMsgid.length > 0 && msgMsgid == afterMsgid && "t" in msg) {
                            afterTs = msg["t"].get!long;
                        }
                    }
                } catch (Exception e) { continue; }
            }
        }

        if (beforeIdx >= 0) {
            channel = normalizeChannel(channel);
            auto key = KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ channel;
            return _getRecentFiltered(key, historyView, count, beforeTs, afterTs, beforeIdx, channel != "_server");
        }
        return getRecent(serverId, networkId, channel, count, beforeTs, afterTs, -1, &historyView);
    }

    /**
     * Legacy overload: Get recent messages without server namespace.
     * 
     * For backward compatibility with single-server (legacy) mode.
     * Uses non-namespaced key format.
     */
    Json[] getRecent(string networkId, string channel, long count = 50, long before = 0, long after = 0,
                     long beforeIdx = -1, HistoryReadScope* view = null) @trusted {
        auto historyView = hotHistoryScope(networkId, view);
        auto norm = normalizeChannel(channel);
        const filterNoise = norm != "_server";
        auto key = KEY_PREFIX ~ networkId ~ ":" ~ norm;
        auto res = _getRecentFiltered(key, historyView, count, before, after, beforeIdx, filterNoise);
        if (res.length == 0 && norm.length > 0 && norm[0] != '#' && norm[0] != '&' && norm[0] != '+' && norm[0] != '!') {
            import std.uni : toLower;
            auto legacyKey = KEY_PREFIX ~ networkId ~ ":" ~ ("#" ~ norm.toLower());
            auto legacyRes = _getRecentFiltered(legacyKey, historyView, count, before, after, beforeIdx, filterNoise);
            if (legacyRes.length > 0) return legacyRes;
        }
        return res;
    }

    /**
     * Legacy overload with msgid cursor support.
     */
    Json[] getRecent(string networkId, string channel, long count, long before, long after,
                     string beforeMsgid, string afterMsgid, HistoryReadScope* view = null) @trusted {
        auto historyView = hotHistoryScope(networkId, view);
        long beforeTs = before;
        long afterTs = after;
        long beforeIdx = -1;

        if (beforeMsgid.length > 0 || afterMsgid.length > 0) {
            channel = normalizeChannel(channel);
            auto key = KEY_PREFIX ~ networkId ~ ":" ~ channel;
            auto db = redis.getDb();
            auto results = db.lrange!(ubyte[])(key, 0, MAX_SCROLLBACK - 1);
            long idx;
            foreach (raw; results) {
                const curIdx = idx++;
                string r;
                try {
                    r = () @trusted { return cast(string)raw.idup; } ();
                    r = sanitizeUtf8(r);
                } catch (Exception e) { continue; }
                try {
                    auto msg = parseJson(r);
                    if (!historyHotRowVisible(msg, historyView)) continue;
                    if (msg.type == Json.Type.object && "m" in msg) {
                        const msgMsgid = msg["m"].get!string;
                        if (beforeMsgid.length > 0 && msgMsgid == beforeMsgid && "t" in msg) {
                            beforeTs = msg["t"].get!long;
                            beforeIdx = curIdx;
                        }
                        if (afterMsgid.length > 0 && msgMsgid == afterMsgid && "t" in msg) {
                            afterTs = msg["t"].get!long;
                        }
                    }
                } catch (Exception e) { continue; }
            }
        }

        if (beforeIdx >= 0) {
            channel = normalizeChannel(channel);
            auto key = KEY_PREFIX ~ networkId ~ ":" ~ channel;
            return _getRecentFiltered(key, historyView, count, beforeTs, afterTs, beforeIdx, channel != "_server");
        }
        return getRecent(networkId, channel, count, beforeTs, afterTs, -1, &historyView);
    }

    /**
     * Append IRC event to server-namespaced buffer.
     *
     * This is the primary method called by the event processor.
     * The serverId ensures events are stored in the correct namespace.
     *
     * Dedup is handled by a paired Redis SET (key prefix `dedup:`) that
     * holds the dedup key for every message stored in the scrollback.
     * The dedup key is:
     *   - the `msgid` IRC tag, if the event carries one (covers PRIVMSG,
     *     NOTICE, TAGMSG, JOIN, PART, KICK, etc. on modern servers), OR
     *   - the existing event UUID for live PRIVMSG/NOTICE without msgid
     *     (same-text rows in the same millisecond are still distinct), OR
     *   - a content hash of (command + channel + sorted params + timestamp)
     *     for historical replay and other events without a stable server ID.
     *
     * JOIN/MODE additionally carry provenance-specific semantic aliases when
     * server-time is valid: untagged live events match only accepted history,
     * and msgid-tagged CHATHISTORY matches only accepted untagged live events.
     * Extended JOIN account/realname is not identity; MODE argument order is.
     * The primary identity is retained even when an alias suppresses a replay.
     *
     * The check and row/identity writes are one atomic Lua operation.
     * Storing the set in Redis
     * (not in-memory) means engine restarts, failovers, and network
     * reassignments between connection servers don't replay duplicates
     * — exactly the kind of edge case that bit us before (332/333
     * re-firing on every reconnect, with no in-memory cache to suppress
     * them after restart).
     *
     * The set is bounded to DEDUP_MAX entries across two generations and
     * TTL'd to match the scrollback. When the live generation reaches half
     * the bound it replaces the previous one, so the most recent half is
     * always kept — the cost of briefly re-allowing duplicates on ancient
     * history is much lower than the cost of unbounded growth.
     *
     * Returns `true` when the event was stored and `false` when the dedup
     * set already held it. Callers MUST honour `false`: the event processor
     * used to ignore it and still publish the duplicate to the live
     * WebSocket stream, so a re-emitted event (an IRCv3 batch replayed on
     * rejoin, a roster-driven fan-out that matched twice) rendered as two
     * identical rows that vanished on refresh — the scrollback had one.
     */
    bool appendIRCEvent(IRCRawEvent event, string serverId) @trusted {
        auto msg = Json([
            "network": Json(sanitizeUtf8(event.network)),
            "i": Json(sanitizeUtf8(event.id)),
            "t": Json(event.timestampMs),
            "c": Json(sanitizeUtf8(event.command)),
            "n": Json(sanitizeUtf8(event.nick)),
            "x": Json(sanitizeUtf8(event.text)),
            "ch": Json(sanitizeUtf8(event.channel))
        ]);
        if (event.prefix.length) {
            msg["px"] = Json(sanitizeUtf8(event.prefix));
        }
        auto params = event.getParams();
        if (params.length) {
            auto arr = Json.emptyArray;
            foreach (p; params) arr ~= Json(sanitizeUtf8(p));
            msg["p"] = arr;
        }
        auto msgid = event.getTag("msgid");
        if (msgid.length) {
            msg["m"] = Json(sanitizeUtf8(msgid));
        }
        // Surface labeled_echo and self_echo tags so the frontend can
        // de-dupe optimistic UI without doing string matching on labels.
        auto labeledEcho = event.getTag("labeled_echo");
        if (labeledEcho.length) msg["le"] = Json(labeledEcho);
        auto selfEcho = event.getTag("self_echo");
        if (selfEcho.length) msg["se"] = Json(selfEcho);
        // Mark messages arriving inside a CHATHISTORY batch so the
        // frontend can render them with a "from history" hint if it
        // ever wants to (currently it's used by /api/channels/messages
        // to know which msgs came from the upstream).
        auto batch = event.getTag("batch");
        if (batch.length) msg["batch"] = Json(batch);
        // Author's channel status at send time (engine `from_mode` tag).
        // This row is hand-built rather than `toCompactJson`, so the key
        // has to be repeated here or Redis scrollback — the FIRST tier
        // every history read hits — would serve messages without it and
        // the prefix would vanish on reload.
        auto fromMode = event.getTag("from_mode");
        if (fromMode.length) msg["fm"] = Json(sanitizeUtf8(fromMode));
        // draft/edit-message: the msgid this PRIVMSG replaces (engine
        // `edit_of` tag, compact `eo`). Same reason as `fm` — hand-built
        // row, so the key must be repeated or reloads render every edit
        // as its own row instead of folding it onto the original.
        auto editOf = event.getTag("edit_of");
        if (editOf.length) msg["eo"] = Json(sanitizeUtf8(editOf));
        // IRCv3 account-tag (compact `a`). Same reason as `fm` — hand-built
        // row, so the key must be repeated or reloads render history rows
        // without the services badge.
        auto acct = event.getTag("account");
        if (acct.length && acct != "*") msg["a"] = Json(sanitizeUtf8(acct));
        appendReplyReactionTags(msg, event);

        // eid is set by the processor before the event reaches the buffer;
        // it's required for scrollback ordering and stream resume.
        if (event.eid > 0) msg["eid"] = Json(event.eid);
        // Phase tag classifies `_server` buffer events as connection
        // lifecycle steps (queued, connecting, welcome, etc.). Without it
        // the frontend can't render the server log timeline correctly.
        auto phase = event.getTag("phase");
        if (phase.length) msg["phase"] = Json(phase);

        const networkId = event.networkId.length > 0 ? event.networkId : event.network;
        const channel = event.channel.length > 0 ? normalizeChannel(event.channel) : "_server";

        if (!serverId.length) throw new Exception("Cannot append namespaced event without serverId");
        return appendDeduplicatedEvent(KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ channel,
            serverId, networkId, channel, msgid, event, params, msg);
    }

    /// Network-scoped dedup set key for a buffer. Channel is normalized
    /// so every caller agrees on the name.
    private string dedupSetKey(string networkId, string channel) @trusted {
        return DEDUP_PREFIX ~ networkId ~ ":" ~ normalizeChannel(channel);
    }


    /// Stable member identity; transport/storage changes must not change it.
    private string eventDedupMember(string channel, string msgid,
            ref const IRCRawEvent event, string[] params) @trusted {

        string key;
        if (msgid.length > 0) {
            // Preferred path: msgid is globally unique per IRC server.
            key = "m:" ~ msgid;
        } else if ((event.command == "PRIVMSG" || event.command == "NOTICE")
                && event.getTag("batch") != "chathistory" && event.id.length) {
            // Distinct live wire events can have identical payloads AND
            // timestamps (including multiple lines in one socket read).
            // Their existing UUID survives retries; content is not identity.
            key = "i:" ~ event.id;
        } else {
            // Fallback for numeric replies and other messages without
            // msgid. Hash (command, channel, sorted params, timestamp).
            // Sorting params keeps e.g. 353 (NAMES) from a different
            // reordering from looking like a new message, but two 353
            // replies for the same channel really are the same content
            // and will collapse to one.
            // Also include the phase tag so engine-emitted server-log
            // events (tcp_open, info, registering, welcome) that share
            // the same timestamp don't collide and get dropped as dupes.
            // Include the labeled-response label when present so rapid
            // same-text PRIVMSGs (e.g. spamming "a") that share a
            // second-precision timestamp don't collide — each label is a
            // unique UUID and makes the hash distinct.
            // BUGFIX: include nick + text so two PRIVMSGs to the same
            // channel in the same second from different nicks (e.g.
            // !wordle → pyylmao reply <200ms) don't hash-collide via
            // second-precision timestamp and get dropped as dupes. The
            // previous hash was command|channel|timestamp|params only,
            // so "PRIVMSG|#tclmafia|177...000|#tclmafia" was identical
            // for both messages despite different nicks/text. Until refresh
            // the WS live path was deduped, but REST/Mongo fallback
            // re-surfaced it.
            auto phaseKey = event.getTag("phase");
            auto labelKey = event.getTag("label");
            string hashInput = event.command ~ "|" ~ phaseKey;
            if (labelKey.length > 0) hashInput ~= "|" ~ labelKey;
            // Include nick + text to distinguish distinct PRIVMSGs that
            // share channel/params/timestamp (fast bot replies).
            hashInput ~= "|" ~ event.nick ~ "|" ~ event.text;
            if (event.command == "TAGMSG") {
                // Client-only tags are the payload. Transport tags (batch/time)
                // must not change identity, but react/unreact/typing must.
                auto tags = parseJsonString(event.tagsJson);
                auto keys = tags.get!(Json[string]).keys;
                keys.sort();
                foreach (name; keys) if (name.length && name[0] == '+') {
                    const value = tags[name].get!string;
                    hashInput ~= "|" ~ name.length.to!string ~ ":" ~ name
                        ~ value.length.to!string ~ ":" ~ value;
                }
            }
            key = "h:" ~ contentHash(hashInput, channel, event.timestampMs, params);
        }
        return key;
    }

    /// Only bridge the wire forms that CHATHISTORY changes. Never use content
    /// identity between two msgid-tagged events of the same provenance.
    private string eventReplayIdentity(string channel,
            ref const IRCRawEvent event, string[] params) @trusted {
        import std.datetime.systime : SysTime;
        import std.format : format;
        if ((event.command != "JOIN" && event.command != "MODE")
                || !event.channel.length || !event.prefix.length
                || !canFind("#&+!", event.channel[0])) return "";
        const time = event.getTag("time");
        // IRCv3 server-time is UTC, not an engine receive-time fallback.
        if (time.length < 20 || time[$ - 1] != 'Z') return "";
        long timestamp;
        try timestamp = SysTime.fromISOExtString(time).stdTime;
        catch (Exception) { return ""; }

        // Length-framed, ordered FNV-1a; do not sort MODE's bound arguments.
        // Framing avoids delimiter collisions without allocating a joined copy.
        ulong hash = 14_695_981_039_346_656_037UL;
        void number(ulong value) {
            foreach (_; 0 .. 8) {
                hash ^= value & 0xff;
                hash *= 1_099_511_628_211UL;
                value >>= 8;
            }
        }
        void field(string value) {
            number(value.length);
            foreach (ubyte b; cast(const(ubyte)[]) value) {
                hash ^= b;
                hash *= 1_099_511_628_211UL;
            }
        }
        field(event.command);
        field(channel);
        field(event.prefix);
        number(cast(ulong) timestamp);
        if (event.command == "MODE") {
            number(params.length);
            foreach (param; params) field(param);
            field(event.text);
        }
        return format!"%016x"(hash);
    }


/// Rebuild only identities proven by the bounded retained archive sources.
/// The Lua transaction CAS-checks catalog bytes, source types and lineage,
/// prepares an owned temporary set, then replaces the two old generations.
private void rebuildOversizedDedup(RedisStorage redis,
        string networkId, string channel, string dedupKey, string dedupPrevKey,
        string legacyDedupKey) @trusted {
    import ircfiber.archive_protocol : archiveOwnerKey, archiveOwnerServers,
        archiveClearGroupMaxBytes;
    auto db = redis.getDb();
    const ownerKey = archiveOwnerKey(networkId);
    string ownerRaw;
    try ownerRaw = db.get(ownerKey);
    catch (Exception e) { throw new DedupMigrationUnavailableException("catalog_read"); }
    if (!ownerRaw.length || ownerRaw.length > archiveClearGroupMaxBytes)
        throw new DedupMigrationUnavailableException("catalog_missing_or_oversized");
    Json owner;
    try owner = parseJsonString(ownerRaw);
    catch (Exception e) { throw new DedupMigrationUnavailableException("catalog_invalid"); }
    auto scopes = archiveOwnerServers(owner, networkId);
    if (scopes.type != Json.Type.array)
        throw new DedupMigrationUnavailableException("catalog_invalid");

    string[] sources;
    foreach (scopeId; scopes.get!(Json[]))
        sources ~= KEY_PREFIX ~ scopeId.get!string ~ ":" ~ networkId ~ ":" ~ channel;
    sources ~= KEY_PREFIX ~ networkId ~ ":" ~ channel; // exact legacy key only
    auto temporary = dedupKey ~ ":rebuild:" ~ randomUUID().toString();
    string[] keys = [ownerKey, dedupKey, dedupPrevKey, legacyDedupKey];
    keys ~= sources;
    keys ~= temporary;
    string resultRaw;
    try {
        auto result = db.eval!string(archiveBufferLineageLua ~ q"LUA
local function refusal(reason) return 'refused:' .. reason end
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return refusal('catalog_changed') end
local kind = redis.call('TYPE', KEYS[2]).ok
if kind ~= 'none' and kind ~= 'set' then return refusal('current_type') end
kind = redis.call('TYPE', KEYS[3]).ok
if kind ~= 'none' and kind ~= 'set' then return refusal('previous_type') end
kind = redis.call('TYPE', KEYS[4]).ok
if kind ~= 'none' and kind ~= 'set' then return refusal('legacy_type') end
for i = 5, #KEYS - 1 do
    kind = redis.call('TYPE', KEYS[i]).ok
    if kind ~= 'none' and kind ~= 'list' then return refusal('source_type') end
    lineageValidate(KEYS[i])
    if redis.call('LLEN', KEYS[i]) > 5000 then return refusal('source_rows') end
end
if redis.call('EXISTS', KEYS[#KEYS]) ~= 0 then return refusal('temporary_collision') end
local info = redis.call('INFO', 'memory')
local used = tonumber(string.match(info, 'used_memory:(%d+)'))
local maximum = tonumber(string.match(info, 'maxmemory:(%d+)'))
if not used or not maximum or maximum == 0 or maximum - used < 301989888 then
    return refusal('allocation_headroom')
end
local before = redis.call('SCARD', KEYS[2]) + redis.call('SCARD', KEYS[3])
    + redis.call('SCARD', KEYS[4])
local rows, bytes = {}, 0
for source = 5, #KEYS - 1 do
    local entries = redis.call('LRANGE', KEYS[source], 0, -1)
    if #rows + #entries > 10000 then return refusal('source_rows') end
    for index, raw in ipairs(entries) do
        bytes = bytes + string.len(raw)
        if bytes > 16777216 then return refusal('source_bytes') end
        local ok, row = pcall(cjson.decode, raw)
        if not ok or type(row) ~= 'table' or type(row.eid) ~= 'number'
            or row.eid <= 0 or row.eid > 9007199254740991
            or math.floor(row.eid) ~= row.eid or type(row.t) ~= 'number'
            or row.t <= 0 or row.t > 9007199254740991
            or math.floor(row.t) ~= row.t
            or type(row.i) ~= 'string' or #row.i == 0 or #row.i > 1024
            or (row.m ~= nil and (type(row.m) ~= 'string' or #row.m > 1022)) then
            return refusal('malformed_row')
        end
        rows[#rows + 1] = {row=row, source=source, index=index}
    end
end
table.sort(rows, function(a, b)
    if a.row.eid ~= b.row.eid then return a.row.eid > b.row.eid end
    if a.row.t ~= b.row.t then return a.row.t > b.row.t end
    if a.source ~= b.source then return a.source < b.source end
    return a.index < b.index
end)
local selected, seen = {}, {}
for _, item in ipairs(rows) do
    local row, identity = item.row, nil
    if type(row.m) == 'string' and #row.m > 0 then
        local candidate = 'm:' .. row.m
        if redis.call('SISMEMBER', KEYS[2], candidate) == 1
            or redis.call('SISMEMBER', KEYS[3], candidate) == 1
            or redis.call('SISMEMBER', KEYS[4], candidate) == 1 then identity = candidate end
    end
    if not identity and type(row.i) == 'string' and #row.i > 0 then
        local candidate = 'i:' .. row.i
        if redis.call('SISMEMBER', KEYS[2], candidate) == 1
            or redis.call('SISMEMBER', KEYS[3], candidate) == 1
            or redis.call('SISMEMBER', KEYS[4], candidate) == 1 then identity = candidate end
    end
    if identity then
        if #identity > 1024 then return refusal('identity_size') end
        if not seen[identity] then
            if #selected == 5000 then return refusal('identity_count') end
            seen[identity] = true
            selected[#selected + 1] = identity
        end
    end
end
local temporary = KEYS[#KEYS]
if #selected > 0 then
    local added = redis.pcall('SADD', temporary, unpack(selected))
    if type(added) == 'table' and added.err then
        redis.call('DEL', temporary)
        return refusal('prepare_failed')
    end
    local ttl = redis.pcall('EXPIRE', temporary, 300)
    if type(ttl) == 'table' and ttl.err then
        redis.call('DEL', temporary)
        return refusal('prepare_failed')
    end
end
local removed = redis.pcall('UNLINK', KEYS[2], KEYS[3], KEYS[4])
if type(removed) == 'table' and removed.err then
    redis.call('DEL', temporary)
    return refusal('replace_failed')
end
if #selected > 0 then
    local renamed = redis.pcall('RENAME', temporary, KEYS[3])
    if type(renamed) == 'table' and renamed.err then
        return refusal('replace_failed')
    end
    redis.call('EXPIRE', KEYS[3], 2592000)
end
return table.concat({'rebuilt', tostring(before), tostring(#selected),
    tostring(math.max(0, before - #selected))}, ':')
LUA", keys, [ownerRaw]);
        if (result.empty) throw new DedupMigrationUnavailableException("unknown_acknowledgement");
        resultRaw = result.front.idup;
    } catch (Exception e) {
        throw new DedupMigrationUnavailableException("transaction_failed");
    }
    if (!resultRaw.startsWith("rebuilt:"))
        throw new DedupMigrationUnavailableException(resultRaw.length ? resultRaw : "unknown_acknowledgement");
    auto parts = resultRaw.split(":");
    if (parts.length != 4)
        throw new DedupMigrationUnavailableException("invalid_acknowledgement");
    logInfo("dedup_legacy_rebuilt before=%s after=%s recovered=%s discarded=%s",
        parts[1], parts[2], parts[2], parts[3]);
}

    /// Commit the row and its dedup verdict together. A failed append must
    /// never poison a retry's authoritative "already accepted" verdict.
    private bool appendDeduplicatedEvent(string bufferKey, string serverId,
            string networkId, string channel, string msgid,
            ref const IRCRawEvent event, string[] params, Json message,
            bool migrationAttempted = false) @trusted {
        const dedupKey = dedupSetKey(networkId, channel);
        const dedupPrevKey = dedupKey ~ DEDUP_PREV_SUFFIX;
        const legacyDedupKey = DEDUP_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ channel;
        const member = eventDedupMember(channel, msgid, event, params);
        string ownAlias, oppositeAlias;
        const historical = event.getTag("batch") == "chathistory";
        if ((!msgid.length && !historical) || (msgid.length && historical)) {
            const identity = eventReplayIdentity(channel, event, params);
            if (identity.length) {
                ownAlias = (historical ? "state:history:" : "state:live:") ~ identity;
                oppositeAlias = (historical ? "state:live:" : "state:history:") ~ identity;
            }
        }
        enum lastRow = (MAX_SCROLLBACK - 1).to!string;
        enum rowTTL = (86_400 * TTL_DAYS).to!string;
        enum dedupTTL = DEDUP_TTL_SECS.to!string;
        enum dedupRotateAt = (DEDUP_MAX / 2).to!string;
        auto verdict = redis.getDb().eval!string(archiveBufferLineageLua ~ q"LUA
local dedupType = redis.call('TYPE', KEYS[2]).ok
if dedupType ~= 'none' and dedupType ~= 'set' then
    return redis.error_reply('Dedup key is not a set')
end
local prevType = redis.call('TYPE', KEYS[3]).ok
if prevType ~= 'none' and prevType ~= 'set' then
    return redis.error_reply('Dedup key is not a set')
end
local bufferType = redis.call('TYPE', KEYS[1]).ok
if bufferType ~= 'none' and bufferType ~= 'list' then
    return redis.error_reply('Scrollback key is not a list')
end
local legacyType = redis.call('TYPE', KEYS[4]).ok
if legacyType ~= 'none' and legacyType ~= 'set' then
    return redis.error_reply('Legacy dedup key is not a set')
end
if redis.call('SCARD', KEYS[2]) + redis.call('SCARD', KEYS[3])
    + redis.call('SCARD', KEYS[4]) > tonumber(ARGV[9]) then
    return 'migration_required'
end
if redis.call('EXISTS', KEYS[2]) == 0 and legacyType == 'set' then
    redis.call('RENAMENX', KEYS[4], KEYS[2])
end
-- A duplicate verdict must not bypass destination validation: alias updates
-- below can mutate dedup state even when no row is appended.
local function seen(member)
    return redis.call('SISMEMBER', KEYS[2], member) == 1
        or redis.call('SISMEMBER', KEYS[3], member) == 1
    end
local function rotateDedup()
    if redis.call('SCARD', KEYS[2]) >= tonumber(ARGV[8]) then
        redis.call('RENAME', KEYS[2], KEYS[3])
    end
end
local duplicate = seen(ARGV[1])
if not duplicate and ARGV[7] ~= '' then
    duplicate = seen(ARGV[7])
end
if duplicate then
    -- Remember this primary ID even when its differently identified counterpart
    -- won the race. Do not plant a reverse alias for a row never accepted.
    redis.call('SADD', KEYS[2], ARGV[1])
    redis.call('EXPIRE', KEYS[2], ARGV[5])
    rotateDedup()
    return '0'
end
-- The list type was preflighted before duplicate detection above.
lineageReconcile(KEYS[1])
if bufferType == 'none' then lineageRetire(KEYS[1]) end
-- Complete lineage allocation/serial validation before accepting row/dedup.
local token = lineageEnsure(KEYS[1], true)
local appended = redis.pcall('LPUSH', KEYS[1], ARGV[2])
if type(appended) == 'table' and appended.err then return appended end
local added
if ARGV[6] ~= '' then
    added = redis.pcall('SADD', KEYS[2], ARGV[1], ARGV[6])
else
    added = redis.pcall('SADD', KEYS[2], ARGV[1])
end
if type(added) == 'table' and added.err then
    redis.call('LPOP', KEYS[1])
    return added
end
redis.call('LTRIM', KEYS[1], 0, ARGV[3])
redis.call('EXPIRE', KEYS[1], ARGV[4])
redis.call('EXPIRE', KEYS[2], ARGV[5])
lineageRefresh(KEYS[1], token)
rotateDedup()
return '1'
LUA", [bufferKey, dedupKey, dedupPrevKey, legacyDedupKey],
            [member, message.toString(), lastRow, rowTTL, dedupTTL, ownAlias, oppositeAlias,
             dedupRotateAt, DEDUP_MAX.to!string]);
        if (verdict.empty) throw new Exception("Missing atomic scrollback verdict");
        if (verdict.front == "migration_required") {
            if (migrationAttempted)
                throw new DedupMigrationUnavailableException("rebuild_did_not_bound_filter");
            rebuildOversizedDedup(redis, networkId, channel, dedupKey, dedupPrevKey, legacyDedupKey);
            return appendDeduplicatedEvent(bufferKey, serverId, networkId, channel, msgid,
                event, params, message, true);
        }
        if (verdict.front == "0") return false;
        return true;
    }

    /// Stable, low-collision hash for messages without msgid.
    /// Uses FNV-1a (64-bit) — simple, fast, no crypto dep needed.
    /// Collisions only ever cause one extra message to be dropped,
    /// which is far better than the duplicates we get without it.
    private string contentHash(string command, string channel, long timestamp, string[] params) @trusted {
        // Build a stable string: command|channel|timestamp|sorted-params
        auto sortedParams = params.dup;
        sortedParams.sort();
        const combined = command ~ "|" ~ channel ~ "|" ~ timestamp.to!string ~ "|" ~ sortedParams.join("\x1f");

        // FNV-1a (64-bit), offset basis = 14695981039346656037, prime = 1099511628211
        auto bytes = cast(ubyte[])combined;
        ulong hash = 14_695_981_039_346_656_037UL;
        foreach (b; bytes) {
            hash ^= b;
            hash *= 1_099_511_628_211UL;
        }
        import std.format : format;
        return format!"%016x"(hash);
    }

    /**
     * Clear a single scrollback buffer (server log or channel) and its
     * paired dedup SET.
     *
     * Powers the user-facing "Clear backlog" affordance. Unlike the
     * `clearedAt` localStorage flag in the frontend (which only hides
     * old messages client-side and is reversible via "Load more
     * backlog…"), this actually removes the stored scrollback from
     * Redis so the next sync / CHATHISTORY fetch returns an empty
     * buffer.
     *
     * Precondition: serverId / networkId / buffer are non-empty.
     */
    void clearBuffer(string serverId, string networkId, string buffer) @trusted {
        if (serverId.length == 0 || networkId.length == 0 || buffer.length == 0) {
            logWarn("clearBuffer: refusing empty arg (server=%s net=%s buf=%s)",
                serverId, networkId, buffer);
            return;
        }
        buffer = normalizeChannel(buffer);
        auto db = redis.getDb();
        auto scrollbackKey = KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ buffer;
        // Both dedup spellings: the network-scoped key in use now, plus a
        // leftover server-scoped one this engine may not have adopted yet.
        // Keeping either would make "Clear backlog" permanent for every
        // message it dropped — the buffer refills only with events whose
        // dedup key is not already in the set.
        auto dedupKey = dedupSetKey(networkId, buffer);
        auto legacyDedupKey = DEDUP_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" ~ buffer;
        // DEL is idempotent — missing keys just return 0.
        auto deleted = db.del(scrollbackKey, dedupKey, dedupKey ~ DEDUP_PREV_SUFFIX, legacyDedupKey);
        logInfo("Cleared buffer %s:%s:%s from Redis (keys deleted: %s)",
            serverId, networkId, buffer, deleted.to!string);
    }

    /**
     * Legacy single-arg variant for non-namespaced (single-server) mode.
     */
    void clearBuffer(string networkId, string buffer) @trusted {
        if (networkId.length == 0 || buffer.length == 0) {
            logWarn("clearBuffer: refusing empty arg (net=%s buf=%s)",
                networkId, buffer);
            return;
        }
        buffer = normalizeChannel(buffer);
        auto db = redis.getDb();
        auto scrollbackKey = KEY_PREFIX ~ networkId ~ ":" ~ buffer;
        auto dedupKey = dedupSetKey(networkId, buffer);
        auto deleted = db.del(scrollbackKey, dedupKey, dedupKey ~ DEDUP_PREV_SUFFIX);
        logInfo("Cleared legacy buffer %s:%s from Redis (keys deleted: %s)",
            networkId, buffer, deleted.to!string);
    }

    /**
     * Rename a buffer's Redis keys (scrollback list + dedup set) after a
     * NICK-follow, so history survives the rename across reloads.
     * Collision-safe: RENAMENX refuses when the destination exists, in
     * which case both histories are kept and nothing is clobbered.
     * Best-effort: missing source keys are a no-op. Migrates both the
     * namespaced (`scrollback:<srv>:<net>:<buf>`) and legacy
     * (`scrollback:<net>:<buf>`) variants. RENAME preserves TTL.
     * Returns true when at least one key moved.
     */
    bool renameBuffer(string serverId, string networkId, string oldBuf, string newBuf) @trusted {
        oldBuf = normalizeChannel(oldBuf);
        newBuf = normalizeChannel(newBuf);
        if (networkId.length == 0 || oldBuf.length == 0 || newBuf.length == 0
            || oldBuf == newBuf)
            return false;
        auto db = redis.getDb();
        const legacy = KEY_PREFIX ~ networkId ~ ":";
        const scoped = serverId.length ? KEY_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" : legacy;
        const legacyDedup = DEDUP_PREFIX ~ networkId ~ ":";
        const scopedDedup = serverId.length ? DEDUP_PREFIX ~ serverId ~ ":" ~ networkId ~ ":" : legacyDedup;
        auto result = db.eval!string(archiveBufferLineageLua ~ q"LUA
-- Preserve the established independent RENAMENX decisions for scoped/legacy
-- rows and dedup sets. Update lineage only for the physical lists that move.
for i=1,10,2 do
    local expected = i <= 4 and 'list' or 'set'
    local kind = redis.call('TYPE', KEYS[i]).ok
    if kind ~= 'none' and kind ~= expected then return redis.error_reply('Invalid buffer rename type') end
end
for i=1,4 do lineageReconcile(KEYS[i]) end
local moved = false
for i=1,4,2 do
    if redis.call('EXISTS', KEYS[i]) == 1 and redis.call('EXISTS', KEYS[i+1]) == 0 then
        local token = lineageEnsure(KEYS[i])
        -- Any destination companion belongs to an expired/cleared old list.
        lineageRetire(KEYS[i+1])
        local renamed = redis.call('RENAMENX', KEYS[i], KEYS[i+1])
        if renamed ~= 1 then return redis.error_reply('Atomic rename changed unexpectedly') end
        redis.call('DEL', lineageCompanion(KEYS[i]))
        redis.call('SET', lineageCompanion(KEYS[i+1]), token)
        redis.call('HSET', lineageLocator(token), 'key', KEYS[i+1])
        lineageRefresh(KEYS[i+1], token)
        moved = true
    end
end
for i=5,10,2 do
    if redis.call('EXISTS', KEYS[i]) == 1 then
        if redis.call('RENAMENX', KEYS[i], KEYS[i+1]) == 1 then moved = true end
    end
end
return moved and '1' or '0'
LUA", [scoped ~ oldBuf, scoped ~ newBuf, legacy ~ oldBuf, legacy ~ newBuf,
            scopedDedup ~ oldBuf, scopedDedup ~ newBuf,
            legacyDedup ~ oldBuf, legacyDedup ~ newBuf,
            legacyDedup ~ oldBuf ~ DEDUP_PREV_SUFFIX, legacyDedup ~ newBuf ~ DEDUP_PREV_SUFFIX],
            cast(string[])[]);
        if (result.empty || (result.front != "0" && result.front != "1"))
            throw new Exception("Missing atomic rename verdict");
        const moved = result.front == "1";
        if (moved) {
            logInfo("Renamed buffer %s:%s %s -> %s", serverId, networkId, oldBuf, newBuf);
        }
        return moved;
    }

    /**
     * Clear ALL buffers for a network — every channel and query, plus the
     * server log and the paired dedup sets.
     *
     * Called when a network is deleted (by the gateway's delete route and
     * again by the engine after teardown, since the QUIT/ERROR farewell
     * events are persisted *after* the gateway's clear). This used to drop
     * only the `_server` key and leave the channel scrollback on its TTL,
     * which is how a deleted network stayed readable at
     * `/irc/<name>/channel/%23chan` after the sidebar had dropped it.
     *
     * Keys are enumerated by pattern because the channel names are not
     * known here. `KEYS` (not `SCAN`) deliberately: one-shot delete path,
     * pattern anchored on a UUID, and a SCAN cursor reply is a nested
     * multi-bulk that desynchronises the pooled connection when read flat.
     */
    void clearNetworkBuffers(string serverId, string networkId) @trusted {
        if (serverId.length == 0 || networkId.length == 0) {
            logWarn("clearNetworkBuffers: refusing empty arg (server=%s net=%s)",
                serverId, networkId);
            return;
        }
        // The scrollback list is server-namespaced but the dedup sets are
        // network-scoped, so a network delete needs both patterns. Leaving
        // the dedup set behind would make a re-added network inherit it:
        // an empty scrollback whose every replayed event is dropped as a
        // duplicate.
        const deleted = deleteByPrefix(serverId ~ ":" ~ networkId ~ ":")
            + deleteMatching(DEDUP_PREFIX ~ networkId ~ ":*");
        logInfo("Cleared %s buffer key(s) for network %s on server %s",
            deleted.to!string, networkId, serverId);
    }

    /**
     * Legacy overload for clearing buffers without server namespace.
     */
    void clearNetworkBuffers(string networkId) @trusted {
        if (networkId.length == 0) {
            logWarn("clearNetworkBuffers: refusing empty networkId");
            return;
        }
        const deleted = deleteByPrefix(networkId ~ ":");
        logInfo("Cleared %s legacy buffer key(s) for network %s",
            deleted.to!string, networkId);
    }

    /// Deletes every scrollback + dedup key whose name starts with
    /// `<prefix>` (already including the trailing colon). Returns the
    /// number of keys removed.
    private long deleteByPrefix(string prefix) @trusted {
        long deleted = 0;
        foreach (ns; [KEY_PREFIX, DEDUP_PREFIX])
            deleted += deleteMatching(ns ~ prefix ~ "*");
        return deleted;
    }

    /// Deletes every key matching a Redis glob. Returns the number removed.
    private long deleteMatching(string pattern) @trusted {
        auto db = redis.getDb();
        long deleted = 0;
        string[] keys;
        try {
            foreach (k; db.keys(pattern))
                keys ~= () @trusted { return cast(string) k.idup; }();
        } catch (Exception e) {
            logWarn("deleteMatching: listing %s failed: %s", pattern, e.msg);
            return 0;
        }
        foreach (key; keys) {
            try deleted += db.del(key);
            catch (Exception e) logWarn("deleteMatching: DEL %s failed: %s", key, e.msg);
        }
        return deleted;
    }

    /**
     * Legacy method for backward compatibility (non-decentralized mode).
     *
     * Warning: This uses the non-namespaced key format and should only
     * be used in single-server (legacy) mode.
     */
    bool appendIRCEvent(IRCRawEvent event) @trusted {
        auto msg = Json([
            "network": Json(sanitizeUtf8(event.network)),
            "i": Json(sanitizeUtf8(event.id)),
            "t": Json(event.timestampMs),
            "c": Json(sanitizeUtf8(event.command)),
            "n": Json(sanitizeUtf8(event.nick)),
            "x": Json(sanitizeUtf8(event.text)),
            "ch": Json(sanitizeUtf8(event.channel))
        ]);
        auto params = event.getParams();
        if (params.length) {
            auto arr = Json.emptyArray;
            foreach (p; params) arr ~= Json(sanitizeUtf8(p));
            msg["p"] = arr;
        }
        auto msgid = event.getTag("msgid");
        if (msgid.length) {
            msg["m"] = Json(sanitizeUtf8(msgid));
        }
        appendReplyReactionTags(msg, event);

        const networkId = event.networkId.length > 0 ? event.networkId : event.network;
        const channel = event.channel.length > 0 ? normalizeChannel(event.channel) : "_server";

        // Legacy and namespaced paths share the same network-scoped dedup set.
        return appendDeduplicatedEvent(KEY_PREFIX ~ networkId ~ ":" ~ channel,
            "", networkId, channel, msgid, event, params, msg);
    }
}

@("isScrollbackNoiseRow keeps reaction TAGMSGs and drops typing ones")
unittest {
    // A Discord ❤️ relayed as `+draft/react` must survive scrollback:
    // it is the only record the chip has after a reload.
    auto react = parseJsonString(
        `{"c":"TAGMSG","n":"digits","rp":"dc-1549598693991383115","rx":"\u2764\ufe0f"}`);
    assert(!BufferManager.isScrollbackNoiseRow(react));
    assert(BufferManager.isReactionRow(react));

    auto unreact = parseJsonString(`{"c":"TAGMSG","n":"digits","rp":"dc-1","ux":"\u2764"}`);
    assert(!BufferManager.isScrollbackNoiseRow(unreact));

    // Typing has no target row and would replay as an invisible row.
    auto typing = parseJsonString(`{"c":"TAGMSG","n":"stanzi","typing":"active"}`);
    assert(BufferManager.isScrollbackNoiseRow(typing));
    assert(!BufferManager.isReactionRow(typing));

    // An emoji without the msgid it belongs to cannot be folded anywhere.
    auto orphan = parseJsonString(`{"c":"TAGMSG","n":"stanzi","rx":"\u2764"}`);
    assert(BufferManager.isScrollbackNoiseRow(orphan));

    // Everything else keeps the command-only verdict, including the
    // long-form `command` key the REST envelope can carry.
    assert(!BufferManager.isScrollbackNoiseRow(
        parseJsonString(`{"c":"PRIVMSG","n":"stanzi","x":"good evening!"}`)));
    assert(BufferManager.isScrollbackNoiseRow(parseJsonString(`{"c":"315"}`)));
    assert(BufferManager.isScrollbackNoiseRow(parseJsonString(`{"command":"QUIT"}`)));
}

@("BufferManager.peekRowTimestamp reads the leading t and refuses anything it cannot be sure of")
unittest {
    long ts;
    assert(BufferManager.peekRowTimestamp(
        cast(const(ubyte)[]) `{"i":"d6f53d04-02aa-4989-967c-8d9539b25414","t":1794826321036,"n":"x"}`, ts));
    assert(ts == 1794826321036);
    assert(BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"t":42,"c":"PRIVMSG"}`, ts));
    assert(ts == 42);
    assert(BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"t":7}`, ts));
    assert(ts == 7);
    // A nested or later "t" must never be mistaken for the row's own.
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"n":"x","t":42,"c":"PRIVMSG"}`, ts));
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"a":{"t":42},"c":"PRIVMSG"}`, ts));
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"i":"a\"b","t":42,"c":"PRIVMSG"}`, ts));
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"t":4.2e1,"c":"PRIVMSG"}`, ts));
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"t":-5,"c":"PRIVMSG"}`, ts));
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"t":"42","c":"PRIVMSG"}`, ts));
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"t":12345678901234567890,"c":"PRIVMSG"}`, ts));
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `{"t":42`, ts));
    assert(!BufferManager.peekRowTimestamp(cast(const(ubyte)[]) `["t",42]`, ts));
    assert(!BufferManager.peekRowTimestamp(null, ts));
}

@("BufferManager.getUnreadTail handles stored id-prefixed rows and rows it must fully parse")
unittest {
    import std.uuid : randomUUID;
    import ircfiber.testing.isolated_db : isolatedTestRedis;
    auto redis = isolatedTestRedis("BufferManager.getUnreadTail.rows");
    if (redis is null) return;
    const netId = "netT-" ~ randomUUID().toString();
    const key = "scrollback:srvT:" ~ netId ~ ":#rows";
    void cleanup() {
        try { redis.getDb().del(key); } catch (Exception) {}
    }
    cleanup();
    scope (exit) cleanup();

    auto db = redis.getDb();
    // Oldest first so slice 0 is the newest. The out-of-order and reordered
    // rows model backfilled history landing beneath live rows.
    db.lpush(key, `{"i":"00000000-0000-4000-8000-000000000001","t":100,"c":"PRIVMSG","n":"a","x":"old"}`);
    db.lpush(key, `{"n":"b","t":900,"c":"PRIVMSG","x":"reordered-new"}`);
    db.lpush(key, `{"i":"00000000-0000-4000-8000-000000000002","t":200,"c":"PRIVMSG","n":"c","x":"older-than-seen"}`);
    db.lpush(key, `{"i":"00000000-0000-4000-8000-000000000003","t":300,"c":"JOIN","n":"d","x":""}`);
    db.lpush(key, `{"i":"00000000-0000-4000-8000-000000000004","t":500,"c":"NOTICE","n":"e","x":"new-notice"}`);

    auto bm = new BufferManager(redis);
    auto tail = bm.getUnreadTail("srvT", netId, "#rows", 250, 100);
    assert(tail.length == 2);
    assert(tail[0]["x"].get!string == "new-notice");
    assert(tail[1]["x"].get!string == "reordered-new");
    assert(bm.getUnreadTail("srvT", netId, "#rows", 900, 100).length == 0);
}

@("BufferManager.getUnreadTail returns newest chat rows after lastSeen, oldest-first, capped")
unittest {
    import std.uuid : randomUUID;
    import ircfiber.testing.isolated_db : isolatedTestRedis;
    auto redis = isolatedTestRedis("BufferManager.getUnreadTail");
    if (redis is null) return;
    const netId = "netT-" ~ randomUUID().toString();
    const key = "scrollback:srvT:" ~ netId ~ ":#tail";
    const legacyKey = "scrollback:" ~ netId ~ ":#tail";
    void cleanup() {
        try { redis.getDb().del(key); redis.getDb().del(legacyKey); }
        catch (Exception) {}
    }
    cleanup();
    scope (exit) cleanup();

    auto db = redis.getDb();
    // LPUSH oldest first so slice 0 is the newest, as appendMessage does.
    db.lpush(key, `{"t":100,"c":"PRIVMSG","n":"a","x":"old"}`);
    db.lpush(key, `{"t":200,"c":"JOIN","n":"b","x":""}`);
    db.lpush(key, `{"t":300,"c":"PRIVMSG","n":"b","x":"one"}`);
    db.lpush(key, `{"t":400,"c":"NOTICE","n":"c","x":"two"}`);
    db.lpush(key, `{"t":500,"c":"PRIVMSG","n":"d","x":"three"}`);
    db.lpush(legacyKey, `{"t":600,"c":"PRIVMSG","n":"e","x":"legacy"}`);

    auto bm = new BufferManager(redis);

    auto tail = bm.getUnreadTail("srvT", netId, "#tail", 150, 100);
    assert(tail.length == 3);
    assert(tail[0]["x"].get!string == "one");
    assert(tail[1]["x"].get!string == "two");
    assert(tail[2]["x"].get!string == "three");

    auto capped = bm.getUnreadTail("srvT", netId, "#tail", 150, 2);
    assert(capped.length == 2);
    assert(capped[0]["x"].get!string == "two");
    assert(capped[1]["x"].get!string == "three");

    assert(bm.getUnreadTail("srvT", netId, "#tail", 500, 100).length == 0);

    auto legacy = bm.getUnreadTail("", netId, "#tail", 0, 100);
    assert(legacy.length == 1);
    assert(legacy[0]["x"].get!string == "legacy");
}

/// Real-Redis regression hook. The caller must supply its isolated fixture
/// connection; this never connects to a workstation-default database.
void historyAtomicStorageRegressionChecks(RedisStorage redis) {
    import std.uuid : randomUUID;
    assert(redis !is null);
    auto db = redis.getDb();
    foreach (namespaced; [false, true]) {
        const networkId = "history-storage-" ~ randomUUID().toString();
        const legacyKey = "scrollback:" ~ networkId ~ ":#atomic";
        const scopedKey = "scrollback:history-test:" ~ networkId ~ ":#atomic";
        const rowKey = namespaced ? scopedKey : legacyKey;
        const dedupKey = "dedup:" ~ networkId ~ ":#atomic";
        void cleanup() {
            try { db.del(legacyKey); db.del(scopedKey); db.del(dedupKey); }
            catch (Exception) {}
        }
        scope (exit) cleanup();
        auto manager = new BufferManager(redis);
        auto event = IRCRawEvent("history-test", "PRIVMSG");
        event.networkId = networkId;
        event.channel = "#atomic";
        event.nick = "old-peer";
        event.text = "retained row";
        event.timestampMs = 123_000;
        event.addTag("msgid", "atomic-1");
        bool append() {
            return namespaced ? manager.appendIRCEvent(event, "history-test") : manager.appendIRCEvent(event);
        }
        db.set(rowKey, "wrong-type");
        bool rejected;
        try append(); catch (Exception) rejected = true;
        assert(rejected && !db.exists(dedupKey),
            "A failed scrollback append must not leave an accepted dedup member");
        db.del(rowKey);
        assert(append(), "The exact failed row must remain recoverable");
        assert(!append(), "An already accepted row must return the duplicate verdict");
        size_t rows;
        foreach (_; db.lrange!(ubyte[])(rowKey, 0, -1)) ++rows;
        assert(rows == 1, "Exactly one real row must be retained");
        if (namespaced) {
            assert(!manager.appendIRCEvent(event), "Legacy and namespaced paths share dedup identity");
            assert(!db.exists(legacyKey));
        }
        db.del(rowKey);
        db.del(dedupKey);
        db.set(dedupKey, "wrong-type");
        rejected = false;
        try append(); catch (Exception) rejected = true;
        assert(rejected && !db.exists(rowKey), "Invalid dedup storage must not append a row");
        db.del(dedupKey);
        assert(append() && !append(), "Retry after storage repair accepts the row only once");
        event.tagsJson = "{}";
        foreach (command; ["PRIVMSG", "NOTICE"]) {
            event.command = command;
            event.text = "\u00a0";
            event.id = randomUUID().toString();
            assert(append() && !append(), "A live event is accepted once");
            const firstId = event.id;
            event.id = randomUUID().toString();
            assert(append() && !append(),
                "Distinct same-payload same-timestamp live rows must both survive");
            event.id = firstId;
            assert(!append(), "Retry of an earlier live row must remain deduplicated");
        }
        event.command = "PRIVMSG";
        event.text = "historical row";
        event.addTag("batch", "chathistory");
        assert(append());
        event.id = randomUUID().toString();
        assert(!append(), "No-msgid historical replay retains content deduplication");
        event.command = "TAGMSG";
        event.nick = "tag-peer";
        event.text = "";
        event.setParams(["me"]);
        foreach (tags; [
                `{"+typing":"active"}`, `{"+typing":"done"}`,
                `{"+draft/react":"ok","+draft/reply":"ref"}`,
                `{"+draft/unreact":"ok","+draft/reply":"ref"}`]) {
            event.tagsJson = tags;
            assert(append(), "Distinct same-timestamp tag state must not collide");
            assert(!append(), "The same accepted tag state must remain deduplicated");
        }
    }
}

/// Consumer-level regressions using only the caller's isolated Redis fixture.
void bufferRecoveryRegressionChecks(RedisStorage redis) {
    import std.uuid : randomUUID;
    assert(redis !is null);
    auto db = redis.getDb();
    auto manager = new BufferManager(redis);
    string[] owned;
    string own(string key) { owned ~= key; return key; }
    string locator(string token) { return own("irc:archive:lineage:id:" ~ token); }
    string companion(string key) { return own("irc:archive:lineage:buffer:" ~ key); }
    string token(string key) {
        auto value = db.get(companion(key)).idup;
        if (value.length) locator(value);
        return value;
    }
    scope (exit) {
        foreach (key; owned.dup) if (key.startsWith("scrollback:")) {
            auto value = db.get("irc:archive:lineage:buffer:" ~ key);
            if (value.length) locator(value.idup);
        }
        foreach_reverse (key; owned) db.del(key);
    }
    foreach (namespaced; [false, true]) {
        const network = "buffer-recovery-" ~ randomUUID().toString();
        const server = "buffer-recovery";
        const key = own("scrollback:" ~ (namespaced ? server ~ ":" : "") ~ network ~ ":#recover");
        const metadata = companion(key);
        own("dedup:" ~ network ~ ":#recover");
        auto event = IRCRawEvent("RecoveryFixture", "PRIVMSG");
        event.networkId = network; event.channel = "#recover";
        event.nick = "fixture"; event.text = "accepted after orphan";
        event.timestampMs = 1_800_000_000_000L;
        event.addTag("msgid", randomUUID().toString());
        bool append() {
            return namespaced ? manager.appendIRCEvent(event, server) : manager.appendIRCEvent(event);
        }
        bool rejected() {
            try { append(); } catch (Exception) { return true; }
            return false;
        }
        const orphan = randomUUID().toString();
        const absentLocator = locator(orphan);
        db.set(metadata, orphan); db.expire(metadata, 60);
        assert(append() && !append(), "Expiring empty orphan must recover without poisoning atomic dedup");
        auto current = token(key);
        assert(current.length && current != orphan && !db.exists(absentLocator),
            "Recovery must allocate a fresh incarnation, never reconstruct missing proof");
        auto retained = namespaced ? manager.getRecent(server, network, "#recover", 3)
            : manager.getRecent(network, "#recover", 3);
        assert(retained.length == 1 && retained[0]["x"].get!string == event.text,
            "Recovered real traffic must be visible through the normal history consumer");
        db.hset(locator(current), "key", key ~ "-damaged");
        assert(!append(), "Readable accepted identity must suppress duplicates despite mismatched lineage");
        db.hset(locator(current), "key", key);
        db.del(key); db.set(key, "wrong-type");
        assert(!append() && db.get(key) == "wrong-type",
            "Readable accepted identity must suppress duplicates without mutating a wrong-type buffer");
        db.del(key);
        // A real pinned incarnation can lose its list without losing its
        // immutable empty proof when new traffic reuses the physical name.
        const pinnedLocator = locator(current);
        db.hset(pinnedLocator, "refs", "1");
        db.persist(pinnedLocator); db.persist(metadata);
        event.addTag("msgid", randomUUID().toString());
        assert(append() && !append(), "Reuse after pinned list expiry must still accept exactly once");
        assert(token(key) != current && db.hget(pinnedLocator, "empty") == "1"
            && db.hget(pinnedLocator, "key") == "" && db.hget(pinnedLocator, "refs") == "1",
            "Reuse must retain every pinned reference to explicit old empty proof");
        const lostToken = token(key);
        const lostLocator = locator(lostToken);
        auto accepted = event;
        db.del(lostLocator);
        assert(!append(), "An already accepted row must stay suppressed during surviving-list recovery");
        event.addTag("msgid", randomUUID().toString());
        event.text = "new traffic after surviving-list loss";
        assert(append() && !append(),
            "Expiring orphan with surviving rows must recover and accept new traffic exactly once");
        const liveToken = token(key);
        const liveLocator = locator(liveToken);
        assert(liveToken != lostToken && !db.exists(lostLocator),
            "Surviving-list recovery must not recreate the old purge's locator");
        const acceptedAgain = namespaced ? manager.appendIRCEvent(accepted, server)
            : manager.appendIRCEvent(accepted);
        assert(!acceptedAgain, "Surviving-list reconciliation must preserve already accepted dedup identities");
        retained = namespaced ? manager.getRecent(server, network, "#recover", 3)
            : manager.getRecent(network, "#recover", 3);
        assert(retained.length == 2 && retained[0]["x"].get!string == accepted.text
            && retained[1]["x"].get!string == event.text,
            "Surviving-list recovery must preserve every old row plus the new row");
        db.del(liveLocator);
        db.persist(metadata);
        event.addTag("msgid", randomUUID().toString());
        assert(rejected() && token(key) == liveToken,
            "Persistent orphan with surviving rows may have pins and must remain fail-closed");
        db.del(key);
        assert(rejected() && token(key) == liveToken,
            "Persistent empty orphan may have pending pins and must remain fail-closed");
        db.hset(liveLocator, "key", key ~ "-different");
        db.hset(liveLocator, "empty", "0"); db.hset(liveLocator, "refs", "0");
        db.expire(metadata, 60);
        assert(rejected() && db.hget(liveLocator, "key") == key ~ "-different",
            "A mismatched existing locator must never be reset, even with zero refs");
        db.hset(liveLocator, "key", key);
        foreach (invalidRefs; ["0.5", "1.0", "1e0", "-0", "129"]) {
            db.hset(liveLocator, "refs", invalidRefs);
            assert(rejected(), "Only canonical bounded HINCRBY-compatible pin counts may pass preflight");
        }
        db.hset(liveLocator, "refs", "0");
        assert(append() && !append(), "Failed lineage validation must leave the same row retryable");
        token(key);
    }
    const network = "buffer-order-" ~ randomUUID().toString();
    foreach (namespaced; [false, true]) {
        const server = namespaced ? "buffer-order" : "";
        const key = own("scrollback:" ~ (server.length ? server ~ ":" : "") ~ network ~ ":#order");
        void row(long timestamp, string id) {
            db.lpush(key, Json(["t": Json(timestamp), "c": Json("PRIVMSG"),
                "m": Json(id), "x": Json(id)]).toString());
        }
        row(400, "live-400"); row(500, "live-500-older");
        row(500, "live-500-cursor"); row(600, "live-600");
        // An all-old chunk above live traffic must not stop unread scanning.
        foreach (i; 0 .. 120) row(100 + i, "history-" ~ i.to!string);
        row(450, "history-450");
        db.lpush(key, `{"t":2000,"c":"353","x":"noise-after-live"}`);
        db.lpush(key, `{"t":"invalid","c":"PRIVMSG","x":"invalid-timestamp"}`);
        Json[] recent(long count, long before = 0, string beforeId = "") {
            return server.length
                ? manager.getRecent(server, network, "#order", count, before, 0, beforeId, "")
                : manager.getRecent(network, "#order", count, before, 0, beforeId, "");
        }
        auto latest = recent(3);
        assert(latest.length == 3 && latest[0]["m"].get!string == "live-500-older"
            && latest[1]["m"].get!string == "live-500-cursor"
            && latest[2]["m"].get!string == "live-600",
            "Recent count must select newest timestamps, not newest LPUSH arrivals");
        auto page = recent(3, 0, "live-500-cursor");
        assert(page.length == 3 && page[0]["m"].get!string == "live-400"
            && page[1]["m"].get!string == "history-450"
            && page[2]["m"].get!string == "live-500-older",
            "Msgid paging must respect chronology and same-timestamp cursor position");
        auto before = recent(2, 500);
        assert(before.length == 2 && before[0]["m"].get!string == "live-400"
            && before[1]["m"].get!string == "history-450",
            "Timestamp paging must select the newest matching chronological rows");
        auto unread = manager.getUnreadTail(server, network, "#order", 450, 3);
        assert(unread == latest, "Unread tail must see live rows beneath an older backfill chunk");
        assert(!recent(0).length && !manager.getUnreadTail(server, network, "#order", 0, 0).length,
            "Zero-count reads must not return an arbitrary row");
    }
    const renameNetwork = "buffer-rename-" ~ randomUUID().toString();
    const source = own("scrollback:buffer-recovery:" ~ renameNetwork ~ ":alice");
    const destination = own("scrollback:buffer-recovery:" ~ renameNetwork ~ ":bob");
    companion(source);
    const destinationMetadata = companion(destination);
    auto message = Json(["t": Json(100), "c": Json("PRIVMSG"), "x": Json("rename-retained")]);
    manager.appendMessage("buffer-recovery", renameNetwork, "alice", message);
    const original = token(source);
    const orphan = randomUUID().toString();
    locator(orphan);
    db.set(destinationMetadata, orphan); db.expire(destinationMetadata, 60);
    assert(manager.renameBuffer("buffer-recovery", renameNetwork, "alice", "bob")
        && token(destination) == original && !db.exists(source),
        "An expiring destination orphan must not block the original incarnation's rename");
    assert(manager.getRecent("buffer-recovery", renameNetwork, "bob", 1)[0]["x"].get!string
        == "rename-retained", "Orphan reconciliation must preserve the renamed history");
}

@("BufferManager.scanRowTimestamp is key-order independent and refuses what it cannot be sure of")
unittest {
    long ts;
    alias scan = BufferManager.scanRowTimestamp;
    assert(scan(cast(const(ubyte)[]) `{"t":42,"c":"PRIVMSG"}`, ts) && ts == 42);
    assert(scan(cast(const(ubyte)[]) `{"c":"PRIVMSG","n":"x","t":43}`, ts) && ts == 43);
    assert(scan(cast(const(ubyte)[]) `{"a":{"t":1},"t":44,"b":[{"t":2}]}`, ts) && ts == 44);
    assert(scan(cast(const(ubyte)[]) `{"a":{"t":1},"c":"PRIVMSG"}`, ts) == false, "a nested t is not the row's t");
    assert(scan(cast(const(ubyte)[]) `{"timestamp":45,"c":"PRIVMSG"}`, ts) && ts == 45);
    assert(scan(cast(const(ubyte)[]) `{"timestamp":45,"t":46}`, ts) && ts == 46, "t wins over timestamp");
    assert(scan(cast(const(ubyte)[]) `{"m":"say \"t\":99, \\ \"hi\"","t":47}`, ts) && ts == 47, "escaped quotes stay inside the string");
    assert(scan(cast(const(ubyte)[]) `{"m":"\"t\":99","c":"X"}`, ts) == false, "a t inside a string value is not a key");
    assert(scan(cast(const(ubyte)[]) `{ "t" : 48 , "c":"X" }`, ts) && ts == 48);
    assert(!scan(cast(const(ubyte)[]) `{"t":4.2,"c":"X"}`, ts));
    assert(!scan(cast(const(ubyte)[]) `{"t":-5}`, ts));
    assert(!scan(cast(const(ubyte)[]) `{"t":"7"}`, ts));
    assert(!scan(cast(const(ubyte)[]) `{"t":1,"t":2}`, ts), "a repeated key is ambiguous");
    assert(!scan(cast(const(ubyte)[]) `{"\u0074":1}`, ts), "an escaped key is ambiguous");
    assert(!scan(cast(const(ubyte)[]) `{"t":1,"c":"unterminated`, ts));
    assert(!scan(cast(const(ubyte)[]) `{"t":1`, ts));
    assert(!scan(cast(const(ubyte)[]) `[1,2]`, ts));
    assert(!scan(cast(const(ubyte)[]) ``, ts));
    assert(!scan(cast(const(ubyte)[]) `{"t":1234567890123456789012}`, ts));
}

@("BufferManager.selectHotRows matches parsing every row")
unittest {
    import std.random : Random, uniform;
    import std.format : format;

    static struct Ref {
        Json message;
        long timestamp;
        long index;
    }
    static bool newer(Ref a, Ref b) {
        return a.timestamp != b.timestamp ? a.timestamp > b.timestamp : a.index < b.index;
    }
    // The pre-change algorithm: parse and test every row.
    static Json[] reference(const(ubyte[])[] rows, bool delegate(Json) visible,
                            long count, long before, long after, long beforeIdx,
                            bool filterNoise, bool unreadOnly) {
        if (count <= 0) return [];
        const keep = cast(size_t) min(count, BufferManager.MAX_SCROLLBACK);
        Ref[] all;
        foreach (curIdx, raw; rows) {
            string r;
            try r = sanitizeUtf8(cast(string) raw.idup);
            catch (Exception) continue;
            try {
                auto msg = parseJson(r);
                if (msg.type != Json.Type.object) continue;
                if (!visible(msg)) continue;
                long timestamp;
                if (auto t = "t" in msg) timestamp = t.get!long;
                else if (auto t = "timestamp" in msg) timestamp = t.get!long;
                if (beforeIdx >= 0) {
                    if (before > 0) {
                        if (timestamp > before || (timestamp == before && cast(long) curIdx <= beforeIdx)) continue;
                    } else if (cast(long) curIdx <= beforeIdx) continue;
                } else if (before > 0 && timestamp >= before) continue;
                if ((after > 0 || unreadOnly) && timestamp <= after) continue;
                if (filterNoise && BufferManager.isScrollbackNoiseRow(msg)) continue;
                if (unreadOnly) {
                    auto command = "c" in msg;
                    if (command is null || command.type != Json.Type.string
                            || !BufferManager.UNREAD_COMMANDS.canFind(command.get!string)) continue;
                }
                all ~= Ref(msg, timestamp, cast(long) curIdx);
            } catch (Exception) {}
        }
        all.sort!((a, b) => newer(a, b));
        if (all.length > keep) all = all[0 .. keep];
        all.reverse();
        auto messages = new Json[all.length];
        foreach (i, row; all) messages[i] = row.message;
        return messages;
    }

    auto rng = Random(20260604);
    const(ubyte)[][] rows;
    string[] commands = ["PRIVMSG", "NOTICE", "JOIN", "TAGMSG", "INVITE", "PART"];
    foreach (i; 0 .. 400) {
        const ts = uniform(1, 150, rng);             // plenty of equal timestamps
        const cmd = commands[uniform(0, cast(int) commands.length, rng)];
        string[] fields = [
            `"i":"id%s"`.format(i),
            `"c":"%s"`.format(cmd),
            `"n":"nick%s"`.format(i % 7),
            `"m":"text \"t\":%s é"`.format(uniform(0, 1000, rng)),
            `"x":{"t":%s}`.format(uniform(1000, 2000, rng)),
        ];
        const shape = uniform(0, 12, rng);
        if (shape == 0) fields ~= `"timestamp":%s`.format(ts);          // timestamp only
        else if (shape == 1) fields ~= `"t":%s.5`.format(ts);           // unreadable, parse throws
        else if (shape == 2) { fields ~= `"t":%s`.format(ts); fields ~= `"timestamp":%s`.format(ts + 3); }
        else if (shape == 3) {}                                         // no timestamp at all -> 0
        else fields ~= `"t":%s`.format(ts);
        if (uniform(0, 9, rng) == 0) fields ~= `"hide":true`;
        // Shuffle key order.
        foreach_reverse (k; 1 .. fields.length) {
            const j = uniform(0, k + 1, rng);
            swap(fields[k], fields[j]);
        }
        auto row = cast(ubyte[]) ("{" ~ fields.join(",") ~ "}").dup;
        if (uniform(0, 15, rng) == 0) row ~= cast(ubyte[]) [0xE9];   // invalid UTF-8 / CP437-ish tail byte
        if (uniform(0, 40, rng) == 0) row = cast(ubyte[]) `not json`.dup;
        rows ~= row;
    }

    bool visible(Json m) { return ("hide" in m) is null; }

    struct Case { long before, after, beforeIdx; bool filterNoise, unreadOnly; }
    Case[] cases = [
        Case(0, 0, -1, false, false), Case(0, 0, -1, true, false),
        Case(100, 0, -1, true, false), Case(100, 0, 120, true, false),
        Case(0, 0, 150, true, false), Case(0, 60, -1, true, false),
        Case(0, 0, -1, true, true), Case(0, 40, -1, true, true),
        Case(149, 20, 30, true, false),
    ];
    foreach (count; [1L, 20L, 200L, 5000L]) {
        foreach (c; cases) {
            auto got = BufferManager.selectHotRows(rows, &visible, count, c.before, c.after, c.beforeIdx, c.filterNoise, c.unreadOnly);
            auto want = reference(rows, &visible, count, c.before, c.after, c.beforeIdx, c.filterNoise, c.unreadOnly);
            assert(got.length == want.length, "length mismatch count=%s case=%s: %s vs %s".format(count, c, got.length, want.length));
            foreach (i; 0 .. got.length)
                assert(got[i].toString() == want[i].toString(), "row %s differs count=%s case=%s".format(i, count, c));
        }
    }
}
