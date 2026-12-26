module ircfiber.irc.parser;

import std.array : join;
import std.string : indexOf, startsWith, split, toUpper;
import std.uuid : parseUUID;
import ircfiber.models.irc_event : IRCRawEvent;
import ircfiber.models.network : NetworkConfig;

/// Parse a single IRC protocol line into an IRCRawEvent.
///
/// The line format (RFC 2812 + IRCv3 message-tags):
///
///     [@tags] [:prefix] command [param1 param2 ...] [:trailing]
///
/// Examples:
///     @time=2024-01-01T00:00:00.000Z :Alice!alice@host PRIVMSG #chan :hello
///     PING :server
///     :server 001 Nick :Welcome to the IRC Network
///
/// The parser populates network, networkId, command, params, prefix,
/// nick, hostmask, tags, and (best-effort) channel/text fields. The
/// engine applies business logic on top (channel user lists, realname
/// caching, msgid correlation, etc.).
///
/// Parsed wire data is independent of the receiving session.

/// Extract the prefix symbols from an ISUPPORT PREFIX value.
///
/// ISUPPORT sends `PREFIX=(qaohv)~&@%+` where the part before `)` is the
/// mode letters and the part after `)` is the corresponding prefix symbols
/// displayed before nicknames. This function extracts the symbol portion.
///
/// Params:
///   prefixToken = raw PREFIX value (e.g. `(qaohv)~&@%+` or `(ov)@+`)
///
/// Returns:
///   The symbol string (e.g. `~&@%+` or `@+`), or empty string if the
///   input is not in the expected `(modechars)symbols` format.
public string parseIsupportPrefix(string prefixToken) {
    if (prefixToken.length == 0 || prefixToken[0] != '(') return "";
    auto close = prefixToken.indexOf(")");
    if (close < 0 || close + 1 >= prefixToken.length) return "";
    return prefixToken[close + 1 .. $];
}

/// Escapes a message-tag value for the wire (IRCv3 message-tags): `;`
/// becomes `\:`, space `\s`, backslash `\\`, CR `\r`, LF `\n`. Every
/// client tag the engine sends goes through here; `unescapeTagValue`
/// is its inverse and runs on every tag the parser reads.
public string escapeTagValue(string raw) {
    string outp;
    outp.reserve(raw.length);
    foreach (char c; raw) {
        switch (c) {
            case ';':  outp ~= "\\:"; break;
            case ' ':  outp ~= "\\s"; break;
            case '\\': outp ~= "\\\\"; break;
            case '\r': outp ~= "\\r"; break;
            case '\n': outp ~= "\\n"; break;
            default:   outp ~= c; break;
        }
    }
    return outp;
}

/// The inverse of `escapeTagValue`, as the specification asks of a
/// parser: a backslash before any other character yields that character
/// and a trailing lone backslash is dropped. Values without a backslash
/// (every tag the engine handled before reply/react values) come back
/// unchanged.
public string unescapeTagValue(string escaped) {
    if (escaped.indexOf('\\') < 0) return escaped;
    string outp;
    outp.reserve(escaped.length);
    for (size_t i = 0; i < escaped.length; ++i) {
        if (escaped[i] != '\\') {
            outp ~= escaped[i];
            continue;
        }
        if (++i >= escaped.length) break;
        switch (escaped[i]) {
            case ':': outp ~= ';'; break;
            case 's': outp ~= ' '; break;
            case 'r': outp ~= '\r'; break;
            case 'n': outp ~= '\n'; break;
            default:  outp ~= escaped[i]; break;
        }
    }
    return outp;
}

@("escapeTagValue and unescapeTagValue round-trip the message-tags table")
unittest {
    const raw = "a;b c\\d\r\n";
    const escaped = "a\\:b\\sc\\\\d\\r\\n";
    assert(escapeTagValue(raw) == escaped);
    assert(unescapeTagValue(escaped) == raw);
    assert(escapeTagValue("") == "");
    // Lenient parse: unknown escape yields the char, trailing lone
    // backslash is dropped, plain values are untouched.
    assert(unescapeTagValue("\\x\\") == "x");
    assert(unescapeTagValue("plain") == "plain");
}

@("parser unescapes every inbound tag value")
unittest {
    NetworkConfig cfg;
    cfg.id = parseUUID("00000000-0000-0000-0000-000000000001");
    cfg.name = "libera";
    auto ev = parseIRCLinePublic(
        "@+draft/reply=dc-1\\:2;msgid=abc :n!u@h TAGMSG #c", cfg);
    assert(ev.getTag("+draft/reply") == "dc-1;2");
    assert(ev.getTag("msgid") == "abc");
}

/// Longest unterminated server line the engine buffers. IRC lines are 512
/// bytes (8 KiB with tags, the parser's cap); this many bytes with no CRLF
/// is a broken or hostile server. Buffering it unbounded would grow the
/// shared engine process until it is OOM-killed with every user's session.
enum size_t MAX_UNTERMINATED_LINE_BYTES = 64 * 1024;

/// Throws when `partial` — the bytes after the last CRLF of the read
/// buffer — exceeds `MAX_UNTERMINATED_LINE_BYTES`; the caller's connection
/// loop treats it as a disconnect.
void enforceLineBound(const(char)[] partial) @safe pure {
    import std.conv : to;
    if (partial.length > MAX_UNTERMINATED_LINE_BYTES)
        throw new Exception("server sent " ~ partial.length.to!string
            ~ " bytes without a line ending");
}

/// Parses a raw IRC line into an `IRCRawEvent`.
public IRCRawEvent parseIRCLinePublic(string line, NetworkConfig config) {
    import std.algorithm : filter, min;
    import std.array : array;
    import std.conv : to;
    import std.uuid : randomUUID;
    import vibe.data.json : Json;
    import ircfiber.logging : logJsonMap;

    enum MAX_LINE_LEN = 8 * 1024;
    enum MAX_TAGS_LEN = 8191; // the leading '@' and trailing space included
    const wireLine = line;
    struct CachedLine { string line; IRCRawEvent event; }
    static CachedLine[256] cache;
    CachedLine* slot;
    // Only tagged lines can carry a msgid. Never retain over-limit input.
    if (line.length && line[0] == '@' && line.length <= MAX_LINE_LEN + MAX_TAGS_LEN) {
        slot = &cache[hashOf(line) % cache.length];
        if (slot.line == line) {
            auto event = slot.event;
            event.network = config.name;
            event.networkId = config.id.toString();
            event.id = randomUUID().toString();
            return event;
        }
    }

    IRCRawEvent event = IRCRawEvent(config.name, "");
    event.networkId = config.id.toString();

    // ── Defensive guards ─────────────────────────────────────────────
    // Goal: never throw on attacker-controlled input. Drop NUL bytes,
    // cap length to 8 KiB (16× the RFC 1459 limit) plus the tags, bail to
    // a safe empty event for empty/whitespace-only lines.

    // Strip NUL bytes — they confuse both downstream D code and any C
    // bridge that the frontend uses. `to!string` correctly encodes the
    // dchar[] as UTF-8 (a `cast(string)` reinterpret would treat each
    // dchar's 32-bit code unit as raw bytes, corrupting the data).
    if (line.indexOf('\0') >= 0) {
        slot = null;
        line = to!string(line.filter!(c => c != '\0').array);
    }

    // Cap input length. Protocol framing is 512 bytes incl. CRLF, plus
    // 8191 (client) / 4096 (server) extra while message-tags is
    // negotiated; over-limit input from a server is truncated here with
    // a warn (never a throw — hostile input must not kill the engine),
    // and over-long downstream client lines are closed with ERROR by the
    // bouncer listener (bnc/listener.d `frame`), which is the documented
    // over-limit policy on both layers. The 8 KiB headroom covers long
    // MOTDs and CAP LS bursts while bounding memory.
    //
    // Tags have a limit of their own and never use up the rest's: a server's
    // LINELEN (8192 on IRC Fiber's) is the line without them, so counting
    // them here would cut the end off every message that fills it.
    const tagsLen = line.startsWith("@") ? line.indexOf(' ') + 1 : 0;
    const limit = MAX_LINE_LEN + min(tagsLen, MAX_TAGS_LEN);
    if (line.length > limit) {
        slot = null;
        logJsonMap("warn", "protocol",
            "IRC line exceeded defensive cap — truncating",
            [
                "network": config.name,
                "networkId": config.id.toString(),
                "length": line.length.to!string,
                "event": "line_too_long"
            ]);
        line = line[0 .. limit];
    }

    if (line.length == 0) {
        // Empty line — return safe empty event.
        return event;
    }

    // ── Tags ─────────────────────────────────────────────────────────
    // @key=value;key2=value2 [...]
    if (line.startsWith("@")) {
        auto space = line.indexOf(" ");
        if (space > 0) {
            auto tagStr = line[1 .. space];
            line        = line[space + 1 .. $];
            auto tags = Json.emptyObject;
            foreach (tag; tagStr.split(";")) {
                if (tag.length == 0) continue;
                auto eq = tag.indexOf("=");
                if (eq > 0) {
                    tags[tag[0 .. eq]] = unescapeTagValue(tag[eq + 1 .. $]);
                } else {
                    // Valueless tag — record as present with empty value.
                    tags[tag] = "";
                }
            }
            event.tagsJson = tags.toString();
        } else {
            // Malformed tag block ("@" with no terminating space). Drop
            // the tag entirely and continue — better than throwing or
            // swallowing the entire line.
            line = line[1 .. $];
            if (line.length == 0) return event;
        }
    }

    // ── Prefix ───────────────────────────────────────────────────────
    // :nick!user@host  (or just :nick)
    if (line.startsWith(":")) {
        auto space = line.indexOf(" ");
        if (space > 0) {
            event.prefix = line[1 .. space];
            line         = line[space + 1 .. $];
            auto excl    = event.prefix.indexOf("!");
            if (excl > 0) {
                event.nick     = event.prefix[0 .. excl];
                event.hostmask = event.prefix[excl + 1 .. $];
            } else {
                // No user/host in prefix — the whole prefix is the nick.
                event.nick = event.prefix;
            }
        } else {
            // Malformed prefix (just ":" with no command after). Drop
            // it and continue; the subsequent "parts" pass will see an
            // empty line and return event with empty command.
            line = line[1 .. $];
        }
    }

    // ── Trailing parameter ───────────────────────────────────────────
    string trailing;
    auto colon = line.indexOf(" :");
    if (colon >= 0) {
        event.hasTrailingParam = true;
        trailing = line[colon + 2 .. $];
        line     = line[0 .. colon];
    }

    auto parts = line.split(" ");
    string[] params;
    if (parts.length > 0) {
        // Verbs are case-insensitive (RFC 2812 §2.3.1): fold post-parse
        // so every `switch (event.command)` sees one spelling. The scan
        // avoids an allocation for the common all-upper verb; numerics
        // never contain lowercase and pass through untouched.
        string verb = parts[0];
        foreach (c; verb)
            if (c >= 'a' && c <= 'z') { verb = verb.toUpper(); break; }
        event.command = verb;
        if (parts.length > 1) {
            // Runs of spaces are one separator on the wire, never empty
            // middle params.
            params.reserve(parts.length - 1 + event.hasTrailingParam);
            foreach (p; parts[1 .. $]) if (p.length) params ~= p;
        }
    }

    if (event.hasTrailingParam) {
        params ~= trailing;
        event.text = trailing;
    }
    if (params.length) event.setParams(params);

    // Display only ISUPPORT tokens: the recipient and any wire trailing
    // parameter are not tokens, regardless of the trailer's contents.
    // 105 shares the grammar for display but is never applied (it
    // describes another server; see the 105 case in processEvent).
    if (event.command == "005" || event.command == "105") {
        auto end = params.length;
        if (event.hasTrailingParam && end > 0) --end;
        event.text = end > 1 ? params[1 .. end].join(" ") : "";
    }

    // ── Channel derivation ───────────────────────────────────────────
    if (params.length > 0 && params[0].startsWith("#")) {
        event.channel = params[0];
    }
    if (event.command == "353" && params.length >= 3 && params[2].startsWith("#")) {
        event.channel = params[2];
    }
    if (event.command == "332" && params.length >= 2 && params[1].startsWith("#")) {
        event.channel = params[1];
    }
    if (event.command == "366" && params.length >= 2 && params[1].startsWith("#")) {
        event.channel = params[1];
    }
    // PRIVMSG/NOTICE to non-channel (DM) — channel is resolved
    // session-aware in connection.d:processLine (counterparty logic).
    // Do NOT set event.channel = nick here; that legacy assignment
    // broke outgoing echo with echo-message (see AGENTS.md DM invariant).
    // JOIN error numerics (471, 473, etc.) carry the target channel as
    // a non-leading parameter. The trailing parameter is free text and is
    // never a channel once there is anything before it: a MOTD or NOTICE
    // line that happens to start with '#' (ASCII art, "#help: ...") was
    // being routed to a phantom channel buffer and vanished from _server.
    if (event.channel.length == 0) {
        auto candidates = params.length > 1 ? params[0 .. $ - 1] : params;
        foreach (p; candidates) {
            if (p.length > 0 && p[0] == '#') { event.channel = p; break; }
        }
    }

    if (slot !is null && event.sharedLine()) *slot = CachedLine(wireLine, event);
    return event;
}

/// Try to extract a countdown value from an RPL_TRYAGAIN (263) event.
/// Returns `defaultMs` when the command is 263 but no explicit countdown
/// can be parsed. Returns 0 if the command is not 263 at all.
///
/// RPL_TRYAGAIN format (non-standard): some IRCds include a countdown in
/// seconds as the third param, others embed it in the message text as
/// "try again in N seconds".
public int extractTempUnavailableCountdown(const ref IRCRawEvent event, int defaultMs = 30_000) {
    if (event.command != "263") return 0;
    auto params = event.getParams();
    // Some IRCds send countdown as seconds in params[2]
    if (params.length >= 3) {
        import std.conv : to;
        string candidate = params[2];
        // Ensure it looks numeric before trying to parse
        if (candidate.length > 0 && candidate[0] >= '0' && candidate[0] <= '9') {
            try return candidate.to!int * 1000;
            catch (Exception) {}
        }
    }
    // Try to extract from message text
    if (event.text.length > 0) {
        import std.regex : regex, matchFirst;
        auto m = matchFirst(event.text, regex(`(\d+)\s*seconds?`, "i"));
        if (m) {
            import std.conv : to;
            try return m[1].to!int * 1000;
            catch (Exception) {}
        }
    }
    return defaultMs;
}

/// One RPL_LIST (322) row: `:srv 322 <nick> <channel> <users> :[+modes] <topic>`.
public struct ChannelListRow {
    string name;
    long users;
    string topic;
    string modes;
}

/// Parses a 322 event. Returns false when command != "322", params < 3, or
/// the user count is not numeric. Strips a leading `[+…]` modes block from
/// the trailing into `modes` (bracket content, e.g. "+nt"); `topic` is the
/// remainder trimmed. Missing trailing → topic "".
public bool parseChannelListRow(const ref IRCRawEvent event, out ChannelListRow row) {
    import std.conv : to;
    import std.string : strip;
    if (event.command != "322") return false;
    auto params = event.getParams();
    if (params.length < 3) return false;
    row.name = params[1];
    try row.users = params[2].to!long;
    catch (Exception) return false;
    string trailing = params.length > 3 ? params[3] : "";
    if (trailing.startsWith("[+")) {
        auto close = trailing.indexOf(']');
        if (close > 0) {
            row.modes = trailing[1 .. close];
            row.topic = trailing[close + 1 .. $].strip();
            return true;
        }
    }
    row.topic = trailing.strip();
    return true;
}

/// IRCv3 `BATCH` reference forms (https://ircv3.net/specs/extensions/batch).
///
///   open : `BATCH +<ref> <type> [<args>…]`   — two or more parameters
///   close: `BATCH -<ref>`                    — exactly ONE parameter
///
/// The close is a single parameter and servers are free to send it as a
/// trailing: InspIRCd 4 ends its `chanhistory` (+H) replay with
/// `:irc.example.org BATCH :-1`, which parses to `params == ["-1"]`. Any
/// `params.length >= 2` guard therefore never sees the close, so the batch
/// stays open forever and every later live event keeps the
/// `batch=chathistory` tag — the client then treats live traffic as
/// history replay (prepend path, no notifications, no unread counts).
public bool parseBatchOpen(const string[] params, out string batchRef,
                           out string batchType, out string batchTarget) {
    batchRef = "";
    batchType = "";
    batchTarget = "";
    if (params.length < 2) return false;
    auto tok = params[0];
    if (tok.length < 2 || tok[0] != '+') return false;
    batchRef = tok[1 .. $];
    batchType = params[1];
    batchTarget = params.length >= 3 ? params[2] : "";
    return true;
}

/// Parses the `BATCH -<ref>` close form. See `parseBatchOpen`.
public bool parseBatchClose(const string[] params, out string batchRef) {
    batchRef = "";
    if (params.length == 0) return false;
    auto tok = params[0];
    if (tok.length < 2 || tok[0] != '-') return false;
    batchRef = tok[1 .. $];
    return true;
}

/// Convenience: same as `parseIRCLinePublic` but takes the network
/// name and ID as separate arguments (avoids constructing a full
/// NetworkConfig when the caller already has these primitives).
public IRCRawEvent parseIRCLineNamed(string line, string networkName, string networkId) {
    import std.uuid : UUID;
    import ircfiber.models.network : NetworkConfig;
    NetworkConfig cfg;
    cfg.name = networkName;
    try cfg.id = parseUUID(networkId);
    catch (Exception) {}
    return parseIRCLinePublic(line, cfg);
}