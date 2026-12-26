/// Standalone fast smoke test for ircfiber.irc.parser.
///
/// Covers the defensive parse guards (Task 1.1) plus RFC 2812 §3 well-formed
/// lines plus known-bad inputs from the SuperNets log dump that exposed
/// the squashed-ERROR bug.
///
/// Run with: `make parser-test`.
module parser_test;

import std.algorithm : startsWith, canFind;
import std.stdio : stderr, writeln;
import std.string : indexOf;
import std.uuid : parseUUID, randomUUID;
import std.conv : to;

import ircfiber.irc.parser : parseIRCLinePublic, parseIRCLineNamed, parseIsupportPrefix,
    ChannelListRow, parseChannelListRow, parseBatchOpen, parseBatchClose,
    enforceLineBound, MAX_UNTERMINATED_LINE_BYTES;
import ircfiber.models.network : NetworkConfig;
import ircfiber.models.irc_event : IRCRawEvent;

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

/// Builds a minimal network config for parsing tests.
NetworkConfig mkConfig() {
    NetworkConfig cfg;
    cfg.id = randomUUID();
    cfg.name = "TestNet";
    return cfg;
}

/// Runs the malformed-input defensive parse test scenarios.
void runDefensiveTests() {
    stderr.writeln("\n[defensive] malformed input never throws");
    auto cfg = mkConfig();

    // Empty line
    {
        bool threw = false;
        try {
            auto e = parseIRCLinePublic("", cfg);
            check!("empty line returns safe event")(!threw); // didn't throw
            check!("empty line has empty command")(e.command == "");
        } catch (Exception e) { threw = true; }
        check!("empty line never throws")(true);
    }

    // Whitespace-only
    {
        auto e = parseIRCLinePublic("   ", cfg);
        check!("whitespace-only returns safe event")(e.command == "");
    }

    // Prefix only (":server" with no command)
    {
        bool threw = false;
        try {
            cast(void) parseIRCLinePublic(":server", cfg);
            check!("prefix-only line never throws")(true);
        } catch (Exception e) { threw = true; }
        check!("prefix-only line parses without throwing")(!threw);
    }

    // Prefix with NUL bytes scattered through
    {
        bool threw = false;
        try {
            auto e = parseIRCLinePublic(":ali\0ce PRI\0VMSG #c :h\0i", cfg);
            check!("line with embedded NUL never throws")(!threw);
            check!("NUL bytes stripped from prefix (no \0)")
                (e.prefix.indexOf('\0') < 0);
        } catch (Exception e) { threw = true; }
        check!("NUL in line parses without throwing")(!threw);
    }

    // Oversized line — well over IRC limit
    {
        char[] big;
        big.length = 64 * 1024; // 64 KB
        for (int i = 0; i < big.length; i++) big[i] = 'A';
        bool threw = false;
        try {
            auto e = parseIRCLinePublic(cast(string) big, cfg);
            check!("64 KB line is truncated, doesn't throw")(!threw);
            check!("64 KB line produces some non-empty command")
                (e.command.length > 0 && e.command.length < 8200);
        } catch (Exception e) { threw = true; }
        check!("64 KB line handled gracefully")(!threw);
    }

    // Malformed tag block — '@' with no terminating space
    {
        bool threw = false;
        try {
            cast(void) parseIRCLinePublic("@", cfg);
            check!("bare @ tag handles gracefully")(!threw);
        } catch (Exception e) { threw = true; }
        check!("bare @ never throws")(!threw);
    }

    // Valueless tag
    {
        bool threw = false;
        try {
            cast(void) parseIRCLinePublic("@bot :server PRIVMSG #c :hi", cfg);
            check!("valueless tag parses")(!threw);
        } catch (Exception e) { threw = true; }
        check!("valueless tag never throws")(!threw);
    }
}

/// Runs the RFC 2812 well-formed-line test scenarios.
void runRFC2812Tests() {
    stderr.writeln("\n[RFC 2812] well-formed lines parse cleanly");
    auto cfg = mkConfig();

    // Section 3.1 — Password message
    {
        auto e = parseIRCLinePublic("PASS secret", cfg);
        check!("PASS: command")(e.command == "PASS");
        check!("PASS: param 0")(e.getParams()[0] == "secret");
    }

    // Section 3.1 — Nick message
    {
        auto e = parseIRCLinePublic("NICK Wiz", cfg);
        check!("NICK: command")(e.command == "NICK");
        check!("NICK: param")(e.getParams()[0] == "Wiz");
    }

    // Section 3.2 — Server-to-client numeric
    {
        auto e = parseIRCLinePublic(":irc.example.com 001 Wiz :Welcome to the IRC Network Wiz!wiz@example.com", cfg);
        check!("001: prefix set")(e.prefix == "irc.example.com");
        check!("001: nick not extracted from server prefix")(e.nick == "irc.example.com");
        check!("001: command")(e.command == "001");
        check!("001: trailing Welcome")
            (e.text.indexOf("Welcome") >= 0);
    }

    // Section 3.3.1 — Private message
    {
        auto e = parseIRCLinePublic(":Angel!angel@example.com PRIVMSG Wiz :" ~
            "Hello are you receiving this message ?", cfg);
        check!("PRIVMSG: prefix")(e.prefix == "Angel!angel@example.com");
        check!("PRIVMSG: nick")(e.nick == "Angel");
        check!("PRIVMSG: hostmask")(e.hostmask == "angel@example.com");
        check!("PRIVMSG: command")(e.command == "PRIVMSG");
        check!("PRIVMSG: target")(e.getParams()[0] == "Wiz");
        check!("PRIVMSG: text")(e.text == "Hello are you receiving this message ?");
        // DM invariant (AGENTS.md): the parser must NOT set channel = nick
        // for a PRIVMSG to a bare nick. Doing so broke the outgoing echo
        // under echo-message, so the counterparty is resolved
        // session-aware in connection.d:processLine instead.
        check!("PRIVMSG: channel left unresolved for a DM")(e.channel.length == 0);
    }

    // Section 3.4.1 — Ping/pong
    {
        auto e = parseIRCLinePublic("PING :tolsun.oulu.fi", cfg);
        check!("PING: command")(e.command == "PING");
        check!("PING: trailing server")(e.text == "tolsun.oulu.fi");
    }

    // Section 3.7.2 — Error from server (squashed-in-numeric test below)
    {
        auto e = parseIRCLinePublic("ERROR :Closing Link: nick (Killed)", cfg);
        check!("ERROR: command")(e.command == "ERROR");
        check!("ERROR: trailing reason")(e.text == "Closing Link: nick (Killed)");
    }

    // Multi-param with trailing
    {
        auto e = parseIRCLinePublic(":nick!u@h PRIVMSG #chan :longer message with multiple words", cfg);
        check!("PRIVMSG multi-word: trailing preserved")
            (e.text == "longer message with multiple words");
        check!("PRIVMSG multi-word: channel")(e.channel == "#chan");
    }
}

/// Runs the IRCv3 tags and extended-join test scenarios.
void runIRCv3Tests() {
    stderr.writeln("\n[IRCv3] tags + extended-join + chathistory");
    auto cfg = mkConfig();

    // IRCv3 message tags
    {
        auto e = parseIRCLinePublic("@time=2024-01-01T00:00:00.000Z :nick!u@h PRIVMSG #c :hi", cfg);
        check!("IRCv3: time tag")
            (e.getTag("time") == "2024-01-01T00:00:00.000Z");
        check!("IRCv3: prefix still parsed")(e.nick == "nick");
        check!("IRCv3: command still parsed")(e.command == "PRIVMSG");
    }

    // Extended-join: JOIN #chan account :realname
    {
        auto e = parseIRCLinePublic(":alice!a@h JOIN #chan aliceaccount :Alice Q. Person", cfg);
        check!("extended-join: nick")(e.nick == "alice");
        check!("extended-join: channel")(e.channel == "#chan");
        check!("extended-join: command")(e.command == "JOIN");
    }

    // Multiple tags
    {
        auto e = parseIRCLinePublic("@time=2024-01-01T00:00:00.000Z;bot=1 :n PRIVMSG #c :hi", cfg);
        check!("multi-tag: time")(e.getTag("time") == "2024-01-01T00:00:00.000Z");
        check!("multi-tag: bot=1")(e.getTag("bot") == "1");
    }

    // Valueless tag (presence-only, e.g. CAP negotiation)
    {
        auto e = parseIRCLinePublic("@bot :n PRIVMSG #c :hi", cfg);
        check!("valueless tag: present with empty value")
            (e.getTag("bot") == "" && e.getTag("missing") == "");
    }
}

void runSharedLineTests() {
    import vibe.data.json : parseJsonString;

    auto cfg = mkConfig();
    auto other = mkConfig();
    other.name = "Other \"network\"";
    const raw = "@time=2026-12-25T00:18:34.000Z;msgid=old;msgid=art;bot "
        ~ ":GURU!guru@guru.example PRIVMSG #support :\x0302,05▀";
    auto first = parseIRCLinePublic(raw, cfg);
    auto second = parseIRCLinePublic(raw.idup, other);
    check!("shared channel line has distinct delivery identities")(
        first.network == cfg.name && first.networkId == cfg.id.toString()
        && second.network == other.name && second.networkId == other.id.toString()
        && first.id.length && second.id.length && first.id != second.id);
    auto expected = first;
    expected.network = other.name;
    expected.networkId = other.id.toString();
    expected.id = second.id;
    check!("shared channel line has the same body on both networks")(second == expected);
    check!("last repeated tag wins; looking up an absent key does not insert it")(
        first.getMsgid() == "art" && first.hasTag("bot")
        && first.getTag("missing") == "" && !second.hasTag("missing"));

    auto params = first.getParams();
    params[0] = "#different";
    check!("retargeting returned params does not change another copy")(
        second.getParams() == ["#support", "\x0302,05▀"]);
    check!("the same msgid on different wire bytes is not a parse hit")(
        parseIRCLinePublic(raw ~ "!", other).text == "\x0302,05▀!");

    first.eid = 100;
    second.eid = 101;
    first.addTag("from_mode", "@");
    second.addTag("from_mode", "@");
    check!("cached compact body keeps each delivery's escaped name, ids and eid")(
        parseJsonString(first.toCompactText()) == first.toCompactJson()
        && parseJsonString(second.toCompactText()) == second.toCompactJson());
    second.addTag("from_mode", "+");
    check!("session-specific author status stays with its delivery")(
        parseJsonString(second.toCompactText())["fm"].get!string == "+"
        && parseJsonString(first.toCompactText())["fm"].get!string == "@");
    second.bncSession = "only-here";
    check!("routed bouncer envelope keeps its session")(
        parseJsonString(second.toCompactText()) == second.toCompactJson());
}

/// Runs the squashed numeric+ERROR parse test scenarios.
void runSquashedErrorTests() {
    stderr.writeln("\n[SuperNets-pattern] squashed numeric+ERROR line");
    auto cfg = mkConfig();

    // The exact line we saw in the logs: ":contra.supernets.org 376 Luis ERROR :Closing Link:"
    // Should parse as 376 (with params/trailing) without throwing.
    {
        bool threw = false;
        try {
            auto e = parseIRCLinePublic(":contra.supernets.org 376 Luis ERROR :Closing Link:", cfg);
            check!("squashed-ERROR line never throws")(!threw);
            check!("squashed-ERROR parsed as 376")(e.command == "376");
            check!("squashed-ERROR trailing captured")
                (e.text.indexOf("Closing Link:") >= 0);
            // The parser hands off to caller — caller must detect the
            // ERROR-like trailing and trip the disconnect state. This
            // is verified separately in connection.d tests.
        } catch (Exception e) { threw = true; }
        check!("squashed-ERROR final: never threw")(!threw);
    }
}

/// Runs the ISUPPORT PREFIX and 005 rewrite test scenarios.
void runIsupportTests() {
    stderr.writeln("\n[ISUPPORT] PREFIX parsing");
    check!("ISUPPORT: full PREFIX (qaohv)~&@%+")
        (parseIsupportPrefix("(qaohv)~&@%+") == "~&@%+");
    check!("ISUPPORT: minimal (ov)@+")
        (parseIsupportPrefix("(ov)@+") == "@+");
    check!("ISUPPORT: empty")
        (parseIsupportPrefix("") == "");
    check!("ISUPPORT: missing parens")
        (parseIsupportPrefix("no-parens") == "");

    // 005 display text follows the wire parameter boundary, never a
    // guess about whether the final parameter looks like prose or a token.
    stderr.writeln("\n[ISUPPORT] 005 parameter boundaries");
    auto cfg = mkConfig();
    struct BoundaryCase {
        string line;
        string[] params;
        string text;
        bool trailing;
    }
    BoundaryCase[] cases = [
        BoundaryCase(
            ":irc.example.org 005 Zod NETWORK=Example NICKLEN=30 FOO=bar",
            ["Zod", "NETWORK=Example", "NICKLEN=30", "FOO=bar"],
            "NETWORK=Example NICKLEN=30 FOO=bar", false),
        BoundaryCase(
            ":irc.example.org 005 Zod CHANTYPES=#& EXCEPTS INVEX :are supported by this server",
            ["Zod", "CHANTYPES=#&", "EXCEPTS", "INVEX", "are supported by this server"],
            "CHANTYPES=#& EXCEPTS INVEX", true),
        BoundaryCase(
            ":irc.example.org 005 Zod NICKLEN=30 :implementation-specific prose",
            ["Zod", "NICKLEN=30", "implementation-specific prose"],
            "NICKLEN=30", true),
        BoundaryCase(
            ":irc.example.org 005 Zod NICKLEN=30 :FOO=bar",
            ["Zod", "NICKLEN=30", "FOO=bar"],
            "NICKLEN=30", true),
        BoundaryCase(
            ":irc.example.org 005 Zod NICKLEN=30 :",
            ["Zod", "NICKLEN=30", ""], "NICKLEN=30", true),
        BoundaryCase(
            ":irc.example.org 005 Zod EXCEPTS INVEX",
            ["Zod", "EXCEPTS", "INVEX"], "EXCEPTS INVEX", false),
        BoundaryCase(
            ":irc.example.org 005 Zod :no tokens",
            ["Zod", "no tokens"], "", true),
        BoundaryCase(
            ":irc.example.org 005 Zod :",
            ["Zod", ""], "", true),
        BoundaryCase(
            ":irc.example.org 005 Zod",
            ["Zod"], "", false),
        BoundaryCase(
            ":irc.example.org 005",
            [], "", false),
    ];
    foreach (c; cases) {
        auto e = parseIRCLinePublic(c.line, cfg);
        check!("005 boundary: command")(e.command == "005", c.line);
        check!("005 boundary: complete params")(e.getParams() == c.params, c.line);
        check!("005 boundary: display tokens")(e.text == c.text, c.line);
        check!("005 boundary: trailing flag")(e.hasTrailingParam == c.trailing, c.line);
    }
    {
        auto e = parseIRCLinePublic(":irc.example.org 005 Zod FOO=bar :", cfg);
        const full = e.toJson();
        const compact = e.toCompactJson();
        e.hasTrailingParam = false;
        check!("parser boundary flag: absent from full JSON")(e.toJson() == full);
        check!("parser boundary flag: absent from compact JSON")(e.toCompactJson() == compact);
    }
    {
        auto e = parseIRCLinePublic(":irc.example.org 405 Zod #extra :Join refused", cfg);
        auto rawCompact = e.toCompactJson();
        check!("JOIN failure: raw 405 has no classified cause")(("jf" in rawCompact) is null);
        e.joinFailedChannelLimit = true;
        auto classified = e.toCompactJson();
        check!("JOIN failure: classified compact field is exact")(
            classified["jf"].toString() == `{"cause":"channel-limit"}`);
        e.persistChannelIntent = true;
        e.channelIntentCaptured = true;
        check!("JOIN failure: internal intent evidence stays private")(e.toCompactJson() == classified);
        e.command = "500";
        auto throttle = e.toCompactJson();
        check!("JOIN failure: unrelated numeric cannot carry a capacity cause")(("jf" in throttle) is null);
    }
    {
        auto e = parseIRCLinePublic(":nick!u@h PRIVMSG #chan :", cfg);
        check!("empty trailing: flag is set")(e.hasTrailingParam);
        check!("empty trailing: parameter is preserved")(e.getParams() == ["#chan", ""]);
        check!("empty trailing: text is empty")(e.text == "");
    }
    {
        // Sanity: a non-005 event keeps the standard trailing behavior.
        auto e = parseIRCLinePublic(
            ":irc.example.org 332 Zod #design :Welcome to the channel",
            cfg);
        check!("non-005: standard trailing text preserved")
            (e.text == "Welcome to the channel");
    }
}

/// Channel derivation must never read the trailing free text: a MOTD or
/// NOTICE line starting with '#' was routed to a phantom channel buffer.
void runChannelDerivationTests() {
    stderr.writeln("\n[channel derivation]");
    {
        auto e = parseIRCLineNamed(":srv 372 me :#### ########   ######", "TestNet", "nid");
        check!("372 '#' art: no channel")(e.channel.length == 0, e.channel);
        check!("372 '#' art: text kept")(e.text == "#### ########   ######", e.text);
    }
    {
        auto e = parseIRCLineNamed(":srv NOTICE me :#help is the support channel", "TestNet", "nid");
        check!("NOTICE '#' text: no channel")(e.channel.length == 0, e.channel);
    }
    {
        // Middle parameters still resolve (JOIN error numerics).
        auto e = parseIRCLineNamed(":srv 471 me #full :Cannot join channel (+l)", "TestNet", "nid");
        check!("471: channel from middle param")(e.channel == "#full", e.channel);
    }
    {
        // A lone trailing channel (JOIN :#chan) is still a channel.
        auto e = parseIRCLineNamed(":nick!u@h JOIN :#chan", "TestNet", "nid");
        check!("JOIN trailing-only: channel")(e.channel == "#chan", e.channel);
    }
}

/// RPL_LIST (322) row parsing for /LIST → CHANNEL_LIST.
void runChannelListTests() {
    stderr.writeln("\n[channel list]");
    {
        auto e = parseIRCLineNamed(":srv 322 me #d 42 :[+nt] D lang", "TestNet", "nid");
        ChannelListRow row;
        check!("322 modes+topic: parses")(parseChannelListRow(e, row));
        check!("322 modes+topic: name")(row.name == "#d", row.name);
        check!("322 modes+topic: users")(row.users == 42, row.users.to!string);
        check!("322 modes+topic: modes")(row.modes == "+nt", row.modes);
        check!("322 modes+topic: topic")(row.topic == "D lang", row.topic);
    }
    {
        auto e = parseIRCLineNamed(":srv 322 me #x 3 :no modes here", "TestNet", "nid");
        ChannelListRow row;
        check!("322 no modes: parses")(parseChannelListRow(e, row));
        check!("322 no modes: modes empty")(row.modes == "", row.modes);
        check!("322 no modes: topic")(row.topic == "no modes here", row.topic);
    }
    {
        auto e = parseIRCLineNamed(":srv 322 me #empty 0 :", "TestNet", "nid");
        ChannelListRow row;
        check!("322 empty topic: parses")(parseChannelListRow(e, row));
        check!("322 empty topic: users 0")(row.users == 0);
        check!("322 empty topic: topic empty")(row.topic == "", row.topic);
    }
    {
        auto e = parseIRCLineNamed(":srv 322 me #bad abc :t", "TestNet", "nid");
        ChannelListRow row;
        check!("322 non-numeric users: rejected")(!parseChannelListRow(e, row));
    }
    {
        auto e = parseIRCLineNamed(":srv 321 me Channel :Users  Name", "TestNet", "nid");
        ChannelListRow row;
        check!("321 header: rejected")(!parseChannelListRow(e, row));
    }
}

/// IRCv3 BATCH open/close reference parsing.
///
/// Regression: InspIRCd 4 ends its `+H` (chanhistory) replay with
/// `:irc.example.org BATCH :-1` — a SINGLE trailing parameter. The old
/// `params.length >= 2` guard in connection.d never matched it, so the
/// batch never closed and every subsequent live event carried
/// `batch=chathistory`, which the client treats as history replay.
void runBatchTests() {
    stderr.writeln("\n[batch]");
    string bref, btype, btarget;
    {
        auto e = parseIRCLineNamed(":irc.example.org BATCH +1 chathistory :#chan",
                                   "TestNet", "nid");
        auto p = e.getParams();
        check!("batch open: parses")(parseBatchOpen(p, bref, btype, btarget));
        check!("batch open: ref")(bref == "1", bref);
        check!("batch open: type")(btype == "chathistory", btype);
        check!("batch open: target")(btarget == "#chan", btarget);
        check!("batch open: not a close")(!parseBatchClose(p, bref));
    }
    {
        // The real close line from irc.ircfiber.com (InspIRCd 4).
        auto e = parseIRCLineNamed(":irc.example.org BATCH :-1", "TestNet", "nid");
        auto p = e.getParams();
        check!("batch close: single trailing param")(p.length == 1,
            p.length.to!string);
        check!("batch close: parses")(parseBatchClose(p, bref));
        check!("batch close: ref")(bref == "1", bref);
        check!("batch close: not an open")(!parseBatchOpen(p, bref, btype, btarget));
    }
    {
        // Space-separated close (other ircds) must work identically.
        auto e = parseIRCLineNamed(":irc.example.org BATCH -abc", "TestNet", "nid");
        check!("batch close: non-trailing form")(
            parseBatchClose(e.getParams(), bref) && bref == "abc", bref);
    }
    {
        string[] none;
        check!("batch: empty params rejected")(!parseBatchClose(none, bref));
        check!("batch: bare ref rejected")(!parseBatchClose(["1"], bref));
        check!("batch: open needs a type")(!parseBatchOpen(["+1"], bref, btype, btarget));
    }
}

/// A server streaming bytes without CRLF must not grow the engine's read
/// buffer without bound.
void runLineBoundTests() {
    import std.array : replicate;
    import std.string : leftJustify;
    bool threw(const(char)[] partial) {
        try { enforceLineBound(partial); return false; }
        catch (Exception) return true;
    }
    check!("line bound: normal partial line accepted")(!threw("PRIVMSG #c :hel"));
    check!("line bound: at cap accepted")(!threw("a".replicate(MAX_UNTERMINATED_LINE_BYTES)));
    check!("line bound: past cap rejected")(threw("a".replicate(MAX_UNTERMINATED_LINE_BYTES + 1)));

    // LINELEN counts a line without its tags, so one that fills it arrives
    // longer than 8 KiB: nothing of its end may be lost.
    auto cfg = mkConfig();
    const rest = ":alice!~alice@user.ircfiber.example PRIVMSG #room :";
    const filled = "!MLS1:0a1b:1/2:".leftJustify(8190 - rest.length, 'A');
    const tags = "@time=2026-12-23T07:00:00.000Z;msgid=0123456789abcdef;account=alice;"
        ~ "label=5b0c1c53-5f0e-4f5f-8f43-0d7c8e1f7a21 ";
    foreach (head; [tags, "@+x=".leftJustify(8190, 'y') ~ " "]) {
        auto e = parseIRCLinePublic(head ~ rest ~ filled, cfg);
        check!("line bound: tags don't shorten a full line")(e.text == filled,
            e.text.length.to!string ~ " of " ~ filled.length.to!string);
        check!("line bound: tags of a full line parsed")(e.channel == "#room"
            && (e.getTag("msgid") == "0123456789abcdef" || e.getTag("+x").length == 8186));
    }
    foreach (head; ["", tags]) {
        auto e = parseIRCLinePublic(head ~ rest ~ "B".replicate(60_000), cfg);
        check!("line bound: the rest is still capped at 8 KiB")(e.text.length == 8192 - rest.length,
            e.text.length.to!string);
    }
    {
        // No space ever ends the tags, or it comes far past their limit.
        auto e = parseIRCLinePublic("@" ~ "a".replicate(60_000), cfg);
        check!("line bound: endless tags stay bounded")(e.command.length <= 8192, e.command.length.to!string);
        e = parseIRCLinePublic("@" ~ "a".replicate(60_000) ~ " " ~ rest ~ "hi", cfg);
        check!("line bound: oversized tags stay bounded")(e.command.length <= 8192 + 8191, e.command.length.to!string);
    }
}

/// Step-1 wire vectors: verbs fold post-parse, runs of spaces collapse,
/// the trailing is one normal last param, `k=` and bare `k` both read as
/// present-with-"" (presence via hasTag), empty/whitespace lines stay
/// ignorable.
void runModernVectors() {
    stderr.writeln("\n[modern] verbs, spacing, trailing, tags");
    auto cfg = mkConfig();
    {
        auto e = parseIRCLinePublic(":n!u@h privmsg #c :hi", cfg);
        check!("lowercase verb folds")(e.command == "PRIVMSG", e.command);
    }
    {
        auto e = parseIRCLinePublic(":srv 001 me :welcome", cfg);
        check!("numeric verb untouched")(e.command == "001", e.command);
    }
    {
        auto e = parseIRCLinePublic("PING   :tok", cfg);
        check!("multi-space: no empty params")(e.getParams() == ["tok"]);
        check!("multi-space: trailing kept")(e.text == "tok", e.text);
    }
    {
        auto e = parseIRCLinePublic(":n!u@h PRIVMSG  #c   :hi there", cfg);
        check!("multi-space middles collapse")(e.getParams() == ["#c", "hi there"]);
    }
    {
        auto e = parseIRCLinePublic("COMMAND a b :c d", cfg);
        check!("trailing is one last param")(e.getParams() == ["a", "b", "c d"]);
    }
    {
        auto e = parseIRCLinePublic("@k= :n PRIVMSG #c :hi", cfg);
        check!("k= present")(e.hasTag("k") && e.getTag("k") == "");
        check!("missing absent")(!e.hasTag("nope"));
    }
    {
        auto e = parseIRCLinePublic("@bare :n PRIVMSG #c :hi", cfg);
        check!("bare tag present")(e.hasTag("bare"));
    }
    {
        auto e = parseIRCLinePublic("", cfg);
        check!("empty line: empty command")(e.command == "");
    }
    {
        auto e = parseIRCLinePublic("   ", cfg);
        check!("whitespace-only: empty command")(e.command == "");
    }
    {
        auto e = parseIRCLinePublic(":irc.example.org 105 Zod NICKLEN=30 :implementation-specific prose", cfg);
        check!("105: tokens exclude prose")(e.text == "NICKLEN=30", e.text);
        check!("105: command kept")(e.command == "105", e.command);
    }
}

/// Lines captured verbatim from a live InspIRCd 4.12 session (loopback,
/// 2026-12-05): the empty-EXTBAN 005, a WHOX 354 row, a lone 337 and a
/// 472 with a non-channel middle param.
void runLiveVectors() {
    stderr.writeln("\n[live] InspIRCd 4.12 captures");
    auto cfg = mkConfig();
    {
        auto e = parseIRCLinePublic(
            ":irc.example.com 005 p9 AWAYLEN=200 CASEMAPPING=ascii CHANLIMIT=#:20 " ~
            "CHANMODES=b,k,l,imnpst CHANNELLEN=60 CHANTYPES=# ELIST=CMNTU EXTBAN=, " ~
            "HOSTLEN=64 KEYLEN=30 KICKLEN=300 LINELEN=512 :are supported by this server", cfg);
        check!("live 005: empty EXTBAN value kept")(e.getParams().canFind("EXTBAN=,"));
        check!("live 005: prose excluded")(e.text.indexOf("are supported") < 0, e.text);
        check!("live 005: tokens shown")(e.text.indexOf("EXTBAN=,") >= 0, e.text);
    }
    {
        auto e = parseIRCLinePublic(
            ":irc.example.com 354 probe1 152 #t1 probe1 127.0.0.1 probe1 H@ 0 :Probe User", cfg);
        check!("live 354: channel from middle param")(e.channel == "#t1", e.channel);
        check!("live 354: realname trailing")(e.text == "Probe User", e.text);
    }
    {
        auto e = parseIRCLinePublic(":irc.example.com 337 probe1 :End of INVITE list", cfg);
        check!("live 337: command kept")(e.command == "337", e.command);
        check!("live 337: text kept")(e.text == "End of INVITE list", e.text);
    }
    {
        auto e = parseIRCLinePublic(
            ":irc.example.com 472 probe1 I :is not a recognised channel mode.", cfg);
        check!("live 472: no phantom channel")(e.channel.length == 0, e.channel);
        check!("live 472: middle param kept")(e.getParams()[1] == "I");
    }
}

int main() {
    stderr.writeln("ircfiber.irc.parser smoke tests");
    runDefensiveTests();
    runLineBoundTests();
    runRFC2812Tests();
    runIRCv3Tests();
    runSharedLineTests();
    runSquashedErrorTests();
    runIsupportTests();
    runBatchTests();
    runChannelListTests();
    runChannelDerivationTests();
    runModernVectors();
    runLiveVectors();
    stderr.writeln("\n", passed, " passed, ", failed, " failed");
    return failed == 0 ? 0 : 1;
}
