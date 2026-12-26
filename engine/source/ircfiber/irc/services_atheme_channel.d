/**
 * ChanServ operation adapters for Atheme 7.2 and 7.3 (channel* actions).
 *
 * Grammar authority: `modules/chanserv/{info,status,flags,template,topic,
 * akick,register,set_*,help}.c` and `libathemecore/{account,flags,
 * commandtree,commandhelp,services}.c` of both releases. Only the command and
 * reply grammar is used here. Replies are read in English; an account with
 * another `SET LANGUAGE` reads as unrecognised, never as a guess.
 *
 * How Atheme differs from Anope, as far as these adapters go:
 *  - one access system: FLAGS letters. There are no numeric levels and no
 *    LEVELS table. STATUS names every flag the session has (account, group,
 *    hostmask and exttarget entries together), and the source checks exactly
 *    those letters, so it proves or refutes a privilege;
 *  - `SET #c MLOCK` replaces the whole lock and INFO prints a locked key as
 *    `*`. A change which would have to repeat that key is refused;
 *  - TOPIC is silent when the user is in the channel: only the exact TOPIC
 *    from the verified ChanServ (or its server) is proof. INFO has no topic,
 *    and there is no command to clear one;
 *  - AKICK entries are FLAGS entries holding only `+b`.
 *
 * Founder status is never granted, removed or edited here, not even by a
 * founder. Every write re-reads state, re-checks the reviewed revision and the
 * privilege, sends one command, and needs both the service's own
 * acknowledgement and matching state afterwards.
 */
module ircfiber.irc.services_atheme_channel;

import std.algorithm : all, any, canFind, endsWith, startsWith;
import std.array : split;
import std.ascii : isAlpha, isDigit, isUpper;
import std.conv : to, ConvException;
import std.string : indexOf, lastIndexOf, strip, stripLeft, stripRight;
import std.uni : icmp;

import vibe.data.json : Json;

import ircfiber.irc.services;
import ircfiber.irc.services_grammar : ServicesFamily, servicesFamily;
import ircfiber.irc.services_operation;
import ircfiber.services.protocol : ServiceAction, ServiceStatus;

// ── Reply text ────────────────────────────────────────────────────────────

private alias Same = bool delegate(string a, string b);

/// `line` is `pattern`, where each `%s` captures one non-empty run.
private bool says(string line, string pattern, out string[] caps) {
    const parts = pattern.split("%s");
    if (!line.startsWith(parts[0])) return false;
    auto rest = line[parts[0].length .. $];
    if (parts.length == 1) return !rest.length;
    foreach (i, part; parts[1 .. $]) {
        ptrdiff_t at;
        if (i + 2 == parts.length) {
            if (!rest.endsWith(part)) return false;
            at = cast(ptrdiff_t) (rest.length - part.length);
        } else at = rest.indexOf(part);
        if (at <= 0) return false;
        caps ~= rest[0 .. at];
        rest = rest[at + part.length .. $];
    }
    return true;
}

private bool says(string line, string pattern) {
    string[] caps;
    return says(line, pattern, caps);
}

private string[] words(string line) {
    return line.split();
}

private bool isNumber(string s) {
    return s.length && s.length <= 9 && s.all!isDigit;
}

/// Leading, trailing and doubled spaces do not survive Atheme's parser.
private bool canonicalSpacing(string text) {
    return !text.length || (text[0] != ' ' && text[$ - 1] != ' ' && !text.canFind("  "));
}

/// Reply lines, read once from first to last.
private struct Cursor {
    const(string)[] lines;
    size_t at;

    bool next(out string line) {
        while (at < lines.length) {
            line = lines[at++].stripRight;
            if (line.length) return true;
        }
        return false;
    }

    bool peek(out string line) {
        const mark = at;
        const found = next(line);
        at = mark;
        return found;
    }

    /// Moves to the first line `opens` accepts; stays put when there is none.
    bool seek(bool delegate(string) opens) {
        foreach (i; at .. lines.length)
            if (opens(lines[i].stripRight)) { at = i; return true; }
        return false;
    }
}

/// Why services refused a command in one general sentence, "" for other text.
/// `Invalid command…` is a module this network did not load.
private string refusalOf(string line, string channel, Same same) {
    string[] caps;
    if (says(line, "Channel %s is not registered.", caps) || says(line, "%s is not registered.", caps))
        return same(caps[0], channel) ? "channel_unregistered" : "target_unregistered";
    if (says(line, "%s is closed.") || says(line, "%s has been closed down by the %s administration."))
        return "channel_closed";
    if (line == "You are not authorized to perform this operation."
            || line == "You are not authorized to perform this command."
            || line == "You are not authorized to execute this command."
            || says(line, "You do not have the %s privilege.")) return "denied";
    if (line == "You are not logged in.") return "not_identified";
    if (says(line, "Invalid command. Use %s for a command listing.") || says(line, "Invalid %s command.")
            || says(line, "Invalid %s subcommand.")) return "module_unavailable";
    return "";
}

/// 7.3 follows `Invalid … command.` with where to find the list.
private bool isListingHint(string line) {
    return says(line, "Use /msg %s listing.");
}

/// Takes one refusal (and its hint) when the next line is one.
private string takeRefusal(ref Cursor c, string channel, Same same) {
    string line;
    if (!c.peek(line)) return "";
    const why = refusalOf(line, channel, same);
    if (!why.length) return "";
    c.next(line);
    if (why == "module_unavailable" && c.peek(line) && isListingHint(line)) c.next(line);
    return why;
}

// ── Flags ─────────────────────────────────────────────────────────────────

/// A set of flag letters.
private alias Flags = ulong;

private Flags bit(char c) @safe pure nothrow @nogc { return 1UL << (c - 'A'); }

/// `+AFRefiorstv` or bare letters.
private bool parseFlags(string text, out Flags flags) {
    if (text.startsWith("+")) text = text[1 .. $];
    foreach (char c; text) {
        if (!isAlpha(c)) return false;
        flags |= bit(c);
    }
    return true;
}

/// In Atheme's own (ASCII) order.
private string letters(Flags flags) {
    string s;
    foreach (char c; 'A' .. 'z' + 1) if (isAlpha(c) && (flags & bit(c))) s ~= c;
    return s;
}

private struct FlagName { char letter; string name; string description; }

/// `libathemecore/flags.c` names with what `HELP FLAGS` says they allow.
/// F (founder) and b (auto-kick) are not offered: the first is out of reach
/// here, the second is the AKICK list.
private immutable FlagName[] FLAG_NAMES = [
    FlagName('A', "acl-view", "View the access list"),
    FlagName('H', "autohalfop", "Get half-operator status on joining"),
    FlagName('O', "autoop", "Get operator status on joining"),
    FlagName('R', "recover", "Use RECOVER, SYNC and CLEAR"),
    FlagName('S', "successor", "Can inherit the channel"),
    FlagName('V', "autovoice", "Get voice on joining"),
    FlagName('a', "protect", "Use PROTECT and DEPROTECT"),
    FlagName('e', "exempt", "Exempt from auto-kick; can unban themselves"),
    FlagName('f', "acl-change", "Change the access list"),
    FlagName('h', "halfop", "Use HALFOP and DEHALFOP"),
    FlagName('i', "invite", "Use INVITE and GETKEY"),
    FlagName('o', "op", "Use OP and DEOP"),
    FlagName('q', "owner", "Use OWNER and DEOWNER"),
    FlagName('r', "remove", "Use KICK, BAN, UNBAN and QUIET"),
    FlagName('s', "set", "Change channel settings"),
    FlagName('t', "topic", "Change the topic"),
    FlagName('v', "voice", "Use VOICE and DEVOICE"),
];

/// What someone holding `theirs` may add, remove or edit (`allow_flags`;
/// founders may do anything, one's own entry adds one's own flags).
private Flags editable(Flags theirs, bool limitFlags, bool self) {
    if (theirs & bit('F')) return ~0UL;
    enum high = bit('s') | bit('R') | bit('f');
    Flags a = theirs & ~bit('b');
    if (theirs & bit('r')) a |= bit('b');
    if (theirs & bit('o')) a |= bit('O');
    if (theirs & bit('h')) a |= bit('H');
    if (theirs & bit('v')) a |= bit('V');
    if (limitFlags) {
        if (!(theirs & (bit('s') | bit('R')))) a &= bit('b');
        else if ((theirs & high) != high) a &= ~high;
    }
    return self ? a | theirs : a;
}

/// Explicit per-letter change. Two or more letters behind one sign can spell a
/// flag's long name (`+set` is only `+s`), so every letter carries its own.
private string flagsWire(Flags add, Flags remove) {
    string w;
    foreach (char c; letters(add)) { w ~= '+'; w ~= c; }
    foreach (char c; letters(remove)) { w ~= '-'; w ~= c; }
    return w;
}

/// `+AO-v`; a letter named twice counts as last written.
private bool parseChange(string value, out Flags add, out Flags remove) {
    bool signed, adding;
    foreach (char c; value) {
        if (c == '+' || c == '-') { signed = true; adding = c == '+'; continue; }
        if (!signed || !isAlpha(c)) return false;
        if (adding) { add |= bit(c); remove &= ~bit(c); }
        else { remove |= bit(c); add &= ~bit(c); }
    }
    return (add | remove) != 0;
}

// ── Channel state ─────────────────────────────────────────────────────────

private struct AccessRow {
    uint number;
    /// Account, `!group`, exttarget or hostmask.
    string mask;
    Flags flags;
    /// The template these flags equal, as services named it.
    string role;

    bool banOnly() const { return flags == bit('b'); }
}

private struct Akick {
    uint number;
    string mask;
    string reason;
}

private struct Role {
    string name;
    Flags flags;
}

private struct Lock {
    bool adding;
    char mode;
    /// Empty for a locked key: INFO never shows it.
    string param;
}

private enum Part : uint {
    info = 1,
    status = 2,
    flags = 4,
    akick = 8,
    /// Which commands this network's ChanServ has; asked once per connection.
    commands = 16,
    roles = 32,
}

private struct Channel {
    string name;
    // INFO
    bool infoRead;
    bool registered;
    string founder;
    bool keepTopic;
    bool topicLock;
    bool limitFlags;
    string lockText;
    bool lockCut;
    // STATUS
    bool statusRead;
    Flags mine;
    // FLAGS
    bool listRead;
    string listRefusal;
    AccessRow[] rows;
    // AKICK LIST
    bool akicksRead;
    string akickRefusal;
    Akick[] akicks;
    // TEMPLATE #c
    Role[] roles;
    /// INFO's own refusal: closed, denied, module_unavailable.
    string refusal;
    /// A reply that is not Atheme's grammar.
    bool unrecognised;
}

/// `Founder    : a, b` → value; the label is padded to ten columns.
private bool field(string line, string label, out string value) {
    if (!line.startsWith(label)) return false;
    const rest = line[label.length .. $].stripLeft;
    if (!rest.startsWith(":")) return false;
    value = rest[1 .. $].strip;
    return true;
}

private bool parseInfo(ref Cursor c, Same same, ref Channel s) {
    const why = takeRefusal(c, s.name, same);
    if (why.length) {
        if (why == "channel_unregistered") s.infoRead = true;
        else s.refusal = why;
        return true;
    }
    string line;
    string[] caps;
    if (!c.next(line) || !says(line, "Information on %s:", caps) || !same(caps[0], s.name)) return false;
    bool flagsSeen;
    while (c.next(line)) {
        string v;
        if (line == "*** End of Info ***") {
            s.infoRead = s.registered = true;
            return true;
        }
        if (field(line, "Founder", v)) { if (!s.founder.length) s.founder = v; }
        else if (field(line, "Mode lock", v)) { if (!s.lockText.length) s.lockText = v; }
        else if (line.startsWith("Mode lock is too long")) s.lockCut = true;
        else if (!flagsSeen && field(line, "Flags", v)) {
            flagsSeen = true;
            foreach (w; words(v)) {
                if (w == "KEEPTOPIC") s.keepTopic = true;
                else if (w == "TOPICLOCK") s.topicLock = true;
                else if (w == "LIMITFLAGS") s.limitFlags = true;
            }
        }
    }
    return false;
}

private bool parseStatus(ref Cursor c, Same same, ref Channel s) {
    if (takeRefusal(c, s.name, same).length) return true;
    string line;
    string[] caps;
    if (!c.next(line)) return false;
    if (says(line, "You have access flags %s on %s.", caps)) {
        if (!same(caps[1], s.name) || !parseFlags(caps[0], s.mine)) return false;
    } else if (says(line, "You are banned from %s.", caps)) {
        if (!same(caps[0], s.name)) return false;
        s.mine = bit('b');
    } else if (!says(line, "You have no special access to %s.", caps) || !same(caps[0], s.name)) return false;
    s.statusRead = true;
    return true;
}

private bool isRule(string line) {
    return line.length > 4 && line.all!(ch => ch == '-' || ch == ' ');
}

/// 7.2: `1     alice   +AFR…   (VOP) (#c) [modified …]`; 7.3 has no `(#c)`.
private bool parseAccessRow(string line, string channel, Same same, out AccessRow row) {
    const w = words(line);
    if (w.length < 3 || !isNumber(w[0]) || !w[2].startsWith("+") || !parseFlags(w[2], row.flags)) return false;
    row.number = w[0].to!uint;
    row.mask = w[1];
    if (w.length > 3 && w[3].length > 2 && w[3][0] == '(' && w[3][$ - 1] == ')'
            && !same(w[3][1 .. $ - 1], channel)) row.role = w[3][1 .. $ - 1];
    return true;
}

private bool parseAccess(ref Cursor c, Same same, ref Channel s) {
    s.listRefusal = takeRefusal(c, s.name, same);
    if (s.listRefusal.length) return true;
    string line;
    if (!c.next(line) || !line.startsWith("Entry") || !line.endsWith("Flags")) return false;
    if (!c.next(line) || !isRule(line)) return false;
    AccessRow[] rows;
    while (c.next(line)) {
        if (isRule(line)) {
            string[] caps;
            if (!c.next(line) || !says(line, "End of %s FLAGS listing.", caps) || !same(caps[0], s.name)) return false;
            s.rows = rows;
            s.listRead = true;
            return true;
        }
        AccessRow row;
        if (!parseAccessRow(line, s.name, same, row)) return false;
        rows ~= row;
    }
    return false;
}

/// `3: *!*@host (reason) [setter: x, modified: 2 days ago]`. A long reason can
/// push the end off the IRC line; the mask always survives.
private bool parseAkickRow(string line, out Akick row) {
    const colon = line.indexOf(": ");
    if (colon <= 0 || !isNumber(line[0 .. colon])) return false;
    auto rest = line[colon + 2 .. $];
    const open = rest.indexOf(" (");
    if (open <= 0 || rest[0 .. open].canFind(' ')) return false;
    row.number = line[0 .. colon].to!uint;
    row.mask = rest[0 .. open];
    rest = rest[open + 2 .. $];
    const close = rest.lastIndexOf(") [");
    row.reason = close >= 0 ? rest[0 .. close] : rest;
    if (row.reason == "no AKICK reason specified") row.reason = "";
    return true;
}

private bool parseAkicks(ref Cursor c, Same same, ref Channel s) {
    s.akickRefusal = takeRefusal(c, s.name, same);
    if (s.akickRefusal.length) return true;
    string line;
    string[] caps;
    if (!c.next(line) || !says(line, "AKICK list for %s:", caps) || !same(caps[0], s.name)) return false;
    Akick[] rows;
    while (c.next(line)) {
        if (says(line, "Total of %s in %s's AKICK list.", caps)) {
            const count = words(caps[0]);
            if (!same(caps[1], s.name) || !count.length || !isNumber(count[0]) || count[0].to!size_t != rows.length)
                return false;
            s.akicks = rows;
            s.akicksRead = true;
            return true;
        }
        Akick row;
        if (!parseAkickRow(line, row)) return false;
        rows ~= row;
    }
    return false;
}

private bool isRoleHeader(string line) {
    const w = words(line);
    return w.length == 2 && w[0] == "Name" && w[1] == "Flags";
}

/// One TEMPLATE table. `channelOwn` tells the channel's from the network's.
private bool parseRoles(ref Cursor c, string channel, Same same, out Role[] roles, out bool channelOwn) {
    string line;
    string[] caps;
    if (!c.next(line) || !isRoleHeader(line) || !c.next(line) || !isRule(line)) return false;
    while (c.next(line)) {
        if (isRule(line)) {
            if (!c.next(line)) return false;
            if (says(line, "End of %s TEMPLATE listing.", caps)) {
                channelOwn = true;
                return same(caps[0], channel);
            }
            return line == "End of network wide template list.";
        }
        const w = words(line);
        Role r;
        if (w.length < 2 || !w[1].startsWith("+") || !parseFlags(w[1], r.flags)) return false;
        r.name = w[0];
        roles ~= r;
    }
    return false;
}

/// Command names in one `HELP …` listing (`NAME   description`).
private bool parseHelpListing(ref Cursor c, out string[] names) {
    if (!c.seek((l) => says(l, "***** %s Help *****") && !says(l, "***** End of Help *****"))) return false;
    string line;
    c.next(line);
    while (c.next(line)) {
        if (line == "***** End of Help *****") return true;
        const w = words(line);
        if (w.length > 1 && w[0].length > 1 && w[0].all!(ch => isUpper(ch) || isDigit(ch) || ch == '_')) names ~= w[0];
    }
    return false;
}

// ── What this network offers ──────────────────────────────────────────────

private enum FACT_COMMANDS = "atheme.chanserv.commands";
private enum FACT_ROLES = "atheme.chanserv.templates";

/// Whether ChanServ has `command` (`AKICK`, `SET MLOCK`).
private enum Offered { unknown, no, yes }

/// Element 0 of a fact is a marker, so "asked, nothing found" is not null.
private Offered offeredIn(const string[] fact, string command) {
    if (fact.length < 2) return Offered.unknown;
    return fact[1 .. $].canFind(command) ? Offered.yes : Offered.no;
}

/// Both listings, or null when either is not one.
private string[] commandsFact(ref Cursor c) {
    string[] main, sub;
    if (!parseHelpListing(c, main) || !main.canFind("INFO") || !main.canFind("FLAGS")) return null;
    string[] fact = [""];
    fact ~= main;
    if (main.canFind("SET")) {
        if (!parseHelpListing(c, sub) || !sub.length) return null;
        foreach (name; sub) fact ~= "SET " ~ name;
    }
    return fact;
}

private Role[] rolesOf(const string[] fact) {
    Role[] roles;
    foreach (row; fact.length ? fact[1 .. $] : null) {
        const w = words(row);
        Role r;
        if (w.length == 2 && parseFlags(w[1], r.flags)) { r.name = w[0]; roles ~= r; }
    }
    return roles;
}

// ── One request ───────────────────────────────────────────────────────────

private final class Job {
    ServicesTransaction txn;
    string channel;
    /// Authority the whole request was judged under.
    ulong generation;
    Same same;

    this(ServicesTransaction txn, string channel) {
        this.txn = txn;
        this.channel = channel;
        generation = txn.capabilityGeneration();
        same = (string a, string b) => txn.sameNick(a, b);
    }

    Offered offered(string command) { return offeredIn(txn.serviceFact(FACT_COMMANDS), command); }

    bool identified() { return txn.actor.state == ServicesActorState.account; }

    /// Reads `parts` in one frame over a copy of `base`. Answers the request
    /// itself, and does not call back, when the reply cannot be used.
    void read(Channel base, uint parts, void delegate(Channel) done) {
        read(base, parts, (Channel s, ServiceFrame f) {
            if (!frameComplete(f)) { incomplete(f, null); return; }
            if (s.unrecognised) { txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply"); return; }
            if (s.refusal.length) {
                txn.complete(s.refusal == "module_unavailable" ? ServiceStatus.unavailable : ServiceStatus.rejected,
                    s.refusal);
                return;
            }
            done(s);
        });
    }

    /// ditto, handing back whatever was read.
    void read(Channel base, uint parts, void delegate(Channel, ServiceFrame) done) {
        auto s = base;
        s.name = channel;
        ServiceFrameSpec spec;
        if (parts & Part.info) {
            s.infoRead = s.registered = s.keepTopic = s.topicLock = s.limitFlags = s.lockCut = false;
            s.founder = s.lockText = s.refusal = "";
            spec.bodies ~= "INFO " ~ channel;
        }
        if (parts & Part.status) {
            s.statusRead = false;
            s.mine = 0;
            spec.bodies ~= "STATUS " ~ channel;
        }
        if (parts & Part.flags) {
            s.listRead = false;
            s.rows = null;
            spec.bodies ~= "FLAGS " ~ channel;
        }
        if (parts & Part.akick) {
            s.akicksRead = false;
            s.akicks = null;
            spec.bodies ~= "AKICK " ~ channel ~ " LIST";
        }
        // The rest only adds to the view; it never fails the read.
        const askCommands = (parts & Part.commands) && txn.serviceFact(FACT_COMMANDS) is null;
        const askRoles = (parts & Part.roles) && txn.serviceFact(FACT_ROLES) is null;
        if (askCommands) spec.bodies ~= ["HELP COMMANDS", "HELP SET"];
        if (askRoles) spec.bodies ~= "TEMPLATE";
        if (parts & Part.roles) spec.bodies ~= "TEMPLATE " ~ channel;
        txn.frame(spec, (ServiceFrame f) {
            if (frameComplete(f)) {
                auto c = Cursor(servicePlainLines(f));
                const core = parseParts(c, parts, same, s);
                s.unrecognised = !core;
                if (core) readExtras(c, askCommands, askRoles, (parts & Part.roles) != 0, s);
            }
            done(s, f);
        });
    }

    private void readExtras(ref Cursor c, bool askCommands, bool askRoles, bool wantRoles, ref Channel s) {
        if (askCommands) {
            auto fact = commandsFact(c);
            txn.rememberServiceFact(FACT_COMMANDS, fact.length ? fact : [""]);
        }
        if (!wantRoles) return;
        Role[] own;
        while (c.seek((l) => isRoleHeader(l))) {
            Role[] roles;
            bool channelOwn;
            if (!parseRoles(c, channel, same, roles, channelOwn)) break;
            if (channelOwn) { own = roles; continue; }
            if (!askRoles) continue;
            string[] fact = [""];
            foreach (r; roles) fact ~= r.name ~ " +" ~ letters(r.flags);
            txn.rememberServiceFact(FACT_ROLES, fact);
        }
        // The channel's own template wins over the network's of that name.
        foreach (r; rolesOf(txn.serviceFact(FACT_ROLES)))
            if (!own.any!(o => icmp(o.name, r.name) == 0)) own ~= r;
        s.roles = own;
    }

    /// Sends the one changing command.
    void write(string body, ServiceFrameKind kind, ServiceFrameDone done, ServiceFrameTerminal terminal = null) {
        if (!txn.fits(body)) { txn.complete(ServiceStatus.rejected, "line_too_long"); return; }
        ServiceFrameSpec spec;
        spec.bodies = [body];
        spec.kind = kind;
        spec.terminal = terminal;
        spec.mutating = true;
        spec.preflight = () => txn.live() && txn.capabilityGeneration() == generation;
        txn.frame(spec, done);
    }

    /// A frame that did not close between its fences.
    void incomplete(const ref ServiceFrame f, string[] details) {
        const never = f.outcome == ServiceFrameOutcome.unavailable && !txn.dispatched;
        txn.complete(never ? ServiceStatus.unavailable : ServiceStatus.unconfirmed,
            f.reason.length ? f.reason : "frame_incomplete", Json.undefined, "", Json.undefined, details);
    }

    void reject(string reason) { txn.complete(ServiceStatus.rejected, reason); }

    /// False (and answered) unless `cap` lets the request go out.
    bool permitted(Cap cap) {
        if (cap.requestable) return true;
        txn.complete(cap.state == "denied" ? ServiceStatus.rejected : ServiceStatus.unavailable, cap.reason);
        return false;
    }

    /// Outcome of a write from its acknowledgement and the state read after it.
    void finish(Ack ack, bool expected, Json view, string revision, Json caps, string[] details) {
        final switch (ack.state) {
            case AckState.accepted:
                txn.complete(expected ? ServiceStatus.confirmed : ServiceStatus.unconfirmed,
                    expected ? "" : "readback_mismatch", view, revision, caps, details);
                return;
            case AckState.rejected:
                txn.complete(ServiceStatus.rejected, ack.reason, view, revision, caps, details);
                return;
            case AckState.none:
                // State without an acknowledgement is not this request's success.
                txn.complete(ServiceStatus.unconfirmed, expected ? "observed_without_ack" : "no_recognized_reply",
                    view, revision, caps, details);
                return;
        }
    }

    /// The write was answered but the state could not be read again.
    void unread(Ack ack, string[] details) {
        const refused = ack.state == AckState.rejected;
        txn.complete(refused ? ServiceStatus.rejected : ServiceStatus.unconfirmed,
            refused ? ack.reason : ack.state == AckState.accepted ? "readback_unavailable" : "no_recognized_reply",
            Json.undefined, "", Json.undefined, details);
    }
}

/// The state bodies, strictly in the order they were asked.
private bool parseParts(ref Cursor c, uint parts, Same same, ref Channel s) {
    return (!(parts & Part.info) || parseInfo(c, same, s))
        && (!(parts & Part.status) || parseStatus(c, same, s))
        && (!(parts & Part.flags) || parseAccess(c, same, s))
        && (!(parts & Part.akick) || parseAkicks(c, same, s));
}

// ── Acknowledgements ──────────────────────────────────────────────────────

private enum AckState { none, accepted, rejected }

private struct Ack {
    AckState state;
    string reason;
    string[] caps;
}

/// One sentence. `reason` empty = success.
private struct Rule {
    string pattern;
    string reason;
}

private Ack classify(const string[] lines, const Rule[] rules, string channel, Same same) {
    Ack ack;
    foreach (raw; lines) {
        const line = raw.strip;
        if (!line.length) continue;
        string why;
        string[] caps;
        bool known;
        foreach (r; rules)
            if (says(line, r.pattern, caps)) { known = true; why = r.reason; break; }
        if (!known) {
            why = refusalOf(line, channel, same);
            if (!why.length) continue;
        }
        // Any refusal outranks a success line: nothing here half-succeeds.
        if (why.length) return Ack(AckState.rejected, why, caps);
        if (ack.state == AckState.none) ack = Ack(AckState.accepted, "", caps);
    }
    return ack;
}

// ── Capabilities ──────────────────────────────────────────────────────────

private struct Cap {
    string state;
    string reason;

    bool requestable() const { return state == "allowed" || state == "service_checked"; }
    Json json() const { return serviceCapability(state, reason); }
}

private void putCap(ref Json caps, ServiceAction action, Cap c) {
    putServiceCapability(caps, action, c.state, c.reason);
}

/// `command` needs every flag in `needed`.
private Cap flagCap(bool identified, Offered offered, const ref Channel s, Flags needed) {
    if (!identified) return Cap("denied", "not_identified");
    if (!s.registered) return Cap("unsupported", "channel_unregistered");
    if (offered == Offered.no) return Cap("unsupported", "module_unavailable");
    if (!s.statusRead) return Cap("service_checked", "service_authorization_required");
    if ((s.mine & needed) != needed) return Cap("denied", "denied");
    return offered == Offered.yes ? Cap("allowed") : Cap("service_checked", "service_authorization_required");
}

/// Changing the access list at all; `accessRefusal` judges the particular change.
private Cap accessCap(bool identified, const ref Channel s) {
    if (!identified) return Cap("denied", "not_identified");
    if (!s.registered) return Cap("unsupported", "channel_unregistered");
    if (!s.listRead) return s.listRefusal == "module_unavailable"
        ? Cap("unsupported", "module_unavailable") : Cap("unknown", "access_list_incomplete");
    if (!s.statusRead) return Cap("service_checked", "service_authorization_required");
    return s.mine & (bit('F') | bit('f')) ? Cap("allowed") : Cap("denied", "denied");
}

/// Why `before` may not become `before + add - remove`, "" when it may.
private string accessRefusal(const ref Channel s, bool self, Flags before, Flags add, Flags remove) {
    if ((before | add | remove) & bit('F')) return "founder_protected";
    if ((before | add | remove) & bit('b')) return "target_on_akick";
    if (((before | add) & ~remove) == before) return "unchanged";
    if (!s.statusRead) return "";
    return (before | add | remove) & ~editable(s.mine, s.limitFlags, self) ? "flags_not_permitted" : "";
}

// ── Views ─────────────────────────────────────────────────────────────────

private Json channelView(const ref Channel s) {
    auto j = Json.emptyObject;
    j["kind"] = Json("channel");
    j["provider"] = Json("atheme");
    j["channel"] = Json(s.name);
    j["registered"] = Json(s.registered);
    if (s.registered) {
        if (s.founder.length) j["founder"] = Json(s.founder);
        j["keepTopic"] = Json(s.keepTopic);
        j["topicLocked"] = Json(s.topicLock);
    }
    return j;
}

private bool isAccountName(string mask) {
    return mask.length && !"#&+!$=".canFind(mask[0]) && !mask.any!(ch => "!@*?:".canFind(ch));
}

/// Rows holding only `+b` are left out: those are the AKICK list.
private Json accessEntries(const ref Channel s, bool full) {
    auto entries = Json.emptyArray;
    foreach (r; s.rows) {
        if (r.banOnly) continue;
        auto j = Json.emptyObject;
        j[isAccountName(r.mask) ? "account" : "mask"] = Json(r.mask);
        j["provider"] = Json("flags");
        j["value"] = Json("+" ~ letters(r.flags));
        if (full) {
            j["id"] = Json(r.number.to!string);
            if (r.role.length) j["role"] = Json(r.role);
        }
        entries ~= j;
    }
    return entries;
}

private Json accessBase(const ref Channel s, bool full) {
    auto j = Json.emptyObject;
    j["kind"] = Json("channelAccess");
    j["provider"] = Json("atheme");
    j["channel"] = Json(s.name);
    j["registered"] = Json(s.registered);
    if (s.founder.length) j["founder"] = Json(s.founder);
    j["entries"] = accessEntries(s, full);
    j["complete"] = Json(s.listRead || !s.registered);
    return j;
}

/// Letters a person can be given here. Half-operator, protect and owner exist
/// only where the server has them, successor only with its module (`every`
/// includes it unseen); any letter in use on the network counts.
private Flags grantable(const ref Channel s, string prefixModes, bool every = false) {
    Flags seen = s.mine, known;
    foreach (r; s.rows) seen |= r.flags;
    foreach (r; s.roles) seen |= r.flags;
    foreach (n; FLAG_NAMES) {
        if (n.letter == 'S' && !every) continue;
        const mode = n.letter == 'H' ? 'h' : n.letter;
        if ((mode == 'h' || mode == 'a' || mode == 'q') && !prefixModes.canFind(mode)) continue;
        known |= bit(n.letter);
    }
    return (known | seen) & ~(bit('F') | bit('b'));
}

private string prefixModes(ServicesTransaction txn) {
    const p = txn.isupport("PREFIX");
    const close = p.indexOf(')');
    return p.length && p[0] == '(' && close > 0 ? p[1 .. close] : "";
}

private Json accessView(Job job, const ref Channel s) {
    auto j = accessBase(s, true);
    const cap = accessCap(job.identified, s);
    j["providers"] = s.registered && s.listRefusal != "module_unavailable" ? Json([Json("flags")]) : Json.emptyArray;
    j["xopTiers"] = Json.emptyArray;
    j["levels"] = Json.emptyArray;
    auto pc = Json.emptyObject;
    pc["xop"] = Cap("unsupported", "provider_unavailable").json;
    pc["access"] = Cap("unsupported", "provider_unavailable").json;
    pc["flags"] = cap.json;
    j["providerCapabilities"] = pc;

    auto privileges = Json.emptyArray;
    auto definitions = Json.emptyArray;
    const offered = grantable(s, prefixModes(job.txn));
    foreach (char c; letters(offered)) {
        auto d = Json.emptyObject;
        string name = [c].idup, description;
        foreach (n; FLAG_NAMES) if (n.letter == c) { name = n.name; description = n.description; }
        d["flag"] = Json([c].idup);
        d["description"] = Json(description.length ? description : "Set by this network");
        definitions ~= d;
        if (s.mine & bit(c)) privileges ~= Json(name);
    }
    j["actorPrivileges"] = privileges;
    j["flagDefinitions"] = definitions;
    if (s.mine & bit('F')) j["actorIsFounder"] = Json(true);

    const mayGive = editable(s.mine, s.limitFlags, false);
    auto roles = Json.emptyArray;
    foreach (r; s.roles) {
        if (!r.flags || r.flags & (bit('F') | bit('b'))) continue;
        auto o = Json.emptyObject;
        o["name"] = Json(r.name);
        o["flags"] = Json("+" ~ letters(r.flags));
        o["grantable"] = Json(cap.requestable && (!s.statusRead || !(r.flags & ~mayGive)));
        roles ~= o;
    }
    j["roles"] = roles;
    return j;
}

private string accessRevision(Job job, const ref Channel s) {
    auto basis = accessBase(s, false);
    basis["limitFlags"] = Json(s.limitFlags);
    return servicesRevision(job.txn, basis);
}

private Json infoCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelInfo, Cap("allowed"));
    putCap(caps, ServiceAction.channelRegister, registerCap(job, s));
    putCap(caps, ServiceAction.channelTopicSet, flagCap(job.identified, job.offered("TOPIC"), s, bit('t')));
    putCap(caps, ServiceAction.channelTopicLock, flagCap(job.identified, job.offered("SET TOPICLOCK"), s, bit('s')));
    putCap(caps, ServiceAction.channelKeepTopic, flagCap(job.identified, job.offered("SET KEEPTOPIC"), s, bit('s')));
    return caps;
}

/// register.c: in the channel with operator, protect or owner status.
private Cap registerCap(Job job, const ref Channel s) {
    if (!job.identified) return Cap("denied", "not_identified");
    if (s.registered) return Cap("unsupported", "already_registered");
    if (job.offered("REGISTER") == Offered.no) return Cap("unsupported", "module_unavailable");
    string mine;
    if (!job.txn.ownChannelStatus(s.name, mine)) return Cap("denied", "not_in_channel");
    const p = job.txn.isupport("PREFIX");
    const modes = prefixModes(job.txn);
    if (!modes.length) return mine.canFind('@') ? Cap("allowed") : Cap("denied", "not_channel_operator");
    const symbols = p[modes.length + 2 .. $];
    foreach (i, char m; modes)
        if ((m == 'o' || m == 'a' || m == 'q') && i < symbols.length && mine.canFind(symbols[i])) return Cap("allowed");
    return Cap("denied", "not_channel_operator");
}

private Json accessCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelAccessList, !s.registered || s.listRead ? Cap("allowed")
        : Cap(s.listRefusal == "module_unavailable" ? "unsupported" : "denied", s.listRefusal));
    const cap = accessCap(job.identified, s);
    putCap(caps, ServiceAction.channelAccessSet, cap);
    // Anyone may give up their own entry.
    const own = s.listRead && s.rows.any!(r => job.same(r.mask, job.txn.actor.account)
        && !(r.flags & (bit('F') | bit('b'))));
    putCap(caps, ServiceAction.channelAccessRemove, job.identified && own ? Cap("allowed") : cap);
    return caps;
}

// ── Operations ────────────────────────────────────────────────────────────

private abstract class AthemeOperation : ServicesOperation {
    bool supports(const ref ServicesEndpoint endpoint) {
        return servicesFamily(endpoint.version_) == ServicesFamily.atheme;
    }

    void run(ServicesTransaction txn) {
        const channel = serviceParam(txn, "channel");
        // Every Atheme command tests for '#' itself.
        if (!channel.startsWith("#")) { txn.complete(ServiceStatus.rejected, "channel_type_unsupported"); return; }
        if (!txn.fits("AKICK " ~ channel ~ " LIST")) { txn.complete(ServiceStatus.rejected, "line_too_long"); return; }
        start(new Job(txn, channel));
    }

    abstract void start(Job job);
}

private final class InfoOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, Part.info | Part.status | Part.commands, (Channel s) {
            auto view = channelView(s);
            job.txn.complete(ServiceStatus.confirmed, "", view, servicesRevision(job.txn, view), infoCaps(job, s));
        });
    }
}

private immutable Rule[] REGISTER_RULES = [
    Rule("%s is now registered to %s."),
    Rule("%s is already registered to %s.", "already_registered"),
    Rule("%s is already registered.", "already_registered"),
    Rule("The channel %s must exist in order to register it.", "channel_not_in_use"),
    Rule("You must be in %s in order to register it.", "not_in_channel"),
    Rule("You must be a channel operator in %s in order to register it.", "not_channel_operator"),
    Rule("You have been restricted from registering channels by network staff.", "denied"),
    Rule("You have too many channels registered.", "channel_limit"),
    Rule("The system is currently too busy to process your registration, please try again later.", "service_busy"),
    Rule("You must verify your e-mail address before you may perform this operation.", "account_unconfirmed"),
    Rule("You need to verify your email address before you may register channels.", "account_unconfirmed"),
];

private final class RegisterOperation : AthemeOperation {
    override void start(Job job) {
        // REGISTER takes only the channel; a description would be dropped unsaid.
        if (serviceParam(job.txn, "description").length) { job.reject("description_unsupported"); return; }
        job.read(Channel.init, Part.info, (Channel s) {
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, channelView(s)))) return;
            if (!job.permitted(registerCap(job, s))) return;
            job.write("REGISTER " ~ job.channel, ServiceFrameKind.ordinary, (ServiceFrame w) {
                auto details = job.txn.details(w.lines);
                if (!frameComplete(w)) { job.incomplete(w, details); return; }
                auto ack = classify(servicePlainLines(w), REGISTER_RULES, job.channel, job.same);
                job.read(s, Part.info | Part.status, (Channel now, ServiceFrame f) {
                    if (!frameComplete(f) || now.unrecognised || !now.infoRead) { job.unread(ack, details); return; }
                    const mine = now.founder.split(", ").any!(n => job.same(n, job.txn.actor.account));
                    auto view = channelView(now);
                    job.finish(ack, now.registered && mine, view, servicesRevision(job.txn, view),
                        infoCaps(job, now), details);
                });
            });
        });
    }
}

/// `SET #c TOPICLOCK|KEEPTOPIC ON|OFF`. Atheme ties the two together: locking
/// also keeps the topic, and no longer keeping it also unlocks it.
private final class ToggleOperation : AthemeOperation {
    private bool topicLock;

    this(bool topicLock) { this.topicLock = topicLock; }

    override void start(Job job) {
        const setting = topicLock ? "TOPICLOCK" : "KEEPTOPIC";
        const enabled = serviceParam(job.txn, "enabled") == "true";
        job.read(Channel.init, Part.info | Part.status, (Channel s) {
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, channelView(s)))) return;
            if (!job.permitted(flagCap(job.identified, job.offered("SET " ~ setting), s, bit('s')))) return;
            if ((topicLock ? s.topicLock : s.keepTopic) == enabled) { job.reject("unchanged"); return; }
            const rules = [
                Rule("The " ~ setting ~ " flag has been " ~ (enabled ? "set" : "removed") ~ " for channel %s."),
                Rule("The " ~ setting ~ " flag is " ~ (enabled ? "already set" : "not set") ~ " for channel %s.",
                    "unchanged"),
            ];
            job.write("SET " ~ job.channel ~ " " ~ setting ~ (enabled ? " ON" : " OFF"), ServiceFrameKind.ordinary,
                    (ServiceFrame w) {
                auto details = job.txn.details(w.lines);
                if (!frameComplete(w)) { job.incomplete(w, details); return; }
                auto ack = classify(servicePlainLines(w), rules, job.channel, job.same);
                job.read(s, Part.info, (Channel now, ServiceFrame f) {
                    if (!frameComplete(f) || now.unrecognised || !now.infoRead) { job.unread(ack, details); return; }
                    auto view = channelView(now);
                    job.finish(ack, now.registered && (topicLock ? now.topicLock : now.keepTopic) == enabled, view,
                        servicesRevision(job.txn, view), infoCaps(job, now), details);
                });
            });
        });
    }
}

private immutable Rule[] TOPIC_RULES = [
    Rule("Topic set to %s on %s."),
    Rule("The new topic is invalid or too long.", "topic_too_long"),
    Rule("The topic may not contain specific control chars, these include color, bold, italic and reverse.",
        "topic_formatting_unsupported"),
    Rule("%s is currently empty.", "channel_not_in_use"),
];

/// function.c `validtopic`.
private enum size_t TOPIC_MAX = 450;

/// The exact topic from the verified ChanServ or its own server.
private bool topicSeen(const ref ServiceFrame f, const ServicesEndpoint ep, string channel, string topic, Same same) {
    foreach (ref e; f.effects) {
        if (e.command != "TOPIC" || e.params.length < 2 || !same(e.params[0], channel) || e.params[1] != topic) continue;
        const bang = e.prefix.indexOf('!');
        const at = e.prefix.lastIndexOf('@');
        if (bang > 0 && at > bang) {
            if (same(e.prefix[0 .. bang], ep.nick) && e.prefix[bang + 1 .. at] == ep.ident
                    && icmp(e.prefix[at + 1 .. $], ep.host) == 0) return true;
        } else if (ep.server.length && icmp(e.prefix, ep.server) == 0) return true;
    }
    return false;
}

private final class TopicOperation : AthemeOperation {
    override void start(Job job) {
        const topic = serviceParam(job.txn, "topic");
        if (!topic.length) { job.reject("empty_topic_unsupported"); return; }
        if (!canonicalSpacing(topic)) { job.reject("noncanonical_spacing"); return; }
        const limit = job.txn.isupport("TOPICLEN");
        if (topic.length > TOPIC_MAX || (isNumber(limit) && topic.length > limit.to!size_t)) {
            job.reject("topic_too_long");
            return;
        }
        job.read(Channel.init, Part.info | Part.status, (Channel s) {
            auto view = channelView(s);
            const revision = servicesRevision(job.txn, view);
            if (!requireServicesRevision(job.txn, revision)) return;
            if (!job.permitted(flagCap(job.identified, job.offered("TOPIC"), s, bit('t')))) return;
            const ep = job.txn.endpoint;
            ServiceFrameTerminal terminal = (const ref ServiceFrame f) =>
                topicSeen(f, ep, job.channel, topic, job.same)
                || classify(servicePlainLines(f), TOPIC_RULES, job.channel, job.same).state != AckState.none;
            job.write("TOPIC " ~ job.channel ~ " " ~ topic, ServiceFrameKind.observe, (ServiceFrame w) {
                auto details = job.txn.details(w.lines);
                if (!frameComplete(w)) {
                    if (w.outcome == ServiceFrameOutcome.deadline && job.txn.dispatched) w.reason = "no_effect_observed";
                    job.incomplete(w, details);
                    return;
                }
                auto ack = classify(servicePlainLines(w), TOPIC_RULES, job.channel, job.same);
                if (ack.state != AckState.rejected && topicSeen(w, ep, job.channel, topic, job.same)) {
                    // INFO has no topic: this one was seen, and is not part of the revision.
                    view["topic"] = Json(topic);
                    job.txn.complete(ServiceStatus.confirmed, "", view, revision, infoCaps(job, s), details);
                    return;
                }
                // Outside the channel ChanServ says so, but nobody shows us the topic.
                job.unread(ack, details);
            }, terminal);
        });
    }
}

// ── Access list ───────────────────────────────────────────────────────────

private final class AccessListOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, Part.info | Part.status | Part.flags | Part.commands | Part.roles, (Channel s) {
            const read = !s.registered || s.listRead;
            job.txn.complete(read ? ServiceStatus.confirmed : ServiceStatus.unconfirmed, read ? "" : s.listRefusal,
                accessView(job, s), accessRevision(job, s), accessCaps(job, s));
        });
    }
}

private immutable Rule[] FLAGS_RULES = [
    Rule("Flags %s were set on %s in %s."),
    Rule("Channel access to %s for %s unchanged.", "unchanged"),
    Rule("You are not allowed to set %s on %s in %s.", "flags_not_permitted"),
    Rule("You may not remove a founder's +f access.", "founder_protected"),
    Rule("You may not remove the last founder.", "founder_protected"),
    Rule("%s does not wish to be added to channel access lists (NEVEROP set).", "target_refuses_access"),
    Rule("Channel %s access list is full.", "list_full"),
    Rule("No valid flags given, use %s", "invalid_flags"),
];

private final class AccessChangeOperation : AthemeOperation {
    private bool removing;

    this(bool removing) { this.removing = removing; }

    override void start(Job job) {
        const account = serviceParam(job.txn, "account");
        const targetNick = serviceParam(job.txn, "targetNick");
        const value = serviceParam(job.txn, "value");
        if (serviceParam(job.txn, "provider") != "flags") {
            job.txn.complete(ServiceStatus.unavailable, "provider_unavailable");
            return;
        }
        // `$`, `=` and `?` address something other than the account of that name.
        if (!isAccountName(account)) { job.reject("target_unsupported"); return; }
        Flags add, remove;
        if (!removing && !parseChange(value, add, remove)) { job.reject("invalid_flags"); return; }
        job.read(Channel.init, Part.info | Part.status | Part.flags, (Channel s) {
            const revision = accessRevision(job, s);
            if (!requireServicesRevision(job.txn, revision, accessView(job, s), accessCaps(job, s))) return;
            AccessRow before;
            bool had;
            foreach (r; s.rows)
                if (job.same(r.mask, account)) { before = r; had = true; break; }
            if (removing) {
                if (!had) { job.txn.complete(ServiceStatus.stale, "entry_absent"); return; }
                remove = before.flags;
            }
            // Only a fresh WHOIS proves an account that has no entry yet.
            if (!had && !targetNick.length) { job.reject("target_unverified"); return; }
            const self = job.same(account, job.txn.actor.account);
            // flags.c: without +f only one's own entry, only entirely, only as `-*`.
            const resign = removing && self && job.identified && s.statusRead
                && !(s.mine & (bit('F') | bit('f') | bit('b'))) && !(before.flags & (bit('F') | bit('b')));
            if (!resign) {
                if (!job.permitted(accessCap(job.identified, s))) return;
                const why = accessRefusal(s, self, before.flags, add, remove);
                if (why.length) { job.reject(why); return; }
                s.roles = rolesOf(job.txn.serviceFact(FACT_ROLES));
                if (add & ~grantable(s, prefixModes(job.txn), true)) { job.reject("unknown_flag"); return; }
            }
            const wanted = (before.flags | add) & ~remove;
            const subject = had ? before.mask : account;
            const wire = resign ? "-*" : flagsWire(add & ~before.flags, remove & before.flags);
            verifyServicesTarget(job.txn, account, targetNick, (bool targetOk) {
                if (!targetOk) return;
                job.write("FLAGS " ~ job.channel ~ " " ~ subject ~ " " ~ wire, ServiceFrameKind.ordinary,
                        (ServiceFrame w) {
                    auto details = job.txn.details(w.lines);
                    if (!frameComplete(w)) { job.incomplete(w, details); return; }
                    auto ack = classify(servicePlainLines(w), FLAGS_RULES, job.channel, job.same);
                    // A nick grouped to someone else would be named here.
                    const named = ack.state != AckState.accepted
                        || (ack.caps.length == 3 && job.same(ack.caps[1], subject));
                    // Giving up one's own flags changes what STATUS and FLAGS answer.
                    job.read(s, Part.status | Part.flags, (Channel now, ServiceFrame f) {
                        if (!frameComplete(f) || now.unrecognised) { job.unread(ack, details); return; }
                        if (!now.listRead) {
                            // Without +A the list is closed to us, but STATUS still tells our own flags.
                            if (self && now.statusRead && ack.state == AckState.accepted && now.mine == wanted)
                                job.txn.complete(ServiceStatus.confirmed, "", accessView(job, now),
                                    accessRevision(job, now), accessCaps(job, now), details);
                            else job.unread(ack, details);
                            return;
                        }
                        Flags after;
                        foreach (r; now.rows) if (job.same(r.mask, subject)) { after = r.flags; break; }
                        now.roles = s.roles;
                        job.finish(ack, named && after == wanted, accessView(job, now), accessRevision(job, now),
                            accessCaps(job, now), details);
                    });
                });
            });
        });
    }
}

// ── Mode lock ─────────────────────────────────────────────────────────────

/// INFO's lock can lose its end on a full IRC line from here on.
private enum size_t LOCK_TEXT_SAFE = 350;
/// set_mlock.c: 23 key bytes in both releases, 350 for any other value.
private enum size_t KEY_MAX = 23;
private enum size_t LOCK_PARAM_MAX = 350;

private char modeType(string chanmodes, char mode) {
    const groups = chanmodes.split(',');
    if (groups.length < 4) return 0;
    foreach (i, g; groups[0 .. 4]) if (g.canFind(mode)) return cast(char) ('A' + i);
    return 0;
}

/// `+ntlk-s 10 *`: a value for each locked-on mode that takes one.
private bool parseLocks(string text, string chanmodes, out Lock[] locks) {
    const w = words(text);
    if (!w.length) return true;
    size_t used = 1;
    bool adding, signed;
    foreach (char c; w[0]) {
        if (c == '+' || c == '-') { adding = c == '+'; signed = true; continue; }
        const type = modeType(chanmodes, c);
        if (!signed || !type) return false;
        auto l = Lock(adding, c);
        if (adding && type != 'D') {
            if (used >= w.length) return false;
            l.param = w[used++];
            if (c == 'k') l.param = "";
        }
        locks ~= l;
    }
    return used == w.length;
}

/// Applies a reviewed change to the whole lock, because services only take the
/// whole lock. "" and the command argument, or why not.
private string planLocks(const Lock[] current, string change, string modes, string chanmodes, string prefixes,
        size_t keyLimit, out Lock[] planned, out string wire) {
    const w = words(modes);
    if (!w.length) return "empty_change";
    size_t used = 1;
    bool adding = true;
    Lock[] asked;
    foreach (char c; w[0]) {
        if (c == '+' || c == '-') { adding = c == '+'; continue; }
        if (!isAlpha(c)) return "invalid_mode";
        if (prefixes.canFind(c)) return "status_mode_unsupported";
        const type = modeType(chanmodes, c);
        if (!type) return "unknown_mode";
        if (type == 'A') return "list_mode_unsupported";
        if (asked.any!(l => l.mode == c)) return "duplicate_mode";
        auto l = Lock(adding, c);
        if (change == "remove") {
            if (!current.any!(o => o.mode == c && o.adding == adding)) return "lock_absent";
        } else if (adding && type != 'D') {
            if (used >= w.length) return "missing_parameter";
            l.param = w[used++];
            if (c == 'k' && (l.param.length > keyLimit || l.param[0] == ':' || l.param.canFind(',')))
                return "invalid_parameter";
            if (c == 'l' && (!isNumber(l.param) || l.param[0] == '0')) return "invalid_parameter";
            if (l.param.length > LOCK_PARAM_MAX) return "invalid_parameter";
        }
        asked ~= l;
    }
    if (!asked.length) return "empty_change";
    if (used != w.length) return "unexpected_parameter";
    // `*` stands for a key we cannot repeat: leaving it out would drop it.
    const keyLocked = current.any!(l => l.mode == 'k' && l.adding);
    if (keyLocked && !asked.any!(l => l.mode == 'k')) return "key_lock_hidden";
    if (change != "set")
        foreach (l; current) if (!asked.any!(o => o.mode == l.mode)) planned ~= l;
    if (change != "remove") planned ~= asked;
    // A key is always sent as a change: whether it is the same one is unknown.
    if (sameLocks(planned, current) && !asked.any!(l => l.mode == 'k' && l.adding)) return "unchanged";
    string values;
    foreach (sign; [true, false]) {
        if (!planned.any!(l => l.adding == sign)) continue;
        wire ~= sign ? '+' : '-';
        foreach (l; planned) {
            if (l.adding != sign) continue;
            wire ~= l.mode;
            if (l.param.length) values ~= " " ~ l.param;
        }
    }
    // Never without an argument: 7.x then reads the previous command's.
    wire = wire.length ? wire ~ values : "+";
    return "";
}

/// Keys compare by presence only.
private bool sameLocks(const Lock[] a, const Lock[] b) {
    bool within(const Lock[] x, const Lock[] y) {
        return x.all!(l => y.any!(o => o.adding == l.adding && o.mode == l.mode
            && (l.mode == 'k' || o.param == l.param)));
    }
    return a.length == b.length && within(a, b) && within(b, a);
}

private Json locksView(const ref Channel s, const Lock[] locks) {
    auto j = Json.emptyObject;
    j["kind"] = Json("modeLocks");
    j["provider"] = Json("atheme");
    j["channel"] = Json(s.name);
    j["registered"] = Json(s.registered);
    auto rows = Json.emptyArray;
    foreach (l; locks) {
        auto o = Json.emptyObject;
        o["mode"] = Json([l.mode].idup);
        o["adding"] = Json(l.adding);
        if (l.param.length) o["parameter"] = Json(l.param);
        o["sensitive"] = Json(l.mode == 'k');
        rows ~= o;
    }
    j["locks"] = rows;
    return j;
}

private Json locksCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelModeLockList, Cap("allowed"));
    putCap(caps, ServiceAction.channelModeLockChange,
        flagCap(job.identified, job.offered("SET MLOCK"), s, bit('s')));
    return caps;
}

/// The whole lock from INFO, or why it is not known.
private string locksOf(Job job, const ref Channel s, out Lock[] locks) {
    const chanmodes = job.txn.isupport("CHANMODES");
    if (chanmodes.split(',').length < 4) return "chanmodes_unknown";
    if (s.lockCut || s.lockText.length >= LOCK_TEXT_SAFE) return "mode_lock_incomplete";
    return parseLocks(s.lockText, chanmodes, locks) ? "" : "unrecognised_reply";
}

private final class LockListOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, Part.info | Part.status | Part.commands, (Channel s) {
            Lock[] locks;
            const why = locksOf(job, s, locks);
            if (why.length) { job.txn.complete(ServiceStatus.unconfirmed, why); return; }
            auto view = locksView(s, locks);
            job.txn.complete(ServiceStatus.confirmed, "", view, servicesRevision(job.txn, view), locksCaps(job, s));
        });
    }
}

private immutable Rule[] LOCK_RULES = [
    Rule("The MLOCK for %s has been set to %s."),
    Rule("The MLOCK for %s has been removed."),
    Rule("You need to specify a value for mode +%s.", "missing_parameter"),
    Rule("MLOCK key is too long (%s).", "invalid_parameter"),
    Rule("MLOCK key contains invalid characters.", "invalid_parameter"),
    Rule("You must specify a positive integer for limit.", "invalid_parameter"),
    Rule("Invalid value %s for mode +%s.", "invalid_parameter"),
    Rule("You may only alter +%s modes.", "mode_not_permitted"),
];

private final class LockChangeOperation : AthemeOperation {
    override void start(Job job) {
        const change = serviceParam(job.txn, "change");
        const modes = serviceParam(job.txn, "modes");
        job.read(Channel.init, Part.info | Part.status, (Channel s) {
            Lock[] locks;
            const unknown = locksOf(job, s, locks);
            if (unknown.length) { job.txn.complete(ServiceStatus.unavailable, unknown); return; }
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, locksView(s, locks)))) return;
            if (!job.permitted(flagCap(job.identified, job.offered("SET MLOCK"), s, bit('s')))) return;
            const advertised = job.txn.isupport("KEYLEN");
            const keyLimit = isNumber(advertised) && advertised.to!size_t < KEY_MAX ? advertised.to!size_t : KEY_MAX;
            Lock[] planned;
            string wire;
            const why = planLocks(locks, change, modes, job.txn.isupport("CHANMODES"), prefixModes(job.txn), keyLimit,
                planned, wire);
            if (why.length) {
                job.txn.complete(why == "lock_absent" ? ServiceStatus.stale : ServiceStatus.rejected, why);
                return;
            }
            // No raw text in any outcome: a refusal can quote the key.
            job.write("SET " ~ job.channel ~ " MLOCK " ~ wire, ServiceFrameKind.ordinary, (ServiceFrame w) {
                if (!frameComplete(w)) { job.incomplete(w, null); return; }
                auto ack = classify(servicePlainLines(w), LOCK_RULES, job.channel, job.same);
                job.read(s, Part.info, (Channel now, ServiceFrame f) {
                    Lock[] after;
                    if (!frameComplete(f) || now.unrecognised || !now.infoRead || locksOf(job, now, after).length) {
                        job.unread(ack, null);
                        return;
                    }
                    auto view = locksView(now, after);
                    job.finish(ack, now.registered && sameLocks(after, planned), view,
                        servicesRevision(job.txn, view), locksCaps(job, now), null);
                });
            });
        });
    }
}

// ── AKICK ─────────────────────────────────────────────────────────────────

/// Longest `nick!user@host` that `validhostmask` accepts in both releases (7.2:
/// 32 + 12 + 64 + 1). `pretty_mask` returns an accepted mask untouched, however
/// long its parts are; only a refused one is cut part by part.
private enum size_t MASK_MAX = 109;
/// The shorter release's NICKLEN: a longer bare name would be cut.
private enum size_t NAME_MAX = 32;

/// The entry `mask` will create, or why it is refused. A bare name is an
/// account or nick; `user@host` gets the `*!` services would add.
private string banMask(string mask, out string exact) {
    if (mask.canFind('#')) return "realname_mask_unsupported";
    if (!mask.length || "$!=?,-:@".canFind(mask[0]) || mask.canFind('\\')) return "invalid_mask";
    if (!mask.canFind('@')) {
        if (mask.any!(ch => "!*?.:/".canFind(ch))) return "invalid_mask";
        if (mask.length > NAME_MAX) return "mask_too_long";
        exact = mask;
        return "";
    }
    exact = mask.canFind('!') ? mask : "*!" ~ mask;
    const bang = exact.indexOf('!');
    const at = exact.indexOf('@');
    if (bang <= 0 || at <= bang + 1 || at + 1 >= exact.length || exact[bang + 1 .. $].canFind('!')
            || exact[at + 1 .. $].canFind('@') || exact.canFind("**") || exact.canFind("*?*")) return "invalid_mask";
    if (exact.length > MASK_MAX) return "mask_too_long";
    if (exact.all!(ch => "*?.:!@".canFind(ch))) return "mask_too_broad";
    return "";
}

private Json akickView(const ref Channel s) {
    auto j = Json.emptyObject;
    j["kind"] = Json("channelAkicks");
    j["provider"] = Json("atheme");
    j["channel"] = Json(s.name);
    j["registered"] = Json(s.registered);
    auto rows = Json.emptyArray;
    foreach (r; s.akicks) {
        auto o = Json.emptyObject;
        o["id"] = Json(r.number.to!string);
        o["mask"] = Json(r.mask);
        if (r.reason.length) o["reason"] = Json(r.reason);
        rows ~= o;
    }
    j["entries"] = rows;
    return j;
}

private Json akickCaps(Job job, const ref Channel s) {
    auto caps = Json.emptyObject;
    putCap(caps, ServiceAction.channelAkickList, !s.akickRefusal.length ? Cap("allowed")
        : Cap(s.akickRefusal == "module_unavailable" ? "unsupported" : "denied", s.akickRefusal));
    const cap = akickCap(job, s);
    putCap(caps, ServiceAction.channelAkickAdd, cap);
    putCap(caps, ServiceAction.channelAkickRemove, cap);
    return caps;
}

private Cap akickCap(Job job, const ref Channel s) {
    // The list came from the same command.
    const offered = s.akicksRead ? Offered.yes
        : s.akickRefusal == "module_unavailable" ? Offered.no : job.offered("AKICK");
    return flagCap(job.identified, offered, s, bit('f') | bit('r'));
}

/// Answers the request when a registered channel's list was refused.
private bool akicksUsable(Job job, const ref Channel s) {
    if (!s.registered || s.akicksRead) return true;
    job.txn.complete(s.akickRefusal == "module_unavailable" ? ServiceStatus.unavailable : ServiceStatus.rejected,
        s.akickRefusal, Json.undefined, "", akickCaps(job, s));
    return false;
}

private final class AkickListOperation : AthemeOperation {
    override void start(Job job) {
        job.read(Channel.init, Part.info | Part.status | Part.akick, (Channel s) {
            if (!akicksUsable(job, s)) return;
            auto view = akickView(s);
            job.txn.complete(ServiceStatus.confirmed, "", view, servicesRevision(job.txn, view), akickCaps(job, s));
        });
    }
}

private immutable Rule[] AKICK_ADD_RULES = [
    Rule("AKICK on %s was successfully added to the AKICK list for %s."),
    Rule("The more general mask %s is already on the AKICK list for %s", "already_covered"),
    Rule("%s is already on the AKICK list for %s", "already_exists"),
    Rule("%s already has flags %s on %s", "target_has_access"),
    Rule("%s is neither a nickname nor a hostmask.", "invalid_mask"),
    Rule("Channel %s access list is full.", "list_full"),
];

private immutable Rule[] AKICK_DEL_RULES = [
    Rule("%s has been removed from the AKICK list for %s."),
    Rule("%s is not on the AKICK list for %s, however %s is.", "entry_absent"),
    Rule("%s is not on the AKICK list for %s.", "entry_absent"),
];

private final class AkickChangeOperation : AthemeOperation {
    private bool adding;

    this(bool adding) { this.adding = adding; }

    override void start(Job job) {
        string mask;
        if (adding) {
            const why = banMask(serviceParam(job.txn, "mask"), mask);
            if (why.length) { job.reject(why); return; }
        }
        const entry = serviceParam(job.txn, "entry");
        const reason = serviceParam(job.txn, "reason").strip;
        job.read(Channel.init, Part.info | Part.status | Part.akick, (Channel s) {
            if (!akicksUsable(job, s)) return;
            if (!requireServicesRevision(job.txn, servicesRevision(job.txn, akickView(s)))) return;
            if (!job.permitted(akickCap(job, s))) return;
            // By mask only: numbers move when somebody else edits the list.
            bool listed;
            foreach (r; s.akicks)
                if (job.same(r.mask, adding ? mask : entry)) { listed = true; if (!adding) mask = r.mask; break; }
            if (adding && listed) { job.reject("already_exists"); return; }
            if (!adding && !listed) { job.txn.complete(ServiceStatus.stale, "entry_absent"); return; }
            // `!P` is explicit: no network default expiry, and a reason which
            // starts with `!T` stays a reason.
            const body = "AKICK " ~ job.channel ~ (adding ? " ADD " ~ mask ~ " !P" ~ (reason.length ? " " ~ reason : "")
                : " DEL " ~ mask);
            job.write(body, ServiceFrameKind.ordinary, (ServiceFrame w) {
                auto details = job.txn.details(w.lines);
                if (!frameComplete(w)) { job.incomplete(w, details); return; }
                auto ack = classify(servicePlainLines(w), adding ? AKICK_ADD_RULES : AKICK_DEL_RULES, job.channel,
                    job.same);
                // A bare name is stored as its account, or as `name!*@*`.
                auto stored = mask;
                bool named = true;
                if (ack.state == AckState.accepted) {
                    if (adding && !mask.canFind('@')) stored = ack.caps[0];
                    else named = job.same(ack.caps[0], mask);
                }
                job.read(s, Part.akick, (Channel now, ServiceFrame f) {
                    if (!frameComplete(f) || now.unrecognised || !now.akicksRead) { job.unread(ack, details); return; }
                    const present = now.akicks.any!(r => job.same(r.mask, stored));
                    auto view = akickView(now);
                    job.finish(ack, named && present == adding, view, servicesRevision(job.txn, view),
                        akickCaps(job, now), details);
                });
            });
        });
    }
}

// ── Registration ──────────────────────────────────────────────────────────

/// Adds the Atheme adapter of every channel* action. Each answers only for an
/// Atheme ChanServ, so Anope networks keep theirs.
void registerAthemeChannelOperations() {
    registerServicesOperation(ServiceAction.channelInfo, new InfoOperation);
    registerServicesOperation(ServiceAction.channelRegister, new RegisterOperation);
    registerServicesOperation(ServiceAction.channelAccessList, new AccessListOperation);
    registerServicesOperation(ServiceAction.channelAccessSet, new AccessChangeOperation(false));
    registerServicesOperation(ServiceAction.channelAccessRemove, new AccessChangeOperation(true));
    registerServicesOperation(ServiceAction.channelTopicSet, new TopicOperation);
    registerServicesOperation(ServiceAction.channelTopicLock, new ToggleOperation(true));
    registerServicesOperation(ServiceAction.channelKeepTopic, new ToggleOperation(false));
    registerServicesOperation(ServiceAction.channelModeLockList, new LockListOperation);
    registerServicesOperation(ServiceAction.channelModeLockChange, new LockChangeOperation);
    registerServicesOperation(ServiceAction.channelAkickList, new AkickListOperation);
    registerServicesOperation(ServiceAction.channelAkickAdd, new AkickChangeOperation(true));
    registerServicesOperation(ServiceAction.channelAkickRemove, new AkickChangeOperation(false));
}
