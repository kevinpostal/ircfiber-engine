/**
 * Flood shedding for live channel chatter.
 *
 * Every platform user in a channel receives its own copy of each line and the
 * processor persists every copy (about 1,000 events/s in total). On 2026-12-20
 * a 150 line/s paste in #ircfiber (170 members, ~160 of them platform users)
 * filled the processor shards; a full shard blocks the dispatcher and with it
 * every producer, the holder's per-session relay queues overflowed, and it
 * detached ~540 relays under `relay_pressure`. Every user saw a disconnect,
 * then the NAMES/WHO re-baseline of each rebind multiplied the load again.
 *
 * Channel PRIVMSG/NOTICE/TAGMSG from other users is the one stream that can be
 * dropped without corrupting state. A session drops a channel's chatter only
 * while that channel floods (more than CHATTER_FLOOD_LINES within one
 * CHATTER_WINDOW_MS window) AND the owner's processor shard is near full, and
 * reports the count once the flood is over. Readers keep draining the holder,
 * so a flood costs flood lines, never the connection.
 */
module ircfiber.irc.chatter_shed;

import std.algorithm.searching : canFind;

/// Lines of one channel within one window from which the channel floods.
enum uint CHATTER_FLOOD_LINES = 5;
enum long CHATTER_WINDOW_MS = 1_000;

/// Lines of one channel dropped since the last report.
struct ShedReport {
    string channel;
    size_t lines;
}

/// Per-session shedding state, keyed by channel.
struct ChatterShedder {
    private struct Window {
        long startMs;
        uint lines;
        size_t shed;
        long lastShedMs;
    }
    private Window[string] windows;
    private size_t unreported;

    /// Whether to drop this live line. `congested`: the owner's processor
    /// shard is near full.
    bool shed(string channel, string command, string tagsJson, long nowMs, bool congested) {
        if (!isChannelChatter(channel, command)) return false;
        auto w = channel in windows;
        if (w is null) {
            windows[channel] = Window(nowMs, 1);
            return false;
        }
        if (nowMs - w.startMs >= CHATTER_WINDOW_MS) {
            w.startMs = nowMs;
            w.lines = 0;
        }
        ++w.lines;
        if (!congested || w.lines <= CHATTER_FLOOD_LINES || mustKeep(tagsJson)) return false;
        if (w.shed++ == 0) ++unreported;
        w.lastShedMs = nowMs;
        return true;
    }

    @property bool reportsPending() const pure nothrow @safe @nogc { return unreported > 0; }

    /// Takes the drop counts of channels that have shed nothing for a full
    /// window (the flood is over or the shard drained), clearing them.
    ShedReport[] takeReports(long nowMs) {
        ShedReport[] reports;
        foreach (channel, ref w; windows) {
            if (w.shed == 0 || nowMs - w.lastShedMs < CHATTER_WINDOW_MS) continue;
            reports ~= ShedReport(channel, w.shed);
            w.shed = 0;
            --unreported;
        }
        return reports;
    }
}

private bool isChannelChatter(string channel, string command) pure nothrow @safe @nogc {
    return channel.length > 1 && (channel[0] == '#' || channel[0] == '&')
        && (command == "PRIVMSG" || command == "NOTICE" || command == "TAGMSG");
}

/// Our own messages (echoes) and requested history are never shed.
private bool mustKeep(string tagsJson) pure @safe {
    return tagsJson.canFind(`"self_echo"`) || tagsJson.canFind(`"labeled_echo"`)
        || tagsJson.canFind(`"batch":"chathistory"`);
}

unittest {
    ChatterShedder s;
    const t = 1_000_000L;
    // Up to the flood rate nothing is shed, even with the shard congested.
    foreach (i; 0 .. CHATTER_FLOOD_LINES) assert(!s.shed("#c", "PRIVMSG", "{}", t, true));
    // Past it, lines are shed only while the shard is congested.
    assert(!s.shed("#c", "PRIVMSG", "{}", t, false));
    assert(s.shed("#c", "PRIVMSG", "{}", t, true));
    // Own echoes, requested history, private messages and state changes are kept.
    assert(!s.shed("#c", "PRIVMSG", `{"self_echo":"true"}`, t, true));
    assert(!s.shed("#c", "PRIVMSG", `{"batch":"chathistory"}`, t, true));
    assert(!s.shed("Zodiac", "PRIVMSG", "{}", t, true));
    assert(!s.shed("#c", "JOIN", "{}", t, true));
    assert(s.shed("#c", "TAGMSG", "{}", t, true));
    // The count is reported once, after the channel has shed nothing for a window.
    assert(s.reportsPending);
    assert(s.takeReports(t + CHATTER_WINDOW_MS - 1).length == 0);
    auto reports = s.takeReports(t + CHATTER_WINDOW_MS);
    assert(reports.length == 1 && reports[0].channel == "#c" && reports[0].lines == 2);
    assert(!s.reportsPending && s.takeReports(t + 10 * CHATTER_WINDOW_MS).length == 0);
    // A new window starts the rate over.
    assert(!s.shed("#c", "PRIVMSG", "{}", t + CHATTER_WINDOW_MS, true));
}
