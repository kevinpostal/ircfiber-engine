/// How many connections each exit address carries to one IRC network, shared by
/// every PersistentIRCClient in the process and counted from the start of a dial
/// to the end of the connection.
///
/// IRC networks limit connections per address and answer one too many by banning
/// the address. Everyone on it then moves to the next exit, where the same
/// happens again. All state is behind one lock; callers never touch the table
/// directly.
module ircfiber.irc.exit_share;

import ircfiber.netaddr : canonicalHost;

/// Connections to one IRC network after which an exit is only used when every
/// other route is as full. Undernet bans the address at five, and strangers use
/// the VPN exits too.
enum int EXIT_SHARE_MAX = 3;

private __gshared int[string] gShares;
private __gshared Object gLock;

shared static this() { gLock = new Object(); }

private string key(string ircNetwork, string exit) @safe pure nothrow { return ircNetwork ~ "|" ~ exit; }

/// Counts one more connection to `ircNetwork` through `exit`.
void enterExit(string ircNetwork, string exit) {
    const k = key(ircNetwork, exit);
    synchronized (gLock) gShares[k] = gShares.get(k, 0) + 1;
}

/// Undoes one `enterExit`.
void leaveExit(string ircNetwork, string exit) {
    const k = key(ircNetwork, exit);
    synchronized (gLock) {
        const left = gShares.get(k, 0) - 1;
        if (left > 0) gShares[k] = left;
        else gShares.remove(k);
    }
}

/// Connections to `ircNetwork` through `exit`, those being set up included.
int exitShare(string ircNetwork, string exit) {
    const k = key(ircNetwork, exit);
    synchronized (gLock) return gShares.get(k, 0);
}

/// The part of the name that the servers of one IRC network have in common:
/// "undernet.org" for irc.undernet.org and zorro.us.ix.undernet.org. Grouping
/// too much only spreads connections further than needed.
string ircNetworkOf(string host) @safe pure {
    import std.algorithm.searching : all, canFind;
    import std.array : join, split;
    import std.ascii : isDigit;

    const name = canonicalHost(host);
    const labels = name.split(".");
    if (labels.length < 3 || name.canFind(':') || labels[$ - 1].all!isDigit) return name; // short, or an address
    // irc.example.co.uk shares example.co.uk, not co.uk.
    const registry = labels[$ - 1].length == 2
        && ["ac", "co", "com", "edu", "gov", "net", "org"].canFind(labels[$ - 2]);
    return labels[$ - (registry ? 3 : 2) .. $].join(".");
}

@("exit share: counts per IRC network and exit until the last connection ends")
unittest {
    enum exit = "se-sto";
    enterExit("a.example", exit);
    enterExit("a.example", exit);
    enterExit("b.example", exit);
    assert(exitShare("a.example", exit) == 2 && exitShare("b.example", exit) == 1);
    assert(exitShare("a.example", "direct") == 0);
    leaveExit("a.example", exit);
    assert(exitShare("a.example", exit) == 1);
    leaveExit("a.example", exit);
    leaveExit("a.example", exit); // one too many must not go below zero
    enterExit("a.example", exit);
    assert(exitShare("a.example", exit) == 1);
    leaveExit("a.example", exit);
    leaveExit("b.example", exit);
}

@("exit share: servers of one IRC network count together")
unittest {
    foreach (host; ["irc.undernet.org", "zorro.us.ix.undernet.org", "IRC6.Undernet.org.", "undernet.org"])
        assert(ircNetworkOf(host) == "undernet.org", host);
    assert(ircNetworkOf("irc.au.libera.chat") == ircNetworkOf("irc.libera.chat"));
    assert(ircNetworkOf("irc.one.co.uk") == "one.co.uk" && ircNetworkOf("irc.two.co.uk") == "two.co.uk");
    assert(ircNetworkOf("co.uk") == "co.uk");
    assert(ircNetworkOf("irc.de.net") == "de.net");
    assert(ircNetworkOf("192.0.2.7") == "192.0.2.7" && ircNetworkOf("2001:db8::7") == "2001:db8::7");
    assert(ircNetworkOf("localhost") == "localhost" && ircNetworkOf("") == "");
}
