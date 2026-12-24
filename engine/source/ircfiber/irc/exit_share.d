/// How many connections each exit address carries to one IRC network, shared by
/// every PersistentIRCClient in the process and counted from the start of a dial
/// to the end of the connection.
///
/// IRC networks limit connections per address and answer one too many by banning
/// the address. Everyone on it then moves to the next exit, where the same
/// happens again. All state is behind one lock; callers never touch the table
/// directly.
module ircfiber.irc.exit_share;

import ircfiber.irc.connection_limits : budgetExit, defaultExitLimit, ircNetworkOf;
import ircfiber.netaddr : canonicalHost;
import ircfiber.default_network : DEFAULT_FIBER_HOST;

/// The platform's own ircd is not an external bouncer destination.
string limitedNetwork(string host) {
    return canonicalHost(host) == canonicalHost(DEFAULT_FIBER_HOST) ? "" : ircNetworkOf(host);
}

private __gshared int[string] gShares;
private __gshared Object gLock;

shared static this() { gLock = new Object(); }

private string key(string ircNetwork, string exit) @safe pure nothrow {
    return ircNetwork ~ "|" ~ budgetExit(exit);
}

/// Reserve before any yielding admission or transport call. Existing sockets
/// use enterExit instead: a reduced limit must never evict them.
bool tryEnterExit(string network, string exit) {
    if (!network.length) return true;
    const k = key(network, exit);
    synchronized (gLock) {
        const used = gShares.get(k, 0);
        if (used >= defaultExitLimit) return false;
        gShares[k] = used + 1;
        return true;
    }
}

/// Counts one more connection to `ircNetwork` through `exit`.
void enterExit(string ircNetwork, string exit) {
    if (!ircNetwork.length) return;
    const k = key(ircNetwork, exit);
    synchronized (gLock) gShares[k] = gShares.get(k, 0) + 1;
}

/// Undoes one `enterExit`.
void leaveExit(string ircNetwork, string exit) {
    if (!ircNetwork.length) return;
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
