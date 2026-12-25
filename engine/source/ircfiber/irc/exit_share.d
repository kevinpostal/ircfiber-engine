/// How many connections each exit address carries to one IRC network, shared by
/// every PersistentIRCClient in the process and counted from the start of a dial
/// to the end of the connection.
///
/// IRC networks limit connections per address and answer one too many by banning
/// the address. Everyone on it then moves to the next exit, where the same
/// happens again. All state is behind one lock; callers never touch the table
/// directly.
module ircfiber.irc.exit_share;

import ircfiber.irc.connection_limits : budgetExit, defaultExitLimit, ircNetworkOf, sameAddress;
import ircfiber.netaddr : canonicalHost;
import ircfiber.default_network : DEFAULT_FIBER_HOST;

/// The platform's own ircd is not an external bouncer destination.
string limitedNetwork(string host) {
    return canonicalHost(host) == canonicalHost(DEFAULT_FIBER_HOST) ? "" : ircNetworkOf(host);
}

/// IRC network → exit address → connections.
private __gshared int[string][string] gShares;
private __gshared Object gLock;

shared static this() { gLock = new Object(); }

/// Caller holds gLock.
private int countLocked(string ircNetwork, string exit) {
    int count;
    if (auto exits = ircNetwork in gShares)
        foreach (other, connections; *exits) if (sameAddress(other, exit)) count += connections;
    return count;
}

/// Reserve before any yielding admission or transport call. Existing sockets
/// use enterExit instead: a reduced limit must never evict them.
bool tryEnterExit(string network, string exit) {
    if (!network.length) return true;
    exit = budgetExit(exit);
    synchronized (gLock) {
        if (countLocked(network, exit) >= defaultExitLimit) return false;
        gShares[network][exit]++;
        return true;
    }
}

/// Counts one more connection to `ircNetwork` through `exit`.
void enterExit(string ircNetwork, string exit) {
    if (!ircNetwork.length) return;
    synchronized (gLock) gShares[ircNetwork][budgetExit(exit)]++;
}

/// Undoes one `enterExit`.
void leaveExit(string ircNetwork, string exit) {
    exit = budgetExit(exit);
    synchronized (gLock) {
        auto exits = ircNetwork in gShares;
        auto count = exits is null ? null : exit in *exits;
        if (count is null) return;
        if (--*count > 0) return;
        (*exits).remove(exit);
        if (!exits.length) gShares.remove(ircNetwork);
    }
}

/// Connections to `ircNetwork` that count against `exit`, those being set up
/// included.
int exitShare(string ircNetwork, string exit) {
    exit = budgetExit(exit);
    synchronized (gLock) return countLocked(ircNetwork, exit);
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

@("exit share: an exit's two addresses have three places each, a dial by name takes one on both")
unittest {
    enum network = "families.example";
    foreach (exit; ["se-sto/ipv4", "se-sto/ipv6"]) {
        foreach (_; 0 .. defaultExitLimit) assert(tryEnterExit(network, exit));
        assert(!tryEnterExit(network, exit));
    }
    assert(!tryEnterExit(network, "se-sto") && tryEnterExit(network, "de-ber"));
    assert(exitShare(network, "de-ber/ipv4") == 1 && exitShare(network, "de-ber/ipv6") == 1);
    foreach (exit; ["se-sto/ipv4", "se-sto/ipv6", "de-ber"])
        while (exitShare(network, exit)) leaveExit(network, exit);
    assert(network !in gShares);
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
