/// Addresses of the servers that are dialed by address instead of by name, so
/// that an exit's IPv4 and IPv6 places can be told apart (connection_limits.d).
/// All state belongs to the event-loop thread.
module ircfiber.irc.server_addresses;

import core.time : Duration, hours, minutes, MonoTime, msecs, seconds;
import ircfiber.netaddr : canonicalHost, isPublicUnicast;
import std.algorithm : all, canFind;
import vibe.core.core : sleep;
import vibe.core.log : logWarn;

/// What to dial for one server, by family. Empty: dial its name.
struct ServerAddresses {
    string[] ipv6, ipv4;

    string[] families() const @safe pure nothrow {
        string[] found;
        if (ipv6.length) found ~= "ipv6";
        if (ipv4.length) found ~= "ipv4";
        return found;
    }

    const(string)[] of(string family) const @safe pure nothrow @nogc {
        return family == "ipv6" ? ipv6 : family == "ipv4" ? ipv4 : null;
    }
}

/// "ipv4" or "ipv6"; "" for no address.
string addressFamily(string address) @safe pure nothrow @nogc {
    foreach (char c; address) if (c == ':') return "ipv6";
    return address.length ? "ipv4" : "";
}

/// Public addresses of `host`. When it has no IPv6 address, those of
/// `ipv6Name` are used, which lists the network's IPv6 servers. A name that does
/// not resolve has no addresses at all. Waits for DNS up to `wait` per name.
ServerAddresses serverAddresses(string host, string ipv6Name, Duration wait = 5.seconds) {
    ServerAddresses found;
    foreach (address; addressesOf(host, wait))
        if (addressFamily(address) == "ipv6") found.ipv6 ~= address;
        else found.ipv4 ~= address;
    if (found.ipv4.length && !found.ipv6.length && ipv6Name.length)
        foreach (address; addressesOf(ipv6Name, wait))
            if (addressFamily(address) == "ipv6") found.ipv6 ~= address;
    return found;
}

private struct Answer {
    string[] addresses;
    /// Not asked again before this.
    MonoTime until;
}
private Answer[string] answers;
private bool[string] lookups;

/// An answer up to ten minutes old, a new one, or the old one if there is none.
/// After waiting for DNS in vain, dials don't wait for that name again for 30 s.
private const(string)[] addressesOf(string name, Duration wait) {
    import std.parallelism : task;
    name = canonicalHost(name);
    const start = MonoTime.currTime;
    if (name in lookups) {
        // Everyone who connects at the same moment shares the first one's lookup.
        while (name in lookups && MonoTime.currTime - start < wait) sleep(10.msecs);
        return answers.get(name, Answer.init).addresses;
    }
    auto known = answers.get(name, Answer.init);
    if (start < known.until) return known.addresses;
    lookups[name] = true;
    scope(exit) lookups.remove(name);
    auto lookup = task!resolve(name);
    lookup.executeInNewThread();
    while (!lookup.done) {
        if (MonoTime.currTime - start >= wait) {
            answers[name] = Answer(known.addresses, MonoTime.currTime + 30.seconds);
            logWarn("No DNS answer for %s in %s, dialing without it", name, wait);
            return known.addresses;
        }
        sleep(10.msecs);
    }
    auto found = lookup.yieldForce;
    if (!found.length) return known.addresses;
    answers[name] = Answer(found, start + 10.minutes);
    return found;
}

/// Runs in its own thread. vibe.d's lookup will not do: it drops everything after
/// the 16th entry, at three entries per address, and a cancelled lookup can hand
/// its answer to the next one.
private string[] resolve(string name) {
    string[] found;
    try foreach (address; systemLookup(name))
        if (isPublicUnicast(address) && !found.canFind(address)) found ~= address;
    catch (Exception) {}
    return found;
}

version (unittest) version = ScriptedDns;
version (FiberMlsWireHarness) version = ScriptedDns;
version (ScriptedDns) {
    /// Tests never ask DNS. Names that are not listed do not resolve.
    __gshared string[][string] scriptedDns;
    __gshared Duration scriptedDnsDelay;

    private string[] systemLookup(string name) {
        import core.thread : Thread;
        Thread.sleep(scriptedDnsDelay);
        return scriptedDns.get(name, null);
    }

    void forgetServers() {
        answers = null;
        servers = null;
    }
} else private string[] systemLookup(string name) {
    import std.socket : getAddressInfo, SocketType;
    string[] found;
    foreach (info; getAddressInfo(name, SocketType.STREAM)) found ~= info.address.toAddrString();
    return found;
}

private struct Server {
    ulong lastUse;
    MonoTime failedAt;

    bool failedLately(MonoTime now) const @safe pure nothrow @nogc {
        return failedAt != MonoTime.init && now - failedAt < 1.hours;
    }
}
private Server[string] servers;
private ulong uses;

/// The address to dial next: the longest unused, those that failed within the
/// last hour behind all others. "" without addresses.
string nextServer(const(string)[] addresses, MonoTime now = MonoTime.currTime) {
    import std.typecons : tuple;
    string next;
    auto first = tuple(true, ulong.max);
    foreach (address; addresses) {
        const server = servers.get(address, Server.init);
        const rank = tuple(server.failedLately(now), server.lastUse);
        if (next.length && rank >= first) continue;
        first = rank;
        next = address;
    }
    if (next.length) servers.require(next).lastUse = ++uses;
    return next;
}

/// Records whether a dial reached the server.
void noteServer(string address, bool reached, MonoTime now = MonoTime.currTime) {
    if (address.length) servers.require(address).failedAt = reached ? MonoTime.init : now;
}

/// Is there no address left that has not failed within the last hour?
bool allFailed(const(string)[] addresses, MonoTime now = MonoTime.currTime) {
    return addresses.all!(address => servers.get(address, Server.init).failedLately(now));
}

version (ScriptedDns) @("server addresses: families, the network's IPv6 name, private answers and DNS failures")
unittest {
    scope(exit) { scriptedDns = null; scriptedDnsDelay = Duration.zero; forgetServers(); }
    scriptedDns = ["irc.a.example": ["192.0.2.1", "192.0.2.1", "10.0.0.1", "192.0.2.2"],
        "irc6.a.example": ["2001:db8::1", "fd00::1", "192.0.2.9"],
        "irc.b.example": ["192.0.2.3", "2001:db8::3"], "only6.example": ["2001:db8::4"]];
    auto a = serverAddresses("IRC.a.example.", "irc6.a.example");
    assert(a.ipv4 == ["192.0.2.1", "192.0.2.2"] && a.ipv6 == ["2001:db8::1"] && a.families == ["ipv6", "ipv4"]);
    assert(serverAddresses("irc.b.example", "irc6.a.example").ipv6 == ["2001:db8::3"], "its own IPv6 address wins");
    assert(serverAddresses("only6.example", "irc6.a.example").families == ["ipv6"]);
    assert(serverAddresses("typo.a.example", "irc6.a.example") == ServerAddresses.init,
        "a name that does not resolve leads to no other server");
    // An answer is used for ten minutes, and longer while DNS fails.
    scriptedDns = null;
    assert(serverAddresses("irc.a.example", "irc6.a.example") == a);
    foreach (ref answer; answers) answer.until -= 10.minutes;
    assert(serverAddresses("irc.a.example", "irc6.a.example") == a);
    // DNS that does not answer costs one wait per name, not one per dial, and
    // no other name is dialed without its addresses because of it.
    scriptedDnsDelay = 300.msecs;
    const start = MonoTime.currTime;
    foreach (_; 0 .. 6) {
        assert(serverAddresses("irc.a.example", "irc6.a.example", 20.msecs) == a);
        assert(serverAddresses("irc.new.example", "irc6.new.example", 20.msecs) == ServerAddresses.init);
    }
    assert(MonoTime.currTime - start < 300.msecs);
    scriptedDnsDelay = Duration.zero;
    scriptedDns = ["irc.c.example": ["192.0.2.4"]];
    assert(serverAddresses("irc.c.example", "irc6.c.example").families == ["ipv4"]);
}

@("server addresses: rotation keeps unreachable servers for last")
unittest {
    scope(exit) forgetServers();
    const now = MonoTime.currTime;
    const all = ["2001:db8::1", "2001:db8::2", "2001:db8::3"];
    foreach (address; all) assert(nextServer(all, now) == address);
    noteServer(all[0], false, now);
    assert(nextServer(all, now) == all[1] && nextServer(all, now) == all[2] && nextServer(all, now) == all[1]);
    assert(nextServer(all, now + 1.hours) == all[0], "an hour later it gets another chance");
    foreach (address; all) noteServer(address, false, now);
    assert(allFailed(all, now) && nextServer(all, now).length, "with none left, a failed one is tried");
    noteServer(all[2], true, now);
    assert(!allFailed(all, now) && nextServer(all, now) == all[2]);
    assert(nextServer(null) == "" && addressFamily("") == "");
    assert(addressFamily("192.0.2.1") == "ipv4" && addressFamily("2001:db8::1") == "ipv6");
}
