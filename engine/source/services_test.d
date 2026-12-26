/// Actual-user services transport regression runner.
///
/// Two layers, every check named and printed:
///  1. `ServicesTransport` behaviour against a scripted host with a
///     controllable clock: admission, pin revalidation, fences, `+reply`
///     correlation, deadlines, asynchronous authentication ambiguity,
///     lifecycle cancellation, dedup, the epoch-bound write queue, effects
///     and the history/privacy interception rules.
///  2. The real `PersistentIRCClient` over a localhost fake ircd that
///     answers like an Anope pseudoclient (`servicesTransportWireChecks`):
///     typed request → live socket → fenced private frame → result.
///
/// Run with: `dub run --config=services-test` (from engine/engine).
module services_test;

import std.algorithm : any, canFind, endsWith, filter, startsWith;
import std.array : array;
import std.conv : to;
import std.stdio : stderr, writeln;
import std.string : indexOf;
import std.uni : icmp;
import std.uuid : randomUUID;

import vibe.data.json : Json, parseJsonString;

import ircfiber.irc.parser : parseIRCLineNamed;
import ircfiber.irc.services;
import ircfiber.irc.connection : servicesTransportWireChecks, servicesLegacyMetaChecks;
import ircfiber.irc.services_grammar : servicesGrammarChecks;
import ircfiber.irc.services_operation : servicesOperationChecks;
import ircfiber.irc.services_channel : channelServicesChecks;
import ircfiber.irc.services_staff : staffServicesChecks;
import ircfiber.models.irc_event : IRCRawEvent;
import ircfiber.services.config : ServicesConfig, ServicePin, ServiceId, ServicesProvider, managedServicesConfig;
import ircfiber.services.privacy : sensitiveServiceLine;
import ircfiber.services.protocol : ServicesRequest, ServicesResult, ServiceAction, ServiceStatus;

int passed;
int failed;

void ok(string name, bool cond) {
    if (cond) {
        ++passed;
        stderr.writeln("  ✓ ", name);
    } else {
        ++failed;
        stderr.writeln("  ✗ ", name);
    }
}

enum NET = "22222222-2222-4222-8222-222222222222";
enum SVC = ":NickServ!services@services.test ";

/// Scripted connection: clock, epoch, actor and the write side.
final class FakeHost : ServicesHost {
    long now = 1_700_000_000_000;
    string epoch = "11111111-1111-4111-8111-111111111111";
    string nick = "me";
    string socketId = "fake-socket";
    string[string] caps;
    ServicesActor who = ServicesActor(ServicesActorState.account, "acct");
    ServicesConfig cfg;
    string[] written;
    ServicesTransport t;
    bool paced;
    string adopted;
    int markers;

    long nowMs() { return now; }
    string liveEpoch() { return epoch; }
    bool hasCapability(string name) { return (name in caps) !is null; }
    string capabilityValue(string name) { auto p = name in caps; return p is null ? "" : *p; }
    string socketIdentity() { return socketId; }
    string ownNick() { return nick; }
    bool isOwnNick(string n) { return icmp(n, nick) == 0; }
    bool sameNick(string a, string b) { return icmp(a, b) == 0; }
    ServicesActor actor() { return who; }
    ServicesConfig servicesConfig() { return cfg; }
    string isupport(string) { return ""; }
    size_t lineLimit() { return 512; }
    size_t ownPrefixBytes() { return 30; }
    bool manualLinePending(string) { return false; }
    void wake() { if (!paced) drain(); }
    void drain() {
        for (;;) {
            auto l = t.nextWrite();
            if (!l.length) break;
            t.popWrite();
            written ~= l;
        }
    }
    void markerChanged() { ++markers; }
    void adoptOwnAccount(string a) { adopted = a; who = ServicesActor(ServicesActorState.account, a); }
    bool ownChannelStatus(string, out string p) { p = "@"; return true; }
    bool managed;
    bool managedNetwork() { return managed; }
}

/// Scriptable adapter: runs `specs` frames in order, then `finish`.
final class ScriptOp : ServicesOperation {
    ServiceFrameSpec[] specs;
    ServiceFrame[] frames;
    void delegate(ServicesTransaction, ServiceFrame[]) finish;
    bool throwOnRun;
    bool supports(const ref ServicesEndpoint ep) { return true; }
    void run(ServicesTransaction txn) {
        if (throwOnRun) throw new Exception("adapter bug");
        frames = null;
        next(txn, 0);
    }
    private void next(ServicesTransaction txn, size_t i) {
        if (i >= specs.length) {
            if (finish !is null) finish(txn, frames);
            return;
        }
        txn.frame(specs[i], (ServiceFrame f) {
            frames ~= f;
            next(txn, i + 1);
        });
    }
}

/// Primary HostServ/BotServ operation that reads NickServ through `frameOn`.
final class PeerOp : ServicesOperation {
    ServiceFrame got;
    bool supports(const ref ServicesEndpoint ep) { return true; }
    void run(ServicesTransaction txn) {
        txn.frameOn(ServiceId.nickServ, ServiceFrameSpec(["INFO me"]), (ServiceFrame f) {
            got = f;
            const ok_ = f.outcome == ServiceFrameOutcome.completed && f.lines.length > 0;
            txn.complete(ok_ ? ServiceStatus.confirmed : ServiceStatus.unconfirmed, ok_ ? "" : f.reason);
        });
    }
}

struct Rig {
    FakeHost host;
    ServicesTransport t;
    ServicesResult[] results;

    static Rig make(bool trusted = true) {
        Rig r;
        r.host = new FakeHost;
        if (trusted) {
            r.host.cfg = managedServicesConfig("services.test");
        }
        r.t = new ServicesTransport(r.host);
        r.host.t = r.t;
        return r;
    }

    ServicesRequest request(ServiceAction action, string params, string actor = "acct") {
        auto j = parseJsonString(`{"params":` ~ params ~ `}`);
        j["requestId"] = randomUUID().toString();
        j["action"] = action.to!string;
        j["expectedConnectionEpoch"] = host.epoch;
        j["expectedActorAccount"] = actor;
        return ServicesRequest.fromJson(j);
    }

    void run(ServicesRequest req) {
        t.execute(req, (ServicesResult r) { results ~= r; });
    }

    bool feed(string line, bool historical = false) {
        auto ev = parseIRCLineNamed(line, "net", NET);
        return t.intercept(ev, historical);
    }

    /// Answers the pending pin WHOIS and VERSION like a healthy NickServ.
    void verify(string host_ = "services.test", string server = "services.test", string nick = "NickServ",
            string versionText = "Anope-2.1.0 services.test") {
        feed(":s 311 me " ~ nick ~ " services " ~ host_ ~ " * :Services");
        feed(":s 312 me " ~ nick ~ " " ~ server ~ " :Anope");
        feed(":s 318 me " ~ nick ~ " :End of /WHOIS list.");
        feed(":" ~ nick ~ "!services@" ~ host_ ~ " NOTICE me :\x01VERSION " ~ versionText ~ "\x01");
    }

    /// Token of the n-th fence written (0-based), "" if none.
    string fence(size_t n) {
        size_t seen;
        foreach (l; host.written) {
            const at = l.indexOf("\x01PING ");
            if (at < 0) continue;
            if (seen++ == n) return l[at + 6 .. $ - 1];
        }
        return "";
    }

    void fenceReply(size_t n, string from = SVC, string to_ = "me") {
        feed(from ~ "NOTICE " ~ to_ ~ " :\x01PING " ~ fence(n) ~ "\x01");
    }

    ServicesResult last() { return results.length ? results[$ - 1] : ServicesResult.init; }
}

void transportChecks() {
    stderr.writeln("\n[services.transport] admission, trust, frames, lifecycle, privacy");
    auto op = new ScriptOp;
    registerServicesOperation(ServiceAction.accountInfo, op);
    registerServicesOperation(ServiceAction.accountIdentify, op);
    scope (exit) clearServicesOperations();
    void confirmIfReplied() {
        op.finish = (ServicesTransaction txn, ServiceFrame[] fs) {
            const replied = fs.length && fs[$ - 1].lines.length > 0;
            txn.complete(replied ? ServiceStatus.confirmed : ServiceStatus.unconfirmed, replied ? "" : "no_reply");
        };
    }
    confirmIfReplied();
    op.specs = [ServiceFrameSpec(["INFO acct"])];

    // ── admission ────────────────────────────────────────────────────
    {
        auto r = Rig.make();
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.host.epoch = "";
        r.run(q);
        ok("no live epoch answers unavailable/offline",
            r.last.status == ServiceStatus.unavailable && r.last.reasonCode == "offline");
    }
    {
        auto r = Rig.make(false);
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        ok("an external network with no approved pins is untrusted_endpoint, nothing written",
            r.last.reasonCode == "untrusted_endpoint" && r.host.written.length == 0);
        r.run(r.request(ServiceAction.memoList, `{}`));
        ok("an action without a registered adapter is adapter_unavailable", r.last.reasonCode == "adapter_unavailable");
        auto d = r.request(ServiceAction.discover, `{}`);
        r.run(d);
        ok("discovery WHOISes the seven conventional nicks",
            r.host.written.length == 7 && r.host.written[0] == "WHOIS NickServ" && r.host.written[6] == "WHOIS Global");
        r.feed(":s 311 me NickServ svc svc.example * :Nickname Services");
        r.feed(":s 312 me NickServ svc.example :Anope");
        ok("discovery WHOIS numerics are intercepted", r.feed(":s 318 me NickServ :End of /WHOIS list."));
        foreach (n; ["ChanServ", "BotServ", "MemoServ", "HostServ", "OperServ", "Global"]) {
            r.feed(":s 401 me " ~ n ~ " :No such nick");
            r.feed(":s 318 me " ~ n ~ " :End of /WHOIS list.");
        }
        r.feed(":NickServ!svc@svc.example NOTICE me :\x01VERSION Anope-2.0.20 svc.example\x01");
        ok("discovery returns WHOIS candidates as unpinned on an untrusted network",
            r.last.requestId == d.requestId && r.last.status == ServiceStatus.confirmed
            && r.last.data["services"]["nickserv"]["pin"].get!string == "unpinned"
            && r.last.data["services"]["nickserv"]["host"].get!string == "svc.example"
            && r.last.data["services"]["nickserv"]["version"].get!string == "Anope-2.0.20 svc.example"
            && r.last.data["services"]["global"]["pin"].get!string == "absent");
    }
    {
        auto r = Rig.make();
        r.host.who = ServicesActor(ServicesActorState.unknown, "");
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`, ""));
        ok("an unknown actor triggers a suppressed self-WHOIS", r.host.written == ["WHOIS me"]);
        r.feed(":s 311 me me ~m host * :Me");
        ok("the self-WHOIS 330 is intercepted", r.feed(":s 330 me me acct :is logged in as"));
        r.feed(":s 318 me me :End of /WHOIS list.");
        ok("a 330 account is adopted as the observed login", r.host.adopted == "acct");
        r.verify();
        ok("then the request proceeds to its own frame", r.fence(0).length > 0);
    }
    {
        auto r = Rig.make();
        r.host.who = ServicesActor(ServicesActorState.unknown, "");
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`, ""));
        r.feed(":s 311 me me ~m host * :Me");
        r.feed(":s 318 me me :End of /WHOIS list.");
        ok("no 330 leaves the actor unknown; the review still proceeds for a public read",
            r.host.adopted == "" && r.host.who.state == ServicesActorState.unknown
            && r.host.written.canFind("WHOIS NickServ"));
    }
    {
        auto r = Rig.make();
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`, "other");
        r.run(q);
        ok("a review for another account is stale/actor_changed", r.last.reasonCode == "actor_changed");
        auto e = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        e.expectedConnectionEpoch = randomUUID().toString();
        r.run(e);
        ok("a review from another epoch is stale/epoch_stale",
            r.last.status == ServiceStatus.stale && r.last.reasonCode == "epoch_stale");
    }

    // ── pins ─────────────────────────────────────────────────────────
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify("evil.example");
        ok("a WHOIS host differing from the pin is pin_mismatch, no command sent",
            r.last.reasonCode == "pin_mismatch" && !r.host.written.any!(l => l.canFind("INFO")));
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        ok("the mismatch blocks the service until review or reconnect", r.last.reasonCode == "pin_mismatch");
    }

    // ── a full frame with +reply correlation ─────────────────────────
    {
        auto r = Rig.make();
        // The adapter positively recognises one unsolicited notice.
        op.specs = [ServiceFrameSpec(["INFO acct"], ServiceFrameKind.ordinary, null,
            delegate (const ref ServiceReplyLine l) => l.plain.startsWith("You have a new memo"))];
        scope (exit) op.specs = [ServiceFrameSpec(["INFO acct"])];
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.run(q);
        r.verify();
        const start = r.fence(0);
        ok("the start fence goes to Nick@server with an ifsvc token",
            r.host.written[$ - 1] == "PRIVMSG NickServ@services.test :\x01PING " ~ start ~ "\x01");
        r.fenceReply(0, ":NickServ!evil@elsewhere ");
        r.fenceReply(0, SVC, "bob");
        ok("a fence reply from another prefix or to another recipient opens nothing",
            !r.host.written.canFind("PRIVMSG NickServ@services.test :INFO acct"));
        ok("the verified fence reply is intercepted", r.feed(SVC ~ "NOTICE me :\x01PING " ~ start ~ "\x01"));
        ok("then the command and the end fence leave, in order",
            r.host.written[$ - 2] == "PRIVMSG NickServ@services.test :INFO acct"
            && r.host.written[$ - 1].canFind("\x01PING " ~ r.fence(1)));
        ok("our own echo of the command is intercepted",
            r.feed("@msgid=m1 :me!~m@host PRIVMSG NickServ@services.test :INFO acct"));
        ok("a +reply to our msgid is claimed", r.feed("@+reply=m1;msgid=r1 " ~ SVC ~ "NOTICE me :acct is me"));
        ok("a +reply to another message is ordinary traffic",
            !r.feed("@+reply=zz;msgid=r2 " ~ SVC ~ "NOTICE me :about your manual command"));
        ok("an unknown untagged line from the verified service is quarantined by default",
            r.feed("@msgid=r4 " ~ SVC ~ "NOTICE me :Ihr Passwort hunter2 ist ungültig"));
        ok("only a line the adapter recognises as unrelated is released as ordinary traffic",
            !r.feed("@msgid=r3 " ~ SVC ~ "PRIVMSG me :You have a new memo from bob"));
        r.fenceReply(1);
        ok("the end fence completes the frame and the request",
            r.last.requestId == q.requestId && r.last.status == ServiceStatus.confirmed);
        ok("the frame keeps every verified line, marking which were private",
            op.frames.length == 1 && op.frames[0].replyCorrelated && op.frames[0].lines.length == 3
            && op.frames[0].lines[0].claimed && op.frames[0].lines[1].claimed && !op.frames[0].lines[2].claimed);
        ok("a CHATHISTORY replay of a claimed reply is suppressed",
            r.feed("@batch=h;msgid=r1 " ~ SVC ~ "NOTICE me :acct is me", true));
        ok("a fence replayed from history is swallowed",
            r.feed("@batch=h " ~ SVC ~ "NOTICE me :\x01PING " ~ start ~ "\x01", true));
        ok("older private service replies are never history, even ones this engine never saw",
            r.feed("@batch=h;msgid=old " ~ SVC ~ "NOTICE me :Your confirmation code is X1", true));
        ok("historical service lines in a channel stay ordinary history",
            !r.feed("@batch=h;msgid=old2 :ChanServ!services@services.test PRIVMSG #c :Channel registered", true));
        auto again = q;
        r.run(again);
        ok("a duplicate request id is not re-executed",
            r.last.reasonCode == "duplicate_request" && r.last.data.type == Json.Type.undefined
            && r.fence(2).length == 0);
        r.host.now += 5 * 60_000 + 1;
        r.run(again);
        ok("the dedup record expires after five minutes and the id executes again", r.fence(2).length > 0);
    }

    // ── 2.0 style: no msgids, fence window attribution ───────────────
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify();
        r.fenceReply(0);
        ok("without msgid correlation the verified window line is claimed (NOTICE)",
            r.feed(SVC ~ "NOTICE me :acct is me"));
        ok("and PRIVMSG replies too", r.feed(SVC ~ "PRIVMSG me :Registered: today"));
        ok("another sender inside the window is never attributed",
            !r.feed(":Bob!b@h NOTICE me :hi"));
        ok("a TOPIC inside the window is recorded as an effect, not intercepted",
            !r.feed(":ChanServ!services@services.test TOPIC #c :new topic"));
        r.fenceReply(1);
        ok("effects and lines ride on the finished frame",
            op.frames[0].lines.length == 2 && op.frames[0].effects.length == 1
            && op.frames[0].effects[0].command == "TOPIC");
    }

    // ── silence, deadlines, downgrades ───────────────────────────────
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify();
        r.fenceReply(0);
        r.fenceReply(1);
        ok("fences without a command reply are never success",
            r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "no_reply");
    }
    {
        auto r = Rig.make();
        op.finish = (ServicesTransaction txn, ServiceFrame[] fs) { txn.complete(ServiceStatus.confirmed); };
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify();
        r.host.now += SERVICES_ORDINARY_DEADLINE_MS;
        r.t.tick();
        ok("a missing start fence ends in a deadline; an adapter's confirmed becomes unconfirmed",
            r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "frame_incomplete"
            && op.frames.length == 1 && op.frames[0].outcome == ServiceFrameOutcome.deadline);
        auto saved = op.specs;
        op.specs = null;
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        ok("confirmed without any frame is downgraded", r.last.reasonCode == "frame_incomplete");
        op.specs = saved;
        op.throwOnRun = true;
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        ok("an adapter exception before dispatch is unavailable/adapter_error, never success",
            r.last.status == ServiceStatus.unavailable && r.last.reasonCode == "adapter_error");
        op.throwOnRun = false;
        confirmIfReplied();
    }

    // ── asynchronous authentication ─────────────────────────────────
    {
        auto r = Rig.make();
        r.host.who = ServicesActor(ServicesActorState.none, "");
        op.specs = [ServiceFrameSpec(["IDENTIFY acct hunter2"], ServiceFrameKind.asyncAuth,
            delegate (const ref ServiceFrame f) => f.accountChanges.length > 0)];
        op.finish = (ServicesTransaction txn, ServiceFrame[] fs) {
            const f = fs[$ - 1];
            txn.complete(f.outcome == ServiceFrameOutcome.completed ? ServiceStatus.confirmed
                : ServiceStatus.unconfirmed, f.reason);
        };
        auto q = r.request(ServiceAction.accountIdentify, `{"account":"acct","password":"hunter2"}`, "");
        r.run(q);
        r.verify();
        r.fenceReply(0);
        ok("the IDENTIFY echo is intercepted",
            r.feed(":me!~m@h PRIVMSG NickServ@services.test :IDENTIFY acct hunter2"));
        r.fenceReply(1);
        ok("after the end fence an authentication keeps waiting for the verdict", r.last.requestId != q.requestId);
        r.t.onOwnAccount(ServicesActor(ServicesActorState.account, "acct"));
        ok("a stated login completes it", r.last.requestId == q.requestId && r.last.status == ServiceStatus.confirmed);

        r.host.who = ServicesActor(ServicesActorState.account, "acct");
        auto q2 = r.request(ServiceAction.accountIdentify, `{"account":"acct","password":"hunter2"}`, "acct");
        r.run(q2);
        r.fenceReply(2);
        r.fenceReply(3);
        r.host.now += SERVICES_ASYNC_DEADLINE_MS;
        r.t.tick();
        ok("an authentication with no verdict in 30 s is unconfirmed",
            r.last.requestId == q2.requestId && r.last.status == ServiceStatus.unconfirmed
            && r.last.reasonCode == "async_deadline");
        r.run(r.request(ServiceAction.accountIdentify, `{"account":"acct","password":"x"}`, "acct"));
        ok("and blocks the next authentication on that service", r.last.reasonCode == "auth_pending_ambiguous");
        r.t.onOwnAccount(ServicesActor(ServicesActorState.account, "acct"));
        const answered = r.results.length;
        auto q3 = r.request(ServiceAction.accountIdentify, `{"account":"acct","password":"x"}`, "acct");
        r.run(q3);
        // Admitted: no immediate answer, and its own start fence is on the wire.
        ok("until the server states a login",
            r.results.length == answered && r.fence(4).length > 0
            && r.host.written[$ - 1].canFind("\x01PING " ~ r.fence(4)));
        r.t.onDisconnect();
        op.specs = [ServiceFrameSpec(["INFO acct"])];
        confirmIfReplied();
    }

    // ── lifecycle ────────────────────────────────────────────────────
    {
        auto r = Rig.make();
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.run(q);
        r.verify();
        r.t.onDisconnect();
        ok("a disconnect before the command left is stale",
            r.last.requestId == q.requestId && r.last.status == ServiceStatus.stale
            && r.last.reasonCode == "cancelled_disconnect");
        r.host.epoch = "33333333-3333-4333-8333-333333333333";
        auto q2 = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.run(q2);
        r.verify();
        r.fenceReply(1);
        r.host.epoch = "44444444-4444-4444-8444-444444444444";
        r.t.tick();
        ok("an epoch change after the command left is unconfirmed, never confirmed",
            r.last.requestId == q2.requestId && r.last.status == ServiceStatus.unconfirmed);
        const writtenBefore = r.host.written.length;
        r.host.drain();
        ok("lines queued for the old epoch are never written", r.host.written.length == writtenBefore);
    }
    {
        auto r = Rig.make();
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.run(q);
        r.verify();
        r.fenceReply(0);
        r.t.onOwnAccount(ServicesActor(ServicesActorState.none, ""));
        ok("a logout cancels a non-authentication transaction",
            r.last.requestId == q.requestId && r.last.reasonCode == "actor_changed"
            && r.last.status == ServiceStatus.unconfirmed);
    }
    {
        auto r = Rig.make();
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.run(q);
        r.verify();
        r.fenceReply(0);
        ok("a line from the pinned nick with another user@host is not attributed",
            !r.feed(":NickServ!evil@elsewhere NOTICE me :acct is me"));
        ok("and stops the transaction for review",
            r.last.requestId == q.requestId && r.last.reasonCode == "pin_changed");
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        ok("further requests see pin_mismatch", r.last.reasonCode == "pin_mismatch");
    }
    {
        auto r = Rig.make();
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.run(q);
        r.verify();
        r.feed(SVC ~ "QUIT :Services shutting down");
        ok("a service QUIT cancels its transaction", r.last.requestId == q.requestId
            && r.last.reasonCode == "service_changed");
    }

    // ── secondary-service frames (frameOn) ───────────────────────────
    {
        auto peerOp = new PeerOp;
        registerServicesOperation(ServiceAction.hostInfo, peerOp);
        registerServicesOperation(ServiceAction.botInfo, peerOp);
        auto r = Rig.make();
        auto q = r.request(ServiceAction.hostInfo, `{}`);
        r.run(q);
        r.verify("services.test", "services.test", "HostServ");
        ok("a HostServ transaction resolves NickServ as its peer before any command",
            r.host.written[$ - 1] == "WHOIS NickServ");
        ok("the peer lock covers manual NickServ lines too",
            r.t.lockedServiceFor("PRIVMSG NickServ :INFO me") == "NickServ"
            && r.t.lockedServiceFor("PRIVMSG HostServ :ON") == "HostServ");
        r.verify();
        ok("the peer frame is fenced on the peer endpoint",
            r.host.written[$ - 1] == "PRIVMSG NickServ@services.test :\x01PING " ~ r.fence(0) ~ "\x01");
        r.fenceReply(0);
        ok("its reply is attributed to the peer frame", r.feed(SVC ~ "NOTICE me :vhost: me.example"));
        r.fenceReply(1);
        ok("and the transaction completes holding both locks until then",
            r.last.requestId == q.requestId && r.last.status == ServiceStatus.confirmed
            && peerOp.got.service == ServiceId.nickServ && peerOp.got.lines.length == 1);
        ok("both locks are released together",
            r.t.lockedServiceFor("PRIVMSG NickServ :x") == "" && r.t.lockedServiceFor("PRIVMSG HostServ :x") == "");

        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.run(r.request(ServiceAction.hostInfo, `{}`));
        ok("a busy peer answers the frame unavailable at once, no queue or retry",
            r.last.reasonCode == "peer_busy" && peerOp.got.outcome == ServiceFrameOutcome.unavailable);
        r.t.onDisconnect();

        auto b = Rig.make();
        b.run(b.request(ServiceAction.botInfo, `{"channel":"#c"}`));
        b.verify("services.test", "services.test", "BotServ");
        ok("edges outside HostServ→NickServ / BotServ→ChanServ are refused",
            b.last.reasonCode == "peer_not_allowed");
    }

    // ── busy / locks / queue ─────────────────────────────────────────
    {
        auto r = Rig.make();
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.run(q);
        r.verify();
        r.run(r.request(ServiceAction.accountIdentify, `{"account":"acct","password":"x"}`));
        ok("a second request for the busy service is refused, not queued", r.last.reasonCode == "service_busy");
        ok("manual NickServ lines (msg, alias, Nick@server) see the lock",
            r.t.lockedServiceFor("PRIVMSG NickServ :INFO x") == "NickServ"
            && r.t.lockedServiceFor("NS INFO x") == "NickServ"
            && r.t.lockedServiceFor("@l=1 privmsg nickserv@services.test :x") == "NickServ"
            && r.t.lockedServiceFor("IDENTIFY pw") == "NickServ");
        ok("the managed ircd's ID alias and a smuggled second line see the NickServ lock",
            r.t.lockedServiceFor("ID canary") == "NickServ"
            && r.t.lockedServiceFor("JOIN #c\nPRIVMSG NickServ :IDENTIFY canary") == "NickServ"
            && r.t.lockedServiceFor("PRIVMSG NickServ :hi\nIDENTIFY canary") == "NickServ");
        ok("a formatted IDENTIFY echo to NickServ is swallowed, not attributed or stored",
            r.feed(":me!~m@h PRIVMSG NickServ :\x02IDENTIFY\x02 canary"));
        ok("other services and ordinary chat are not locked",
            r.t.lockedServiceFor("PRIVMSG ChanServ :INFO #c") == ""
            && r.t.lockedServiceFor("PRIVMSG #c :NickServ") == "");
        const m = r.t.marker();
        ok("the holder marker names the pseudoclient and a deadline only",
            m.prefixes == ["NickServ!services@services.test"] && m.untilMs > r.host.now);
        r.t.onDisconnect();
    }
    {
        auto r = Rig.make();
        r.host.paced = true;
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        ok("while the pacer holds, lines wait in the bounded service queue",
            r.t.queued == 1 && r.host.written.length == 0);
        r.host.paced = false;
        r.host.drain();
        ok("and are written once it admits them", r.host.written == ["WHOIS NickServ"]);
    }

    // ── late replies of a dead frame ─────────────────────────────────
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify();
        r.fenceReply(0); // the command leaves
        r.host.now += SERVICES_ORDINARY_DEADLINE_MS;
        r.t.tick();
        ok("a frame that timed out after its command left is unconfirmed",
            r.last.status == ServiceStatus.unconfirmed);
        ok("its late reply (a memo body) is still private, never history",
            r.feed("@msgid=late1 " ~ SVC ~ "NOTICE me :memo body canary"));
        ok("the late reply's msgid is remembered for CHATHISTORY replays",
            r.feed("@batch=h;msgid=late1 " ~ SVC ~ "NOTICE me :memo body canary", true));
        ok("the holder marker covers the quarantined pseudoclient",
            r.t.marker().prefixes == ["NickServ!services@services.test"]);
        r.fenceReply(1); // the dead frame's end fence finally returns
        ok("its verified end fence ends the quarantine", !r.feed(SVC ~ "NOTICE me :You have a new memo"));
    }
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify();
        r.fenceReply(0);
        r.t.onOwnAccount(ServicesActor(ServicesActorState.none, ""));
        ok("a transaction cancelled by an actor change after dispatch keeps late replies private",
            r.last.reasonCode == "actor_changed" && r.feed(SVC ~ "NOTICE me :memo body canary"));
        r.host.now += SERVICES_LATE_QUARANTINE_MS + 1;
        r.t.tick();
        ok("the quarantine is bounded", !r.feed(SVC ~ "NOTICE me :hello"));
    }
    {
        auto r = Rig.make();
        ok("a replayed private service reply to an old nick is never history",
            r.feed("@batch=h " ~ SVC ~ "NOTICE me_ :memo body canary", true));
        ok("a replayed sensitive command sent under an old nick is never history",
            r.feed("@batch=h :me_!~m@h PRIVMSG NickServ :IDENTIFY canary", true));
        ok("replayed non-sensitive service chat stays history",
            !r.feed("@batch=h :me_!~m@h PRIVMSG NickServ :HELP", true));
    }

    // ── issue-time bound ─────────────────────────────────────────────
    {
        auto r = Rig.make();
        auto q = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.t.execute(q, (ServicesResult x) { r.results ~= x; }, r.host.now - SERVICES_TRANSACTION_CAP_MS);
        ok("a request already past its issue-time cap is stale/request_expired, nothing sent",
            r.last.reasonCode == "request_expired" && r.host.written.length == 0);
        auto q2 = r.request(ServiceAction.accountInfo, `{"account":"acct"}`);
        r.t.execute(q2, (ServicesResult x) { r.results ~= x; }, r.host.now - 20_000);
        r.verify();
        r.host.now += SERVICES_TRANSACTION_CAP_MS - 20_000;
        r.t.tick();
        ok("the transaction cap counts from issue, not admission",
            r.last.requestId == q2.requestId && r.last.status != ServiceStatus.confirmed);
    }

    // ── history and privacy ──────────────────────────────────────────
    {
        auto r = Rig.make();
        auto marker = ServicesQuietMarker(["NickServ!services@services.test"], r.host.now + 10_000);
        r.t.restoreQuiet(marker);
        ok("after a takeover, backlog replies from the in-flight pseudoclient are suppressed",
            r.feed(SVC ~ "NOTICE me :Password accepted", true));
        ok("live private replies inside the marker window stay private too (late replies after a takeover)",
            r.feed(SVC ~ "NOTICE me :Password accepted"));
        ok("live channel lines are not affected by the marker",
            !r.feed(":NickServ!services@services.test PRIVMSG #c :hello"));
        r.host.now += 10_001;
        r.t.tick();
        ok("live channel service lines are untouched by the marker",
            !r.feed(":ChanServ!services@services.test PRIVMSG #c :hello"));
        ok("own sensitive echoes are swallowed live",
            r.feed(":me!~m@h PRIVMSG NickServ :IDENTIFY hunter2"));
        ok("and when replayed", r.feed("@batch=x :me!~m@h PRIVMSG NickServ :GHOST me pw", true));
        ok("own non-sensitive service chat stays visible", !r.feed(":me!~m@h PRIVMSG NickServ :HELP"));
        ok("chat to ordinary users is never touched", !r.feed(":me!~m@h PRIVMSG bob :IDENTIFY hunter2"));
    }
    ok("details strip formatting and redact the request's password",
        sanitizeServiceDetail("Unknown command \x02IDENTIFY acct hunter2\x02", ["hunter2"])
            == "Unknown command IDENTIFY acct [redacted]");
    {
        ServicesConfig cfg;
        ok("the shared classifier marks credentials and memo sends, not chat",
            sensitiveServiceLine("PRIVMSG NickServ :IDENTIFY pw", cfg)
            && sensitiveServiceLine("PRIVMSG MemoServ :SEND bob hi", cfg)
            && !sensitiveServiceLine("PRIVMSG bob :IDENTIFY pw", cfg));
    }
}

void mutationPreflightChecks() {
    stderr.writeln("\n[services.preflight] paced mutation reviews");
    enum body = "HOP #c ADD targetacct";
    enum params = `{"channel":"#c","account":"targetacct","targetNick":"target","provider":"xop","value":"HOP"}`;
    enum chanServ = ":ChanServ!services@services.test ";
    auto op = new ScriptOp;
    registerServicesOperation(ServiceAction.channelAccessSet, op);
    scope (exit) clearServicesOperations();
    auto spec = ServiceFrameSpec([body]);
    spec.mutating = true;
    op.specs = [spec];
    foreach (line; [":s MODE me :-o", ":target!u@h ACCOUNT another",
            ":target!u@h NICK replacement", ":s MODE #c -o me"]) {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.channelAccessSet, params));
        r.verify("services.test", "services.test", "ChanServ");
        r.host.paced = true;
        r.fenceReply(0, chanServ);
        r.feed(line);
        r.host.paced = false;
        r.host.drain();
        ok("a queued mutation is stale after live authority/target change: " ~ line,
            r.last.status == ServiceStatus.stale && r.last.reasonCode == "capabilities_changed"
                && !r.host.written.any!(l => l.canFind(body)));
    }
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.channelAccessSet, params));
        r.verify("services.test", "services.test", "ChanServ");
        r.host.paced = true;
        r.fenceReply(0, chanServ);
        r.feed("@batch=history :target!u@h ACCOUNT another", true);
        r.feed(":bob!u@h PRIVMSG #c :hello");
        r.feed(":s MODE #unrelated -o someone");
        r.feed(":other!u@h ACCOUNT another");
        r.host.paced = false;
        r.host.drain();
        ok("history, ordinary chat, unrelated targets and other channels do not stale a live review",
            r.host.written.any!(l => l.canFind(body)));
    }
    {
        bool allowed = true;
        spec.preflight = () => allowed;
        op.specs = [spec];
        auto r = Rig.make();
        r.run(r.request(ServiceAction.channelAccessSet, params));
        r.verify("services.test", "services.test", "ChanServ");
        r.host.paced = true;
        r.fenceReply(0, chanServ);
        const offered = r.t.nextWrite();
        allowed = false;
        r.host.paced = false;
        r.host.drain();
        ok("a final guard is rechecked after a pacer deferral, not cached on the first offer",
            offered.canFind(body) && r.last.status == ServiceStatus.stale
                && !r.host.written.any!(l => l.canFind(body)));
    }
}

void frameBoundsChecks() {
    import std.array : replicate;
    stderr.writeln("\n[services.bounds] complete native lists and private overflow");
    auto op = new ScriptOp;
    op.specs = [ServiceFrameSpec(["INFO acct"])];
    op.finish = (ServicesTransaction txn, ServiceFrame[] frames) {
        txn.complete(ServiceStatus.confirmed);
    };
    registerServicesOperation(ServiceAction.accountInfo, op);
    scope (exit) clearServicesOperations();
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify();
        r.fenceReply(0);
        foreach (i; 0 .. 1000) r.feed(SVC ~ "NOTICE me :entry " ~ i.to!string);
        r.fenceReply(1);
        ok("a native default-size access list is retained without truncating",
            r.last.status == ServiceStatus.confirmed && op.frames.length == 1
                && !op.frames[0].truncated && op.frames[0].lines.length == 1000);
    }
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify();
        r.fenceReply(0);
        const oversizedLine = SVC ~ "NOTICE me :" ~ "private".replicate(500);
        bool allPrivate = true;
        foreach (i; 0 .. 200) allPrivate = r.feed(oversizedLine) && allPrivate;
        r.fenceReply(1);
        ok("a byte-bounded frame cannot confirm, and overflow remains private",
            allPrivate && r.last.status == ServiceStatus.unconfirmed
                && r.last.reasonCode == "frame_incomplete" && op.frames[0].truncated);
    }
    {
        auto r = Rig.make();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"acct"}`));
        r.verify();
        r.fenceReply(0);
        foreach (i; 0 .. SERVICES_FRAME_MAX_LINES + 1) r.feed(SVC ~ "NOTICE me :x");
        r.fenceReply(1);
        ok("many small replies also cannot turn a truncated frame into success",
            r.last.status == ServiceStatus.unconfirmed && op.frames[0].truncated);
    }
}

void credentialDetailsChecks() {
    import std.array : replicate;
    stderr.writeln("\n[services.credentials] wrapped secret echoes");
    enum first = "password-fragment-A";
    enum last = "password-fragment-Z";
    const password = first ~ "x".replicate(110) ~ last;
    auto op = new ScriptOp;
    op.specs = [ServiceFrameSpec(["IDENTIFY acct " ~ password])];
    op.finish = (ServicesTransaction txn, ServiceFrame[] frames) {
        txn.complete(ServiceStatus.unconfirmed, "unrecognized_reply", Json.undefined, "",
            Json.undefined, txn.details(frames[0].lines));
    };
    registerServicesOperation(ServiceAction.accountIdentify, op);
    scope (exit) clearServicesOperations();
    auto r = Rig.make();
    auto params = Json(["account": Json("acct"), "password": Json(password)]);
    r.run(r.request(ServiceAction.accountIdentify, params.toString()));
    r.verify();
    r.fenceReply(0);
    const a = r.feed(SVC ~ "NOTICE me :Unknown command IDENTIFY acct " ~ first ~ "x".replicate(100));
    const b = r.feed(SVC ~ "NOTICE me :" ~ "x".replicate(10) ~ last);
    r.fenceReply(1);
    const wire = r.last.toJson().toString();
    ok("separately wrapped password fragments reach neither history nor the private receipt",
        a && b && r.last.status == ServiceStatus.unconfirmed
            && !wire.canFind(first) && !wire.canFind(last));
}

void nativeIdentityChecks() {
    import ircfiber.irc.services_identity : registerIdentityServicesOperations;
    import ircfiber.irc.services_grammar : ANOPE_21_VERSION;
    stderr.writeln("\n[services.native.identity] self evidence versus public NickServ INFO");
    registerIdentityServicesOperations();
    scope (exit) {
        clearServicesOperations();
        setLegacyAuthTerminalClassifier(null);
    }
    Rig nativeRig(bool trusted = true) {
        auto r = Rig.make(trusted);
        r.host.caps["draft/account-registration"] = "min-password-length=4,max-password-length=32";
        return r;
    }
    void answerInfo(ref Rig r) {
        r.feed(SVC ~ "NOTICE me :Information about nick \x02other\x02:");
        r.feed(SVC ~ "NOTICE me :Account: other (ID: 8)");
        r.fenceReply(1);
    }
    {
        auto r = nativeRig();
        r.host.cfg.provider = ServicesProvider.disabled;
        r.run(r.request(ServiceAction.accountInfo, `{"account":"ACCT"}`));
        ok("own account view returns observed native identity even with NickServ disabled",
            r.last.status == ServiceStatus.confirmed
            && r.last.data["nick"].get!string == "me"
            && r.last.data["account"].get!string == "acct"
            && r.last.data["identified"].get!bool
            && r.last.capabilities["accountRegister"]["registration"]["protocol"].get!string == "native"
            && !r.host.written.length);
        r.host.who = ServicesActor(ServicesActorState.none, "");
        foreach (params; [`{"account":"ME"}`, `{"targetNick":"ME"}`]) {
            r.run(r.request(ServiceAction.accountInfo, params, ""));
            ok("unidentified self view exposes registration but never invents an account",
                r.last.status == ServiceStatus.confirmed
                && r.last.data["nick"].get!string == "me"
                && r.last.data["account"].get!string == ""
                && !r.last.data["identified"].get!bool
                && r.last.capabilities["accountRegister"]["registration"]["protocol"].get!string == "native"
                && !r.host.written.length);
        }
    }
    {
        auto r = nativeRig();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"ACCT"}`));
        ok("identified own INFO goes to the trusted NickServ, not the native self view",
            !r.results.length && r.host.written == ["WHOIS NickServ"]);
        r.verify("services.test", "services.test", "NickServ", ANOPE_21_VERSION ~ " services.test");
        r.fenceReply(0);
        ok("identified own INFO sends the real NickServ INFO for the account",
            !r.results.length && r.host.written.canFind("PRIVMSG NickServ@services.test :INFO ACCT"));
    }
    {
        auto r = nativeRig(false);
        r.run(r.request(ServiceAction.accountInfo, `{"account":"ACCT"}`));
        ok("identified own INFO keeps the native self view without a trusted NickServ",
            r.last.status == ServiceStatus.confirmed && r.last.data["identified"].get!bool
            && !r.host.written.length);
    }
    {
        auto r = nativeRig();
        r.host.cfg.provider = ServicesProvider.disabled;
        foreach (params; [`{"account":"other"}`, `{"targetNick":"other"}`,
                `{"account":"acct","targetNick":"other"}`, `{"account":"other","targetNick":"me"}`]) {
            r.run(r.request(ServiceAction.accountInfo, params));
            ok("foreign INFO cannot masquerade as self when legacy services are disabled",
                r.last.status == ServiceStatus.unavailable
                && r.last.reasonCode == "services_disabled"
                && r.last.data.type == Json.Type.undefined && !r.host.written.length);
        }
    }
    {
        auto r = nativeRig();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"other"}`));
        ok("native capability does not bypass public INFO endpoint discovery",
            !r.results.length && r.host.written == ["WHOIS NickServ"]);
        r.verify("services.test", "services.test", "NickServ", ANOPE_21_VERSION ~ " services.test");
        r.fenceReply(0);
        ok("approved public INFO uses the real legacy adapter and requested account",
            !r.results.length && r.host.written.canFind("PRIVMSG NickServ@services.test :INFO other"));
        answerInfo(r);
        ok("public INFO returns the queried account rather than our native identity",
            r.last.status == ServiceStatus.confirmed
            && r.last.data["registered"].get!bool
            && r.last.data["nick"].get!string == "other"
            && r.last.data["account"].get!string == "other"
            && r.last.data["identified"].type == Json.Type.undefined
            && r.last.capabilities.type == Json.Type.undefined);
    }
    {
        auto r = nativeRig();
        r.run(r.request(ServiceAction.accountInfo, `{"targetNick":"guest"}`));
        r.verify("services.test", "services.test", "NickServ", ANOPE_21_VERSION ~ " services.test");
        ok("foreign nickname lookup still waits for fresh account evidence",
            !r.results.length && r.host.written.canFind("WHOIS guest")
            && !r.host.written.any!(line => line.canFind("INFO ")));
        r.feed(":s 311 me guest user host * :Guest");
        r.feed(":s 330 me guest other :is logged in as");
        r.feed(":s 318 me guest :End of /WHOIS list.");
        r.fenceReply(0);
        answerInfo(r);
        ok("foreign grouped nickname resolves and reports its actual public account",
            r.last.status == ServiceStatus.confirmed
            && r.last.data["targetNick"].get!string == "guest"
            && r.last.data["targetAccount"].get!string == "other"
            && r.last.data["account"].get!string == "other");
    }
    {
        auto r = nativeRig(false);
        r.run(r.request(ServiceAction.accountInfo, `{"account":"other"}`));
        ok("native registration never authorizes an untrusted public INFO endpoint",
            r.last.status == ServiceStatus.unavailable
            && r.last.reasonCode == "untrusted_endpoint" && !r.host.written.length);
    }
    {
        auto r = nativeRig();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"other"}`));
        r.verify("evil.example");
        ok("public INFO still rejects a NickServ pin mismatch with native registration active",
            r.last.status == ServiceStatus.unavailable && r.last.reasonCode == "pin_mismatch"
            && !r.host.written.any!(line => line.canFind("INFO ")));
    }
    {
        auto r = nativeRig();
        r.run(r.request(ServiceAction.accountInfo, `{"account":"other"}`));
        r.feed(":s 311 me NickServ services services.test * :Services");
        r.feed(":s 312 me NickServ services.test :Anope");
        r.feed(":s 318 me NickServ :End of /WHOIS list.");
        r.feed(SVC ~ "NOTICE me :\x01VERSION Anope-9.0.0 services.test\x01");
        ok("native registration does not make an uncertified public INFO grammar usable",
            r.last.status == ServiceStatus.unavailable && r.last.reasonCode == "version_unsupported"
            && !r.host.written.any!(line => line.canFind("INFO ")));
    }
}

/// Candidate fingerprints must constrain real adapters, not just recognize a banner.
void fingerprintChecks() {
    import ircfiber.irc.services_identity : registerIdentityServicesOperations;
    import ircfiber.irc.services_channel : registerChannelServicesOperations;
    import ircfiber.irc.services_staff : registerStaffServicesOperations;
    import ircfiber.irc.services_atheme_bot : registerAthemeBotOperations;
    import ircfiber.irc.services_atheme_personal : registerAthemePersonalOperations;
    import ircfiber.irc.services_operation : servicesRevisionFor;

    stderr.writeln("\n[services.fingerprint] real candidate adapters and command evidence");
    enum netcrave = "Anope-2.1.27-git (1947276) build #1, compiled Mon Sep 28 2026 08:19:33 UTC, flags DG -- InspIRCd 4+ -- enc_sha2";
    registerIdentityServicesOperations();
    registerChannelServicesOperations();
    registerStaffServicesOperations();
    registerAthemeBotOperations();
    registerAthemePersonalOperations();
    scope (exit) {
        clearServicesOperations();
        setLegacyAuthTerminalClassifier(null);
    }

    // Consume the actual Rig wire in order, including each real fence. A script
    // supplies only service replies; it cannot bypass discovery or frame parsing.
    void answer(ref Rig r, ref size_t cursor, string[] delegate(string, string) reply,
            string peerVersion = netcrave, bool badNickServPin = false, string primaryVersion = netcrave) {
        size_t guard;
        while (cursor < r.host.written.length && guard++ < 500) {
            const line = r.host.written[cursor++];
            if (line.startsWith("WHOIS ")) {
                const nick = line[6 .. $];
                if (nick == "me") {
                    r.feed(":s 311 me me user real.example * :Me");
                    r.feed(":s 330 me me acct :is logged in as");
                    r.feed(":s 318 me me :End of /WHOIS list.");
                } else {
                    r.verify(badNickServPin && nick == "NickServ" ? "evil.example" : "services.test",
                        "services.test", nick, nick == "NickServ" ? peerVersion : primaryVersion);
                }
                continue;
            }
            if (!line.startsWith("PRIVMSG ")) continue;
            const at = line.indexOf(" :");
            if (at < 0) continue;
            const target = line[8 .. at];
            const serverAt = target.indexOf('@');
            const nick = serverAt < 0 ? target : target[0 .. serverAt];
            const body = line[at + 2 .. $];
            const prefix = ":" ~ nick ~ "!services@services.test NOTICE me :";
            if (body.startsWith("\x01PING ")) {
                r.feed(prefix ~ body);
            } else if (body != "\x01VERSION\x01") {
                foreach (text; reply(nick, body)) r.feed(prefix ~ text);
            }
        }
    }
    size_t countBody(ref Rig r, string body) {
        size_t n;
        foreach (line; r.host.written) {
            const at = line.indexOf(" :");
            if (at >= 0 && line[at + 2 .. $] == body) ++n;
        }
        return n;
    }
    bool requestable(Json caps, ServiceAction action) {
        if (caps.type != Json.Type.object) return false;
        auto cap = caps[action.to!string];
        if (cap.type != Json.Type.object) return false;
        const state = cap["state"].get!string;
        return state == "allowed" || state == "service_checked";
    }
    bool allProof = true;
    bool numericAdd = true;
    bool keepProof = true;
    bool founder = true;
    string[] channelReply(string service, string body) {
        if (body == "HELP ACCESS") {
            string[] rows = ["Syntax: ACCESS channel ADD mask level [description]"];
            if (!numericAdd) rows = ["This command requires the permission chanserv/access."];
            if (allProof) rows ~= "Syntax: ACCESS channel LIST [mask | list] [ALL]";
            return rows;
        }
        if (body == "HELP SET KEEPTOPIC")
            return keepProof ? ["Syntax: SET KEEPTOPIC channel {ON | OFF}"]
                : ["This command requires the permission chanserv/set."];
        if (body == "HELP TOPIC") return ["Syntax: TOPIC channel unexpected-argument"];
        if (body == "INFO #c")
            return ["Information about channel \x02#c\x02:", "Founder: " ~ (founder ? "acct" : "other"),
                "Description: Candidate fixture"];
        if (body == "STATUS #c") return ["Unknown command STATUS. Type /msg ChanServ HELP for help."];
        if (body == "LEVELS #c LIST") return ["Unknown command LEVELS. Type /msg ChanServ HELP for help."];
        if (body == "ACCESS #c LIST * ALL")
            return ["Access list for #c:", "Number  Level  Mask", "1       10     bob", "End of access list"];
        if (body == "FLAGS #c LIST") return ["Unknown command FLAGS. Type /msg ChanServ HELP for help."];
        if (body.startsWith("HELP "))
            return ["Unknown command " ~ body[5 .. $] ~ ". Type /msg ChanServ HELP for help."];
        return ["Unexpected command"];
    }
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.channelInfo, `{"channel":"#c"}`));
        answer(r, cursor, &channelReply);
        ok("Netcrave target-bound INFO survives absent optional STATUS/LEVELS/FLAGS",
            r.last.status == ServiceStatus.confirmed && r.last.data["registered"].get!bool
            && r.last.data["channel"].get!string == "#c" && r.last.data["founder"].get!string == "acct");
        ok("founder authority intersects syntax, leaving unrelated verified KEEPTOPIC enabled",
            requestable(r.last.capabilities, ServiceAction.channelKeepTopic)
            && !requestable(r.last.capabilities, ServiceAction.channelTopicSet)
            && !requestable(r.last.capabilities, ServiceAction.channelTopicLock));
        const revision = r.last.revision;
        auto mutation = r.request(ServiceAction.channelTopicLock, `{"channel":"#c","enabled":true}`);
        mutation.expectedRevision = revision;
        r.run(mutation);
        answer(r, cursor, &channelReply);
        ok("direct founder mutation with incompatible HELP never dispatches a write",
            r.last.status != ServiceStatus.confirmed && countBody(r, "TOPIC #c LOCK") == 0);
    }
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.channelAccessList, `{"channel":"#c"}`));
        answer(r, cursor, &channelReply);
        ok("optional missing modules preserve independently parsed numeric access",
            r.last.status == ServiceStatus.confirmed && r.last.data["entries"].length == 1
            && r.last.data["entries"][0]["provider"].get!string == "access"
            && r.last.data["entries"][0]["account"].get!string == "bob");
        ok("one cached ACCESS HELP proves ADD but not DEL or FLAGS",
            requestable(r.last.capabilities, ServiceAction.channelAccessSet)
            && !requestable(r.last.capabilities, ServiceAction.channelAccessRemove)
            && countBody(r, "HELP ACCESS") == 1);
        ok("shared provider editing requires removal proof as well as ADD",
            !requestable(Json(["channelAccessSet": r.last.data["providerCapabilities"]["access"]]),
                ServiceAction.channelAccessSet));
        const accessRevision = r.last.revision;
        auto removal = r.request(ServiceAction.channelAccessRemove,
            `{"channel":"#c","account":"bob","provider":"access","value":""}`);
        removal.expectedRevision = accessRevision;
        r.run(removal);
        answer(r, cursor, &channelReply);
        ok("compatible numeric ADD cannot authorize a direct ACCESS DEL mutation",
            r.last.status != ServiceStatus.confirmed && countBody(r, "ACCESS #c DEL bob") == 0);
        const before = countBody(r, "HELP ACCESS");
        r.run(r.request(ServiceAction.channelAccessList, `{"channel":"#c"}`));
        answer(r, cursor, &channelReply);
        ok("another transaction cannot reuse a completed transaction's HELP",
            r.last.status == ServiceStatus.confirmed && countBody(r, "HELP ACCESS") == before + 1);
    }
    {
        allProof = false;
        scope (exit) allProof = true;
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.channelAccessList, `{"channel":"#c"}`));
        answer(r, cursor, &channelReply);
        ok("missing ALL syntax sends no provider-only substitute and never reports complete",
            countBody(r, "ACCESS #c LIST * ALL") == 0 && countBody(r, "ACCESS #c LIST") == 0
            && (r.last.data.type != Json.Type.object || !r.last.data["complete"].get!bool));
    }
    {
        keepProof = numericAdd = false;
        scope (exit) { keepProof = numericAdd = true; }
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.channelInfo, `{"channel":"#c"}`));
        answer(r, cursor, &channelReply);
        ok("permission-only HELP cannot turn founder authority into any requestable channel mutation",
            r.last.status == ServiceStatus.confirmed
            && !requestable(r.last.capabilities, ServiceAction.channelKeepTopic)
            && !requestable(r.last.capabilities, ServiceAction.channelTopicSet)
            && !requestable(r.last.capabilities, ServiceAction.channelTopicLock)
            && !requestable(r.last.capabilities, ServiceAction.channelRegister));
        auto write = r.request(ServiceAction.channelKeepTopic, `{"channel":"#c","enabled":true}`);
        write.expectedRevision = r.last.revision;
        r.run(write);
        answer(r, cursor, &channelReply);
        ok("direct founder KEEPTOPIC with permission prose sends no mutation body",
            r.last.status != ServiceStatus.confirmed && countBody(r, "SET KEEPTOPIC #c ON") == 0);
    }
    {
        founder = false;
        scope (exit) founder = true;
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.channelInfo, `{"channel":"#c"}`));
        answer(r, cursor, &channelReply);
        ok("compatible HELP cannot elevate an actor with unverified channel authority",
            r.last.status == ServiceStatus.confirmed
            && !requestable(r.last.capabilities, ServiceAction.channelKeepTopic));
    }
    // ── BotServ relay and hosted bot on production's candidate release ──
    {
        import ircfiber.irc.services_channel : RELAY_CHECK_VERSION;
        string bot = "SignalRelay";
        string presence;
        string state = "not linked";
        string code, room, approvedHere;
        string statusForm = "STATUS";
        string pairReply;
        string[] rows(string header, string[2][] values) {
            string[] lines = [header];
            foreach (v; values) lines ~= "\x02" ~ v[0] ~ "\x02: " ~ v[1];
            return lines;
        }
        string[] relayReply(string service, string body) {
            if (service != "BotServ") return channelReply(service, body);
            if (body == "INFO #c") return rows("Information about channel \x02#c\x02:", [["Bot nick", bot],
                presence.length ? ["Presence", presence] : ["Relay", state]]);
            if (body == "BOTLIST") return ["Bot list:", "\x02GURU\x02 (-) [The channel guru]", "1 bots available."];
            if (body == "HELP ASSIGN") return ["Syntax: \x02ASSIGN \x1Fchannel\x1F \x1Fnick\x1F\x02"];
            if (body == "ASSIGN #c GURU") {
                presence = "in the channel";
                return ["Bot \x02GURU\x02 has been assigned to #c."];
            }
            if (body == "HELP RELAY") return ["Syntax: \x02RELAY \x1Fchannel\x1F PAIR [IN | BOTH]\x02",
                "        \x02RELAY \x1Fchannel\x1F APPROVE\x02", "        \x02RELAY \x1Fchannel\x1F " ~ statusForm ~ "\x02",
                "        \x02RELAY \x1Fchannel\x1F DIRECTION {IN | BOTH}\x02", "        \x02RELAY \x1Fchannel\x1F PAUSE\x02",
                "        \x02RELAY \x1Fchannel\x1F RESUME\x02", "        \x02RELAY \x1Fchannel\x1F DISCONNECT\x02", " ",
                "Links this channel with a Signal group."];
            if (body == "RELAY #c STATUS") {
                string[2][] values = [["Bot", bot], ["Network", "Signal"], ["Connection", "connected"], ["State", state]];
                if (room.length) values ~= ["Linked to", room];
                if (state != "not linked") values ~= ["Direction", "both ways"];
                values ~= ["Replies", "available"];
                if (approvedHere.length) values ~= ["Approved here by", approvedHere];
                if (code.length) values ~= [["Code", code], ["Code expires in", "600 seconds"]];
                return rows("Relay for channel \x02#c\x02:", values);
            }
            if (body == "RELAY #c PAIR BOTH") {
                state = "waiting for the code";
                code = "8N3-K7P";
                return [pairReply, "Send it in the Signal group."];
            }
            if (body == "RELAY #c APPROVE") {
                state = "on";
                approvedHere = "acct";
                return ["The relay is on: \x02#c\x02 is linked with \x02Night Owls\x02."];
            }
            return ["Unknown command " ~ body ~ ". Type /msg BotServ HELP for help."];
        }
        auto r = Rig.make();
        size_t cursor;
        void drive(ServiceAction action, string params, string revision = "") {
            auto q = r.request(action, params);
            q.expectedRevision = revision;
            r.run(q);
            answer(r, cursor, &relayReply, RELAY_CHECK_VERSION, false, RELAY_CHECK_VERSION);
        }
        enum CHANNEL = `{"channel":"#c"}`;
        enum BOTH = `{"channel":"#c","direction":"both"}`;

        drive(ServiceAction.botInfo, CHANNEL);
        ok("relay wire: BotServ INFO shows the relay and offers its status",
            r.last.status == ServiceStatus.confirmed && r.last.data["relay"].get!string == "unlinked"
            && r.last.data["assignedBot"].get!string == bot
            && requestable(r.last.capabilities, ServiceAction.relayStatus));
        drive(ServiceAction.relayStatus, CHANNEL);
        const unlinked = r.last.revision;
        ok("relay wire: STATUS of an unlinked relay offers pairing only", r.last.status == ServiceStatus.confirmed
            && r.last.data["state"].get!string == "unlinked" && unlinked.length
            && requestable(r.last.capabilities, ServiceAction.relayPair)
            && !requestable(r.last.capabilities, ServiceAction.relayApprove)
            && !requestable(r.last.capabilities, ServiceAction.relayDisconnect));
        pairReply = "The code for \x02#c\x02 is \x028N3-K7P\x02. It works once, for 10 minutes.";
        drive(ServiceAction.relayPair, BOTH, unlinked);
        const paired = r.last.revision;
        ok("relay wire: PAIR is confirmed by STATUS and hands over the code",
            r.last.status == ServiceStatus.confirmed && r.last.data["state"].get!string == "code"
            && r.last.data["code"].get!string == "8N3-K7P" && countBody(r, "RELAY #c PAIR BOTH") == 1);
        ok("relay wire: the code is not in the details, other lines are",
            r.last.details.length == 1 && r.last.details[0].canFind("Signal group"));

        state = "waiting for approval";
        room = "Night Owls";
        code = null;
        drive(ServiceAction.relayApprove, CHANNEL, paired);
        const approval = r.last.revision;
        ok("relay wire: APPROVE of an outdated review is stale, returns the room and sends nothing",
            r.last.status == ServiceStatus.stale && r.last.reasonCode == "revision_changed"
            && r.last.data["room"].get!string == "Night Owls" && countBody(r, "RELAY #c APPROVE") == 0);
        drive(ServiceAction.relayApprove, CHANNEL, approval);
        ok("relay wire: APPROVE of the shown room is confirmed", r.last.status == ServiceStatus.confirmed
            && r.last.data["state"].get!string == "on" && r.last.data["approvedHere"].get!string == "acct"
            && countBody(r, "RELAY #c APPROVE") == 1);
        drive(ServiceAction.relayPair, BOTH, r.last.revision);
        ok("relay wire: PAIR of a linked channel is refused without sending it",
            r.last.status == ServiceStatus.rejected && r.last.reasonCode == "already_linked"
            && countBody(r, "RELAY #c PAIR BOTH") == 1);

        state = "not linked";
        room = approvedHere = null;
        drive(ServiceAction.relayStatus, CHANNEL);
        pairReply = "Ihr Code: 8N3-K7P";
        drive(ServiceAction.relayPair, BOTH, r.last.revision);
        ok("relay wire: an unrecognised PAIR reply is unconfirmed and never repeats the code",
            r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "observed_without_ack"
            && !r.last.details.length);

        statusForm = "STATUS now";
        const reads = countBody(r, "RELAY #c STATUS");
        drive(ServiceAction.relayStatus, CHANNEL);
        ok("relay wire: a changed STATUS syntax is never sent", r.last.status == ServiceStatus.unavailable
            && r.last.reasonCode == "adapter_unavailable" && countBody(r, "RELAY #c STATUS") == reads);

        bot = "GURU";
        presence = "kicked";
        drive(ServiceAction.relayStatus, CHANNEL);
        ok("relay wire: another bot is a readable state without a STATUS query",
            r.last.status == ServiceStatus.confirmed && r.last.data["bot"].type == Json.Type.null_
            && r.last.capabilities["relayPair"]["reasonCode"].get!string == "no_relay_bot"
            && countBody(r, "RELAY #c STATUS") == reads);
        drive(ServiceAction.botInfo, CHANNEL);
        drive(ServiceAction.botAssign, `{"channel":"#c","bot":"GURU"}`, r.last.revision);
        ok("hosted wire: a kicked GURU is assigned again", r.last.status == ServiceStatus.confirmed
            && r.last.data["presence"].get!string == "here" && countBody(r, "ASSIGN #c GURU") == 1);
        drive(ServiceAction.botAssign, `{"channel":"#c","bot":"GURU"}`, r.last.revision);
        ok("hosted wire: a present GURU is already assigned", r.last.reasonCode == "already_assigned"
            && countBody(r, "ASSIGN #c GURU") == 1);
    }
    foreach (atheme; [false, true]) {
        import ircfiber.irc.services_channel : RELAY_CHECK_VERSION;
        const version_ = atheme ? "atheme-7.3.0-rc2 services.test :lab [InspIRCd]" : RELAY_CHECK_VERSION;
        auto r = Rig.make();
        size_t cursor;
        string mainBot = "Trivia";
        string[] others;
        bool extension = false;
        bool loseOld, wrongAck;
        string[] botReply(string service, string body) {
            if (atheme && service == "ChanServ" && body == "STATUS #c") return ["You have access flags +As on #c."];
            if (service != "BotServ") return channelReply(service, body);
            if (body == "INFO #c") {
                string[] info = [atheme ? "Information for channel #c:" : "Information about channel \x02#c\x02:",
                    "\x02Bot nick\x02: " ~ (mainBot.length ? mainBot : "not assigned yet")];
                if (extension) {
                    import std.array : join;
                    info ~= "\x02Other bots\x02: " ~ (others.length ? others.join(", ") : "none yet");
                }
                if (atheme) info ~= "Options : None";
                return info;
            }
            if (body == "BOTLIST") return atheme
                ? ["Listing of bots available on Lab:", "1: Botty (bot@services.test) [Helper]", "1 bot available."]
                : ["Bot list:", "\x02Botty\x02 (-) [Helper]", "1 bots available."];
            if (body == "HELP ADDBOT") return ["Syntax: \x02ADDBOT \x1fchannel\x1f \x1fnick\x1f [MAIN]\x02"];
            if (body == "HELP DELBOT") return ["Syntax: \x02DELBOT \x1fchannel\x1f \x1fnick\x1f\x02"];
            if (body == "ADDBOT #c Botty") {
                others = ["Botty"];
                if (loseOld) mainBot = "";
                return ["Bot Botty has been added to " ~ (wrongAck ? "#elsewhere." : "#c.")];
            }
            if (body == "ADDBOT #c Botty MAIN") {
                mainBot = "Botty";
                others = ["Trivia"];
                return ["Bot Botty is now the main bot of #c."];
            }
            if (body == "DELBOT #c Trivia") {
                others = [];
                return ["Bot Trivia has been removed from #c."];
            }
            return ["Unexpected " ~ body];
        }
        void drive(ServiceAction action, string params, string revision = "") {
            auto q = r.request(action, params);
            q.expectedRevision = revision;
            const previous = r.results.length;
            r.run(q);
            for (size_t n; n < 20 && r.results.length == previous; ++n) {
                answer(r, cursor, &botReply, version_, false, version_);
                if (r.results.length != previous) break;
                r.host.now += SERVICES_PACE_STEP_MS;
                r.t.tick();
                r.host.drain();
            }
        }
        const label = atheme ? "Atheme" : "Anope";
        enum channel = `{"channel":"#c"}`;
        enum bot = `{"channel":"#c","bot":"Botty"}`;
        drive(ServiceAction.botInfo, channel);
        ok(label ~ " stock BotServ preserves single assignment with no add capability",
            r.last.status == ServiceStatus.confirmed && r.last.data["otherBots"].type == Json.Type.undefined
            && !requestable(r.last.capabilities, ServiceAction.botAdd));
        extension = true;
        drive(ServiceAction.botInfo, channel);
        const before = r.last.revision;
        ok(label ~ " detects the multi-bot module from an empty Other bots row",
            r.last.status == ServiceStatus.confirmed && r.last.data["otherBots"].type == Json.Type.array
            && requestable(r.last.capabilities, ServiceAction.botAdd));
        drive(ServiceAction.botAdd, bot, before);
        ok(label ~ " adds Botty without replacing Trivia", r.last.status == ServiceStatus.confirmed
            && r.last.data["assignedBot"].get!string == "Trivia"
            && r.last.data["otherBots"][0]["nick"].get!string == "Botty");
        const added = r.last.revision;
        drive(ServiceAction.botMain, bot, before);
        ok(label ~ " rejects Make main with an old revision before sending it",
            r.last.status == ServiceStatus.stale && countBody(r, "ADDBOT #c Botty MAIN") == 0);
        drive(ServiceAction.botMain, bot, added);
        ok(label ~ " Make main retains a private previous main", r.last.status == ServiceStatus.confirmed
            && r.last.data["assignedBot"].get!string == "Botty"
            && r.last.data["otherBots"][0]["nick"].get!string == "Trivia");
        drive(ServiceAction.botRemove, `{"channel":"#c","bot":"Trivia"}`, r.last.revision);
        ok(label ~ " removes one bot without removing its new main", r.last.status == ServiceStatus.confirmed
            && r.last.data["assignedBot"].get!string == "Botty" && r.last.data["otherBots"].length == 0);
        mainBot = "Trivia";
        drive(ServiceAction.botInfo, channel);
        wrongAck = true;
        drive(ServiceAction.botAdd, bot, r.last.revision);
        ok(label ~ " refuses an acknowledgment for another channel even if Botty shows up",
            r.last.status == ServiceStatus.unconfirmed);
        others = [];
        wrongAck = false;
        loseOld = true;
        drive(ServiceAction.botInfo, channel);
        drive(ServiceAction.botAdd, bot, r.last.revision);
        ok(label ~ " will not confirm Add if the old main disappeared",
            r.last.status == ServiceStatus.unconfirmed);
    }
    // ── SignalRelay next to an independent main bot ──
    {
        import ircfiber.irc.services_channel : RELAY_CHECK_VERSION;
        import std.algorithm : filter;
        import std.array : array, join;

        auto r = Rig.make();
        size_t cursor;
        string mainBot = "FIBERSERV";
        string[] others;
        string relayState;
        string offered = "SignalRelay";
        string statusBot = "SignalRelay";
        string[] extraReply;
        bool promotes;
        bool swaps;
        // A plain ADDBOT keeps the nick as it was asked for.
        enum PLAIN = "ADDBOT #c signalrelay";
        string[] botReply(string service, string body) {
            if (service != "BotServ") return channelReply(service, body);
            if (body == "INFO #c") {
                string[] info = ["Information about channel \x02#c\x02:",
                    "\x02Bot nick\x02: " ~ (mainBot.length ? mainBot : "not assigned yet")];
                if (relayState.length) info ~= "\x02Relay\x02: " ~ relayState;
                info ~= "\x02Other bots\x02: " ~ (others.length ? others.join(", ") : "none yet");
                if (offered.length) info ~= "\x02Extra relay\x02: " ~ offered;
                return info;
            }
            if (body == "BOTLIST") return ["Bot list:", "\x02FIBERSERV\x02 (-) [Main]", "\x02SignalRelay\x02 (-) [Signal]",
                "\x02Trivia\x02 (-) [Quiz]", "3 bots available."];
            if (body == "HELP ADDBOT") return ["Syntax: \x02ADDBOT \x1fchannel\x1f \x1fnick\x1f [MAIN | EXTRA]\x02"];
            if (body == "HELP DELBOT") return ["Syntax: \x02DELBOT \x1fchannel\x1f \x1fnick\x1f\x02"];
            if (body == "HELP RELAY") return ["Syntax: \x02RELAY \x1Fchannel\x1F PAIR [IN | BOTH]\x02",
                "        \x02RELAY \x1Fchannel\x1F STATUS\x02"];
            if (body == "ADDBOT #c SignalRelay EXTRA") {
                if (extraReply.length) return extraReply;
                if (promotes) {
                    if (mainBot.length) others ~= mainBot;
                    mainBot = "SignalRelay";
                } else others ~= "SignalRelay";
                relayState = "not linked";
                return ["Bot \x02SignalRelay\x02 has been added to #c."];
            }
            if (body == PLAIN) {
                others ~= mainBot;
                mainBot = "SignalRelay";
                relayState = "not linked";
                return ["Bot \x02SignalRelay\x02 has been added to #c."];
            }
            if (body == "ADDBOT #c Trivia MAIN") {
                others = others.filter!(o => o != "Trivia").array ~ mainBot;
                mainBot = "Trivia";
                return ["Bot \x02Trivia\x02 is now the main bot of #c."];
            }
            if (body == "DELBOT #c Trivia") {
                mainBot = "";
                return ["Bot \x02Trivia\x02 has been removed from #c."];
            }
            if (body == "RELAY #c STATUS") return ["Relay for channel \x02#c\x02:", "\x02Bot\x02: " ~ statusBot,
                "\x02Network\x02: Signal", "\x02Connection\x02: connected", "\x02State\x02: " ~ relayState,
                "\x02Replies\x02: available"] ~ (relayState == "waiting for the code" ? ["\x02Code\x02: 8N3-K7P"] : null);
            if (body == "RELAY #c PAIR IN") {
                relayState = "waiting for the code";
                if (swaps) {
                    mainBot = statusBot = "DiscordRelay";
                    others = null;
                }
                return ["The code for \x02#c\x02 is \x028N3-K7P\x02. It works once, for 10 minutes."];
            }
            return ["Unexpected " ~ body];
        }
        void drive(ServiceAction action, string params, string revision = "") {
            auto q = r.request(action, params);
            q.expectedRevision = revision;
            const previous = r.results.length;
            r.run(q);
            for (size_t n; n < 20 && r.results.length == previous; ++n) {
                answer(r, cursor, &botReply, RELAY_CHECK_VERSION, false, RELAY_CHECK_VERSION);
                if (r.results.length != previous) break;
                r.host.now += SERVICES_PACE_STEP_MS;
                r.t.tick();
                r.host.drain();
            }
        }
        enum channel = `{"channel":"#c"}`;
        enum relay = `{"channel":"#c","bot":"signalrelay"}`;
        enum trivia = `{"channel":"#c","bot":"Trivia"}`;
        enum EXTRA = "ADDBOT #c SignalRelay EXTRA";
        string reviewed() {
            drive(ServiceAction.botInfo, channel);
            return r.last.revision;
        }

        offered = "";
        const unoffered = reviewed();
        offered = "SignalRelay";
        drive(ServiceAction.botAdd, relay, unoffered);
        ok("extra relay wire: a review from before the offer is stale and sends nothing",
            r.last.status == ServiceStatus.stale && countBody(r, EXTRA) == 0);
        const before = reviewed();
        ok("extra relay wire: INFO offers SignalRelay while FIBERSERV is the main bot",
            r.last.data["extraRelay"].get!string == "SignalRelay"
            && r.last.data["relayBot"].type == Json.Type.undefined
            && requestable(r.last.capabilities, ServiceAction.botAdd));
        drive(ServiceAction.botAdd, relay, before);
        ok("extra relay wire: EXTRA adds the relay and FIBERSERV stays the main bot",
            r.last.status == ServiceStatus.confirmed && countBody(r, EXTRA) == 1
            && r.last.data["assignedBot"].get!string == "FIBERSERV"
            && r.last.data["otherBots"][0]["nick"].get!string == "SignalRelay"
            && r.last.data["relayBot"].get!string == "SignalRelay" && r.last.data["relay"].get!string == "unlinked"
            && requestable(r.last.capabilities, ServiceAction.relayStatus));
        drive(ServiceAction.botAdd, relay, r.last.revision);
        ok("extra relay wire: a present relay is not added again",
            r.last.reasonCode == "already_assigned" && countBody(r, EXTRA) == 1);
        drive(ServiceAction.relayStatus, channel);
        const status = r.last.revision;
        ok("extra relay wire: STATUS is about SignalRelay, not the main bot",
            r.last.status == ServiceStatus.confirmed && r.last.data["bot"].get!string == "SignalRelay"
            && requestable(r.last.capabilities, ServiceAction.relayPair));

        others ~= "Trivia";
        drive(ServiceAction.botMain, trivia, reviewed());
        ok("extra relay wire: another bot can become the main one", r.last.status == ServiceStatus.confirmed
            && r.last.data["assignedBot"].get!string == "Trivia"
            && r.last.data["relayBot"].get!string == "SignalRelay");
        drive(ServiceAction.botRemove, trivia, r.last.revision);
        ok("extra relay wire: removing the main bot keeps the relay", r.last.status == ServiceStatus.confirmed
            && r.last.data["assignedBot"].type == Json.Type.null_
            && r.last.data["relayBot"].get!string == "SignalRelay");
        drive(ServiceAction.relayStatus, channel);
        ok("extra relay wire: changes of the main bot do not outdate a relay review",
            r.last.status == ServiceStatus.confirmed && r.last.revision == status);
        statusBot = "DiscordRelay";
        drive(ServiceAction.relayStatus, channel);
        ok("extra relay wire: STATUS of another bot than INFO shows is not used",
            r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "relay_unrecognised");
        statusBot = "SignalRelay";
        foreach (swap; [false, true]) {
            swaps = swap;
            relayState = "not linked";
            drive(ServiceAction.relayPair, `{"channel":"#c","direction":"in"}`, status);
            ok(swap ? "extra relay wire: PAIR is not confirmed by the code of a relay that took its place"
                    : "extra relay wire: PAIR of the extra relay is confirmed",
                r.last.status == (swap ? ServiceStatus.unconfirmed : ServiceStatus.confirmed)
                && r.last.reasonCode == (swap ? "readback_mismatch" : "")
                && r.last.data["bot"].get!string == (swap ? "DiscordRelay" : "SignalRelay")
                && countBody(r, "RELAY #c PAIR IN") == (swap ? 2 : 1));
        }
        mainBot = "";
        statusBot = "SignalRelay";

        others = null;
        relayState = "";
        drive(ServiceAction.botAdd, relay, reviewed());
        ok("extra relay wire: without a main bot the place stays empty", r.last.status == ServiceStatus.confirmed
            && countBody(r, EXTRA) == 2 && r.last.data["assignedBot"].type == Json.Type.null_
            && r.last.data["relayBot"].get!string == "SignalRelay");

        promotes = true;
        foreach (main_; ["FIBERSERV", ""]) {
            mainBot = main_;
            others = null;
            relayState = "";
            drive(ServiceAction.botAdd, relay, reviewed());
            ok("extra relay wire: a relay which became the main bot is not confirmed, main '" ~ main_ ~ "'",
                r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "readback_mismatch");
        }
        mainBot = "FIBERSERV";
        others = null;
        relayState = "";
        extraReply = ["Channel \x02#c\x02 relays with \x02DiscordRelay\x02. Remove it first."];
        drive(ServiceAction.botAdd, relay, reviewed());
        ok("extra relay wire: a refusal by services is reported",
            r.last.status == ServiceStatus.rejected && r.last.reasonCode == "relay_bot_in_use");
        extraReply = ["Syntax: \x02ADDBOT \x1fchannel\x1f \x1fnick\x1f [MAIN]\x02"];
        drive(ServiceAction.botAdd, relay, reviewed());
        ok("extra relay wire: services without EXTRA are never asked for a promotion instead",
            r.last.status == ServiceStatus.unconfirmed && countBody(r, PLAIN) == 0);

        const sent = countBody(r, EXTRA);
        mainBot = "DiscordRelay";
        relayState = "on";
        drive(ServiceAction.botAdd, relay, reviewed());
        ok("extra relay wire: a second relay is refused without sending it",
            r.last.status == ServiceStatus.rejected && r.last.reasonCode == "relay_bot_in_use"
            && countBody(r, EXTRA) == sent);

        offered = "";
        mainBot = "FIBERSERV";
        relayState = "";
        drive(ServiceAction.botAdd, relay, reviewed());
        ok("extra relay wire: without the offer a plain ADDBOT still makes the relay the main bot",
            r.last.status == ServiceStatus.confirmed && countBody(r, EXTRA) == sent
            && r.last.data["assignedBot"].get!string == "SignalRelay"
            && r.last.data["relayBot"].get!string == "SignalRelay"
            && r.last.data["extraRelay"].type == Json.Type.undefined);
    }
    {
        auto r = Rig.make();
        size_t cursor;
        bool opened;
        enum version_ = "atheme 7.2.12. services.test :lab [InspIRCd]";
        enum date = "Dec 25 17:47:17 2026 -0800";
        enum divider = "----------------------------------------------------------------";
        enum text = "You have triggered services flood protection.";
        string[] reply(string name, string body) {
            if (body == "LIST") return [opened ? "You have 1 memo (0 new)." : "You have 1 memo (1 new).",
                " ", "- 1 From: nova Sent: " ~ date ~ (opened ? "" : " [unread]")];
            if (body == "READ 1") { opened = true; return ["Memo 1 - Sent by nova, " ~ date, divider, text, divider]; }
            return ["Unexpected " ~ body];
        }
        void drive(ServiceAction action, string params, string revision = "") {
            auto q = r.request(action, params);
            q.expectedRevision = revision;
            const previous = r.results.length;
            r.run(q);
            for (size_t n; n < 20 && r.results.length == previous; ++n) {
                answer(r, cursor, &reply, version_, false, version_);
                if (r.results.length != previous) break;
                r.host.now += SERVICES_PACE_STEP_MS;
                r.t.tick();
                r.host.drain();
            }
        }
        drive(ServiceAction.memoList, "{}");
        ok("Atheme memo LIST keeps the body out of metadata", r.last.status == ServiceStatus.confirmed
            && r.last.data["unreadCount"].get!long == 1 && !r.last.details.length);
        drive(ServiceAction.memoRead, `{"selection":"1"}`, r.last.revision);
        ok("Atheme memo READ treats a fake flood notice as its body, not an instruction",
            r.last.status == ServiceStatus.confirmed && r.last.data["text"].get!string == text
            && r.last.data["inbox"]["unreadCount"].get!long == 0 && !r.last.details.length);
    }
    foreach (recognized; [true, false]) {
        auto r = Rig.make();
        size_t cursor;
        string[] memoReply(string service, string body) {
            if (body == "HELP SEND") return ["Syntax: SEND {nick | channel} memo-text"];
            if (body == "SEND bob candidate-message")
                return [recognized ? "Memo sent to \x02bob\x02." : "Your memo was probably queued."];
            return ["Unknown command"];
        }
        r.run(r.request(ServiceAction.memoSend, `{"recipient":"bob","text":"candidate-message"}`));
        answer(r, cursor, &memoReply);
        ok(recognized ? "candidate memo mutation confirms its exact acknowledgement with one send"
                : "unknown candidate mutation acknowledgement stays unconfirmed with no retry",
            r.last.status == (recognized ? ServiceStatus.confirmed : ServiceStatus.unconfirmed)
            && countBody(r, "SEND bob candidate-message") == 1 && countBody(r, "HELP SEND") == 1);
    }
    {
        auto r = Rig.make();
        size_t cursor;
        bool compatibleRead;
        bool readSent;
        string[] memoReply(string service, string body) {
            if (body == "LIST")
                return ["Memos for acct:", "Number  Sender  Date/Time",
                    (readSent ? "  1" : "* 1") ~ "     bob     Nov 06 2026"];
            if (body == "HELP READ") return compatibleRead
                ? ["Syntax: READ [channel] {num | list | LAST | NEW | ALL}"]
                : ["This command requires the permission memoserv/read."];
            if (body == "HELP SEND") return ["Syntax: SEND {nick | channel} memo-text"];
            if (body == "HELP DEL") return ["Syntax: DEL [channel] {num | list | LAST | ALL}"];
            if (body == "READ 1") {
                readSent = true;
                return ["Memo 1 from bob (Nov 06 2026).", "candidate memo body"];
            }
            return ["Unknown command"];
        }
        r.run(r.request(ServiceAction.memoList, `{}`));
        answer(r, cursor, &memoReply);
        ok("memo discovery lists without reading and cannot infer READ syntax from permission prose",
            r.last.status == ServiceStatus.confirmed && countBody(r, "READ 1") == 0
            && !requestable(r.last.capabilities, ServiceAction.memoRead)
            && requestable(r.last.capabilities, ServiceAction.memoSend));
        const reviewedInbox = r.last.revision;
        auto read = r.request(ServiceAction.memoRead, `{"selection":"1"}`);
        read.expectedRevision = r.last.revision;
        r.run(read);
        answer(r, cursor, &memoReply);
        ok("explicit memo READ still needs its own strict mutation proof",
            r.last.status != ServiceStatus.confirmed && countBody(r, "READ 1") == 0
            && countBody(r, "HELP READ") == 2);
        compatibleRead = true;
        read = r.request(ServiceAction.memoRead, `{"selection":"1"}`);
        read.expectedRevision = reviewedInbox;
        r.run(read);
        answer(r, cursor, &memoReply);
        ok("explicit candidate READ makes one write and confirms only after the fresh LIST marks it read",
            r.last.status == ServiceStatus.confirmed && countBody(r, "READ 1") == 1
            && countBody(r, "LIST") == 3 && r.last.data["text"].get!string == "candidate memo body");
        ok("memo body remains private rather than appearing in generic result details",
            !r.last.details.canFind("candidate memo body"));
    }
    foreach (scenario; ["all", "leftover", "empty", "stale"]) {
        auto r = Rig.make();
        size_t cursor;
        bool deleted;
        string[] memoReply(string service, string body) {
            if (body == "LIST")
                return scenario == "empty" || (scenario == "all" && deleted) ? ["You have no memos."]
                    : ["Memos for acct:", "Number  Sender  Date/Time", "* 1     bob     Nov 06 2026",
                        "  2     carol   Nov 07 2026"];
            if (body == "HELP DEL") return ["Syntax: DEL [channel] {num | list | LAST | ALL}"];
            if (body == "DEL ALL") {
                deleted = true;
                return ["All of your memos have been deleted."];
            }
            return ["Unknown command"];
        }
        r.run(r.request(ServiceAction.memoList, `{}`));
        answer(r, cursor, &memoReply);
        auto del = r.request(ServiceAction.memoDelete, `{"all":true}`);
        del.expectedRevision = scenario == "stale" ? "stale-revision" : r.last.revision;
        r.run(del);
        answer(r, cursor, &memoReply);
        if (scenario == "all")
            ok("memo DEL ALL sends one native command and confirms only an empty fresh LIST",
                r.last.status == ServiceStatus.confirmed && countBody(r, "DEL ALL") == 1
                && r.last.data["entries"].length == 0);
        else if (scenario == "leftover")
            ok("memo DEL ALL stays unconfirmed when the fresh LIST still shows memos",
                r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "readback_mismatch"
                && countBody(r, "DEL ALL") == 1);
        else if (scenario == "empty")
            ok("memo DEL ALL on an empty inbox is rejected without a write",
                r.last.status == ServiceStatus.rejected && r.last.reasonCode == "memo_not_found"
                && countBody(r, "DEL ALL") == 0);
        else
            ok("memo DEL ALL with a stale reviewed revision never writes",
                r.last.status != ServiceStatus.confirmed && countBody(r, "DEL ALL") == 0);
    }
    {
        auto r = Rig.make();
        size_t cursor;
        bool readSent;
        string[] memoReply(string service, string body) {
            if (body == "LIST #fiber")
                return ["Memos for #fiber:", "Number  Sender  Date/Time",
                    (readSent ? "  1" : "* 1") ~ "     bob     Nov 06 2026"];
            if (body == "LIST")
                return ["Memos for acct:", "Number  Sender  Date/Time", "* 1     carol   Nov 07 2026"];
            if (body == "HELP READ") return ["Syntax: READ [channel] {num | list | LAST | NEW | ALL}"];
            if (body == "HELP SEND") return ["Syntax: SEND {nick | channel} memo-text"];
            if (body == "HELP DEL") return ["Syntax: DEL [channel] {num | list | LAST | ALL}"];
            if (body == "READ #fiber 1") {
                readSent = true;
                return ["Memo 1 from bob (Nov 06 2026).", "channel memo body"];
            }
            return ["Unknown command"];
        }
        r.run(r.request(ServiceAction.memoList, `{"channel":"#fiber"}`));
        answer(r, cursor, &memoReply);
        ok("channel memo LIST sends one LIST <channel> and no bare LIST",
            r.last.status == ServiceStatus.confirmed && countBody(r, "LIST #fiber") == 1
            && countBody(r, "LIST") == 0 && r.last.data["channel"].get!string == "#fiber");
        const channelRevision = r.last.revision;
        auto read = r.request(ServiceAction.memoRead, `{"selection":"1","channel":"#fiber"}`);
        read.expectedRevision = channelRevision;
        r.run(read);
        answer(r, cursor, &memoReply);
        ok("channel memo READ sends one READ <channel> n and confirms after the channel read-back",
            r.last.status == ServiceStatus.confirmed && countBody(r, "READ #fiber 1") == 1
            && countBody(r, "READ 1") == 0 && r.last.data["text"].get!string == "channel memo body"
            && r.last.data["channel"].get!string == "#fiber");
        r.run(r.request(ServiceAction.memoList, `{}`));
        answer(r, cursor, &memoReply);
        ok("a personal LIST after a channel one still sends a bare LIST under a different revision",
            r.last.status == ServiceStatus.confirmed && countBody(r, "LIST") == 1
            && r.last.revision != channelRevision);
    }
    foreach (scenario; ["all", "leftover", "notRegistered", "denied", "wrongChannel"]) {
        auto r = Rig.make();
        size_t cursor;
        bool deleted;
        string[] memoReply(string service, string body) {
            if (body == "LIST #fiber") {
                if (scenario == "notRegistered") return ["Channel \x02#fiber\x02 isn't registered."];
                if (scenario == "denied") return ["Access denied."];
                if (scenario == "wrongChannel") return ["Memos for #other:", "Number  Sender  Date/Time",
                    "* 1     bob     Nov 06 2026"];
                return scenario == "all" && deleted ? ["#fiber has no memos."]
                    : ["Memos for #fiber:", "Number  Sender  Date/Time", "* 1     bob     Nov 06 2026"];
            }
            if (body == "HELP DEL") return ["Syntax: DEL [channel] {num | list | LAST | ALL}"];
            if (body == "DEL #fiber ALL") {
                deleted = true;
                return ["All memos for channel #fiber have been deleted."];
            }
            return ["Unknown command"];
        }
        r.run(r.request(ServiceAction.memoList, `{"channel":"#fiber"}`));
        answer(r, cursor, &memoReply);
        if (scenario == "notRegistered")
            ok("channel memo LIST of an unregistered channel is rejected channel_not_registered",
                r.last.status == ServiceStatus.rejected && r.last.reasonCode == "channel_not_registered");
        else if (scenario == "denied")
            ok("channel memo LIST without the MEMO privilege is rejected access_denied",
                r.last.status == ServiceStatus.rejected && r.last.reasonCode == "access_denied");
        else if (scenario == "wrongChannel")
            ok("channel memo LIST answering for another channel is never accepted",
                r.last.status != ServiceStatus.confirmed);
        else {
            auto del = r.request(ServiceAction.memoDelete, `{"all":true,"channel":"#fiber"}`);
            del.expectedRevision = r.last.revision;
            r.run(del);
            answer(r, cursor, &memoReply);
            if (scenario == "all")
                ok("channel memo DEL ALL sends one DEL <channel> ALL and confirms only the empty channel read-back",
                    r.last.status == ServiceStatus.confirmed && countBody(r, "DEL #fiber ALL") == 1
                    && countBody(r, "DEL ALL") == 0 && r.last.data["entries"].length == 0);
            else
                ok("channel memo DEL ALL stays unconfirmed when the channel read-back still lists memos",
                    r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "readback_mismatch"
                    && countBody(r, "DEL #fiber ALL") == 1);
        }
    }
    {
        static immutable ignoreHelp = ["Syntax: IGNORE [channel] ADD entry", "        IGNORE [channel] DEL entry",
            "        IGNORE [channel] LIST"];
        foreach (shape; ["empty", "fixed", "flexible", "v20header", "garbage"]) {
            auto r = Rig.make();
            size_t cursor;
            string[] ignoreReply(string service, string body) {
                if (body == "HELP IGNORE") return ignoreHelp.dup;
                if (body == "IGNORE LIST") {
                    switch (shape) {
                        case "empty": return ["Memo ignore list is empty."];
                        case "fixed": return ["Memo ignore list:", "Mask", "bob", "*!*@spam.example"];
                        case "flexible": return ["Memo ignore list:", "bob", "*!*@spam.example"];
                        case "v20header": return ["Ignore list:", "Mask", "bob", "*!*@spam.example"];
                        default: return ["something unexpected"];
                    }
                }
                return ["Unknown command"];
            }
            r.run(r.request(ServiceAction.memoIgnoreList, `{}`));
            answer(r, cursor, &ignoreReply);
            if (shape == "empty")
                ok("memo IGNORE LIST reads an empty list and narrows unblock",
                    r.last.status == ServiceStatus.confirmed && r.last.data["entries"].length == 0
                    && !requestable(r.last.capabilities, ServiceAction.memoIgnoreRemove)
                    && requestable(r.last.capabilities, ServiceAction.memoIgnoreAdd));
            else if (shape == "garbage")
                ok("memo IGNORE LIST with an unknown shape is unconfirmed",
                    r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "unrecognized_reply");
            else
                ok("memo IGNORE LIST parses the " ~ shape ~ " form into two entries",
                    r.last.status == ServiceStatus.confirmed && r.last.data["entries"].length == 2
                    && r.last.data["entries"][1]["mask"].get!string == "*!*@spam.example"
                    && requestable(r.last.capabilities, ServiceAction.memoIgnoreRemove));
        }
        foreach (scenario; ["ok", "dup", "mismatch", "stale", "invalid"]) {
            auto r = Rig.make();
            size_t cursor;
            string[] masks = scenario == "dup" ? ["Carol"] : ["bob"];
            string[] ignoreReply(string service, string body) {
                if (body == "HELP IGNORE") return ignoreHelp.dup;
                if (body == "IGNORE LIST") return ["Memo ignore list:", "Mask"] ~ masks;
                if (body == "IGNORE ADD carol") {
                    if (scenario != "mismatch") masks ~= "carol";
                    return ["\x02carol\x02 added to ignore list."];
                }
                return ["Unknown command"];
            }
            r.run(r.request(ServiceAction.memoIgnoreList, `{}`));
            answer(r, cursor, &ignoreReply);
            auto add = r.request(ServiceAction.memoIgnoreAdd,
                scenario == "invalid" ? `{"entry":"Mask"}` : `{"entry":"carol"}`);
            add.expectedRevision = scenario == "stale" ? "stale-revision" : r.last.revision;
            r.run(add);
            answer(r, cursor, &ignoreReply);
            if (scenario == "ok")
                ok("memo IGNORE ADD sends one native command and confirms only a fresh list containing the entry",
                    r.last.status == ServiceStatus.confirmed && countBody(r, "IGNORE ADD carol") == 1
                    && r.last.data["entries"].length == 2
                    && r.last.data["entries"][1]["mask"].get!string == "carol");
            else if (scenario == "dup")
                ok("memo IGNORE ADD of an already listed name (other case) is rejected without a write",
                    r.last.status == ServiceStatus.rejected && r.last.reasonCode == "already_ignored"
                    && countBody(r, "IGNORE ADD carol") == 0);
            else if (scenario == "mismatch")
                ok("memo IGNORE ADD stays unconfirmed when the fresh list lacks the entry",
                    r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "readback_mismatch"
                    && countBody(r, "IGNORE ADD carol") == 1);
            else if (scenario == "stale")
                ok("memo IGNORE ADD with a stale reviewed revision never writes",
                    r.last.status != ServiceStatus.confirmed && countBody(r, "IGNORE ADD carol") == 0);
            else
                ok("memo IGNORE ADD of the table's column title is rejected before any write",
                    r.last.status == ServiceStatus.rejected && r.last.reasonCode == "invalid_entry"
                    && countBody(r, "IGNORE ADD Mask") == 0);
        }
        foreach (scenario; ["present", "absent", "last"]) {
            auto r = Rig.make();
            size_t cursor;
            string[] masks = scenario == "last" ? ["bob"] : ["bob", "carol"];
            string[] ignoreReply(string service, string body) {
                if (body == "HELP IGNORE") return ignoreHelp.dup;
                if (body == "IGNORE LIST")
                    return masks.length ? ["Memo ignore list:", "Mask"] ~ masks : ["Memo ignore list is empty."];
                if (body == "IGNORE DEL bob") {
                    masks = masks.filter!(m => m != "bob").array;
                    return ["\x02bob\x02 removed from the ignore list."];
                }
                return ["Unknown command"];
            }
            r.run(r.request(ServiceAction.memoIgnoreList, `{}`));
            answer(r, cursor, &ignoreReply);
            auto del = r.request(ServiceAction.memoIgnoreRemove,
                scenario == "absent" ? `{"entry":"dave"}` : `{"entry":"bob"}`);
            del.expectedRevision = r.last.revision;
            r.run(del);
            answer(r, cursor, &ignoreReply);
            if (scenario == "present")
                ok("memo IGNORE DEL sends one native command and confirms only a fresh list without the entry",
                    r.last.status == ServiceStatus.confirmed && countBody(r, "IGNORE DEL bob") == 1
                    && r.last.data["entries"].length == 1);
            else if (scenario == "absent")
                ok("memo IGNORE DEL of an unlisted name is rejected without a write",
                    r.last.status == ServiceStatus.rejected && r.last.reasonCode == "not_ignored"
                    && countBody(r, "IGNORE DEL dave") == 0);
            else
                ok("memo IGNORE DEL of the last entry confirms an empty list",
                    r.last.status == ServiceStatus.confirmed && countBody(r, "IGNORE DEL bob") == 1
                    && r.last.data["entries"].length == 0);
        }
    }
    {
        static immutable limitHelp = ["Syntax: LIMIT [channel] limit", " ",
            "Sets the maximum number of memos you (or the given channel) are allowed to have. If you set this to 0, "
            ~ "no one will be able to send any memos to you. However, you cannot set this any higher than 20."];
        struct InfoCase { string line; long limit; bool locked; }
        static immutable infoCases = [
            InfoCase("Your memo limit is \x0220\x02.", 20, false),
            InfoCase("Your memo limit is \x0220\x02, and may not be changed.", 20, true),
            InfoCase("Your memo limit is \x020\x02; you will not receive any new memos.", 0, false),
            InfoCase("Your memo limit is \x020\x02; you will not receive any new memos. You cannot change this limit.",
                0, true),
            InfoCase("You have no limit on the number of memos you may keep.", -1, false),
        ];
        foreach (info; infoCases) {
            auto r = Rig.make();
            size_t cursor;
            string[] settingsReply(string service, string body) {
                if (body == "HELP INFO") return ["Syntax: INFO [nick | channel]"];
                if (body == "HELP SET LIMIT") return limitHelp.dup;
                if (body == "INFO") return ["You have 3 memos, and 1 is unread.", info.line];
                return ["Unknown command"];
            }
            r.run(r.request(ServiceAction.memoSettings, `{}`));
            answer(r, cursor, &settingsReply);
            const data = r.last.data;
            ok("memo INFO reads the limit form: " ~ info.line,
                r.last.status == ServiceStatus.confirmed && data["locked"].get!bool == info.locked
                && (info.limit < 0 ? data["limit"].type == Json.Type.null_ : data["limit"].get!long == info.limit));
        }
        foreach (shape; ["two", "none"]) {
            auto r = Rig.make();
            size_t cursor;
            string[] settingsReply(string service, string body) {
                if (body == "HELP INFO") return ["Syntax: INFO [nick | channel]"];
                if (body == "INFO")
                    return shape == "two" ? ["Your memo limit is \x0220\x02.", "Your memo limit is \x0221\x02."]
                        : ["You have 3 memos."];
                return ["Unknown command"];
            }
            r.run(r.request(ServiceAction.memoSettings, `{}`));
            answer(r, cursor, &settingsReply);
            ok("memo INFO with " ~ shape ~ " limit lines is unconfirmed",
                r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "unrecognized_reply");
        }
        static immutable wrappedHelp = ["Syntax: LIMIT [channel] limit", " ",
            "Sets the maximum number of memos you (or the given channel)", "are allowed to have. If you set this to 0, no one will be",
            "able to send any memos to you.  However, you cannot set", "this any higher than 35."];
        foreach (wrapped; [false, true]) {
            auto r = Rig.make();
            size_t cursor;
            string[] settingsReply(string service, string body) {
                if (body == "HELP INFO") return ["Syntax: INFO [nick | channel]"];
                if (body == "HELP SET LIMIT") return wrapped ? wrappedHelp.dup : limitHelp.dup;
                if (body == "INFO") return ["Your memo limit is \x0220\x02."];
                return ["Unknown command"];
            }
            r.run(r.request(ServiceAction.memoSettings, `{}`));
            answer(r, cursor, &settingsReply);
            ok(wrapped ? "memo INFO reads the network maximum from the hard-wrapped 2.0 HELP SET LIMIT prose"
                    : "memo INFO reports the network maximum from the cached HELP SET LIMIT prose",
                r.last.status == ServiceStatus.confirmed && r.last.data["maxLimit"].type == Json.Type.int_
                && r.last.data["maxLimit"].get!long == (wrapped ? 35 : 20)
                && requestable(r.last.capabilities, ServiceAction.memoLimitSet));
        }
        foreach (scenario; ["disable", "enable", "locked", "unchanged", "refused", "mismatch", "stale"]) {
            auto r = Rig.make();
            size_t cursor;
            long limit = scenario == "enable" ? 0 : 20;
            string[] limitReply(string service, string body) {
                if (body == "HELP INFO") return ["Syntax: INFO [nick | channel]"];
                if (body == "HELP SET LIMIT") return limitHelp.dup;
                if (body == "INFO") {
                    if (scenario == "locked") return ["Your memo limit is \x0220\x02, and may not be changed."];
                    return limit == 0 ? ["Your memo limit is \x020\x02; you will not receive any new memos."]
                        : ["Your memo limit is \x02" ~ limit.to!string ~ "\x02."];
                }
                if (body == "SET LIMIT 0") {
                    if (scenario != "mismatch") limit = 0;
                    return ["You will no longer be able to receive memos."];
                }
                if (body == "SET LIMIT 20") {
                    limit = 20;
                    return ["Your memo limit has been set to \x0220\x02."];
                }
                if (body == "SET LIMIT 50") return ["You cannot set your memo limit higher than 10."];
                return ["Unknown command"];
            }
            r.run(r.request(ServiceAction.memoSettings, `{}`));
            answer(r, cursor, &limitReply);
            const target = scenario == "enable" || scenario == "unchanged" ? 20 : scenario == "refused" ? 50 : 0;
            auto set = r.request(ServiceAction.memoLimitSet, `{"limit":` ~ target.to!string ~ `}`);
            set.expectedRevision = scenario == "stale" ? "stale-revision" : r.last.revision;
            r.run(set);
            answer(r, cursor, &limitReply);
            const writes = countBody(r, "SET LIMIT 0") + countBody(r, "SET LIMIT 20") + countBody(r, "SET LIMIT 50");
            if (scenario == "disable")
                ok("memo SET LIMIT 0 sends one native command and confirms only a fresh INFO showing 0",
                    r.last.status == ServiceStatus.confirmed && writes == 1 && r.last.data["limit"].get!long == 0);
            else if (scenario == "enable")
                ok("memo SET LIMIT n re-enables incoming memos and confirms the fresh limit",
                    r.last.status == ServiceStatus.confirmed && writes == 1 && r.last.data["limit"].get!long == 20);
            else if (scenario == "locked")
                ok("memo SET LIMIT on a locked limit is rejected without a write",
                    r.last.status == ServiceStatus.rejected && r.last.reasonCode == "memo_limit_locked"
                    && writes == 0);
            else if (scenario == "unchanged")
                ok("memo SET LIMIT to the current limit is rejected without a write",
                    r.last.status == ServiceStatus.rejected && r.last.reasonCode == "limit_unchanged"
                    && writes == 0);
            else if (scenario == "refused")
                ok("memo SET LIMIT above the network maximum maps its refusal",
                    r.last.status == ServiceStatus.rejected && r.last.reasonCode == "limit_above_maximum"
                    && writes == 1);
            else if (scenario == "mismatch")
                ok("memo SET LIMIT stays unconfirmed when the fresh INFO shows the old limit",
                    r.last.status == ServiceStatus.unconfirmed && r.last.reasonCode == "readback_mismatch"
                    && writes == 1);
            else
                ok("memo SET LIMIT with a stale reviewed revision never writes",
                    r.last.status != ServiceStatus.confirmed && writes == 0);
        }
    }
    {
        auto r = Rig.make();
        size_t cursor;
        string[] statsReply(string service, string body) {
            if (body == "HELP STATS")
                return ["Syntax: STATS [AKILL | HASH | PASSWORD | UPLINK | UPTIME | ALL | RESET]"];
            if (body == "STATS") return ["Current users: \x0210\x02 (\x021\x02 ops)", "Services up 1 day."];
            if (body == "STATS AKILL") return ["Current number of AKILLs: \x020\x02"];
            return ["Unknown command"];
        }
        r.run(r.request(ServiceAction.operStats, `{}`));
        answer(r, cursor, &statsReply);
        ok("registered staff adapter consumes candidate literal STATS syntax and real statistics",
            r.last.status == ServiceStatus.confirmed && r.last.data["fields"].length >= 3
            && requestable(r.last.capabilities, ServiceAction.operStats));
    }
    foreach (peerVersion; ["Anope-2.1.28-git (differenthash)", "Anope-2.0.20", "Anope-9.0.0"]) {
        auto r = Rig.make();
        size_t cursor;
        string[] hostReply(string service, string body) {
            if (service == "NickServ" && body.startsWith("INFO "))
                return ["Information about nick \x02me\x02:", "Account: acct (ID: 8)", "VHost: cloak.example"];
            if (body == "HELP REQUEST") return ["Syntax: REQUEST vhost"];
            if (body == "HELP ON") return ["Syntax: ON"];
            if (body == "HELP OFF") return ["Syntax: OFF"];
            return ["Unknown command"];
        }
        r.run(r.request(ServiceAction.hostInfo, `{}`));
        answer(r, cursor, &hostReply, peerVersion);
        const sameProfile = peerVersion.startsWith("Anope-2.1.");
        ok("peer decoder baseline binding: " ~ peerVersion,
            sameProfile ? r.last.status == ServiceStatus.confirmed && countBody(r, "INFO me") == 1
                : r.last.status != ServiceStatus.confirmed && countBody(r, "INFO me") == 0);
    }
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.accountIdentify, `{"account":"acct","password":"candidate-secret"}`));
        // A mismatched pin must reject before even a sensitive HELP/write.
        answer(r, cursor, &channelReply, netcrave, true);
        ok("candidate syntax never bypasses an untrusted NickServ pin",
            r.last.reasonCode == "pin_mismatch"
            && !r.host.written.any!(l => l.canFind(" :IDENTIFY")));
    }
    {
        ServicesEndpoint ep;
        ep.service = ServiceId.chanServ;
        ep.nick = "ChanServ"; ep.ident = "services"; ep.host = ep.server = "services.test";
        ep.version_ = netcrave;
        auto basis = Json(["kind": Json("channel"), "channel": Json("#c")]);
        const revision = servicesRevisionFor(ep, ServicesActor(ServicesActorState.account, "acct"), NET, basis);
        ep.version_ = "Anope-2.1.28-git (differenthash)";
        ok("review revision binds the observed VERSION even within one candidate family",
            revision != servicesRevisionFor(ep, ServicesActor(ServicesActorState.account, "acct"), NET, basis));
    }
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.channelInfo, `{"channel":"#c"}`));
        answer(r, cursor, &channelReply);
        const reviewed = r.last.revision;
        r.t.onConfigChanged(); // Force a fresh endpoint VERSION, retaining channel state.
        auto write = r.request(ServiceAction.channelKeepTopic, `{"channel":"#c","enabled":true}`);
        write.expectedRevision = reviewed;
        r.run(write);
        answer(r, cursor, &channelReply, netcrave, false, "Anope-2.1.28-git (changedbuild)");
        ok("a changed observed VERSION rejects the stale review before any native write",
            r.last.status == ServiceStatus.stale && r.last.reasonCode == "revision_changed"
            && countBody(r, "SET KEEPTOPIC #c ON") == 0);
    }
}

void nativeChecks() {
    stderr.writeln("\n[services.native] protected unlabelled socket lane");
    Rig nativeRig() {
        auto r = Rig.make(false);
        r.host.who = ServicesActor(ServicesActorState.none, "");
        r.host.cfg.provider = ServicesProvider.disabled;
        r.host.caps["draft/account-registration"] = "min-password-length=4,max-password-length=32";
        return r;
    }
    bool verdict(ref Rig r, string line, bool historical = false, bool backlog = false) {
        auto event = parseIRCLineNamed(line, "net", NET);
        return r.t.interceptNative(event, historical, backlog);
    }
    {
        auto r = nativeRig();
        r.run(r.request(ServiceAction.accountInfo, `{"targetNick":"me"}`, ""));
        ok("native identity capabilities work with legacy services disabled",
            r.last.status == ServiceStatus.confirmed
            && r.last.capabilities["accountRegister"]["registration"]["protocol"].get!string == "native"
            && !r.host.written.length);
        r.run(r.request(ServiceAction.accountRegister, `{"password":"é pw"}`, ""));
        ok("native UTF8 password with spaces uses trailing parameter and no label",
            r.host.written == ["REGISTER * * :é pw"] && r.results.length == 1);
        ok("ACK is not a native verdict", !verdict(r, ":irc.test ACK") && r.results.length == 1);
        verdict(r, ":evil!user@host REGISTER SUCCESS me :forged");
        verdict(r, ":irc.test REGISTER SUCCESS other :wrong account");
        verdict(r, ":irc.test REGISTER SUCCESS me :archive", true);
        verdict(r, ":irc.test REGISTER SUCCESS me :backlog", false, true);
        ok("forged history backlog and other-account verdicts never settle",
            r.results.length == 1 && !r.host.adopted.length);
        verdict(r, ":irc.test REGISTER VERIFICATION_REQUIRED me :Use your private code");
        ok("verification instructions are private and are not identity evidence",
            r.results.length == 2 && r.last.status == ServiceStatus.confirmed
            && r.last.data["state"].get!string == "verification_required"
            && r.last.data["instructions"].get!string == "Use your private code"
            && !r.host.adopted.length);
        r.run(r.request(ServiceAction.accountConfirm, `{"code":"wrong code"}`, ""));
        verdict(r, ":irc.test FAIL VERIFY INVALID_CODE me :A safe refusal");
        ok("definitive VERIFY failure permits correction", r.last.status == ServiceStatus.rejected);
        r.run(r.request(ServiceAction.accountConfirm, `{"code":"right code"}`, ""));
        verdict(r, ":irc.test VERIFY SUCCESS me :Verified");
        ok("authentic native SUCCESS adopts only its requested account",
            r.last.status == ServiceStatus.confirmed && r.host.adopted == "me"
            && r.host.written[$ - 1] == "VERIFY * :right code");
    }
    {
        auto r = nativeRig();
        r.run(r.request(ServiceAction.accountRegister, `{"password":"valid pw"}`, ""));
        r.host.now += SERVICES_TRANSACTION_CAP_MS;
        r.t.tick();
        const marker = r.t.marker();
        ok("timeout retains only a nonsecret unresolved socket marker",
            r.last.status == ServiceStatus.unconfirmed && marker.native.unresolved
            && marker.native.account == "me" && marker.native.command == "REGISTER"
            && marker.native.mode == "unlabelled" && marker.native.socketId == r.host.socketId);
        r.run(r.request(ServiceAction.accountConfirm, `{"code":"next"}`, ""));
        ok("timeout never unlocks an indistinguishable successor",
            r.last.reasonCode == "native_auth_unresolved" && r.host.written.length == 1);
        verdict(r, ":irc.test REGISTER SUCCESS me :Late");
        ok("late terminal drain does not authenticate or deliver another result",
            !r.host.adopted.length && !r.t.marker().native.unresolved && r.results.length == 2);
        r.run(r.request(ServiceAction.accountConfirm, `{"code":"next"}`, ""));
        ok("authentic drain releases lane", r.host.written.length == 2);
        r.t.onRegistrationCapabilityChanged();
        ok("capability changes retire dispatched work without losing quarantine",
            r.last.status == ServiceStatus.unconfirmed && r.t.marker().native.unresolved);
        r.host.socketId = "replacement-socket";
        r.t.tick();
        ok("replacement socket discards unresolved old ownership", !r.t.marker().native.unresolved);
    }
    {
        auto r = nativeRig();
        r.host.paced = true;
        r.run(r.request(ServiceAction.accountRegister, `{"password":"valid pw"}`, ""));
        r.host.caps["draft/account-registration"] = "email-required";
        ok("native write revalidates capability options before dispatch",
            !r.t.nextWrite().length && r.last.status == ServiceStatus.stale
            && !r.host.written.length && !r.t.marker().native.unresolved);
        r.host.paced = false;
        r.run(r.request(ServiceAction.accountRegister, `{"password":"valid pw"}`, ""));
        ok("email-required is enforced before write", r.last.reasonCode == "email_required");
        r.host.caps["draft/account-registration"] = "min-password-length=6";
        r.run(r.request(ServiceAction.accountRegister, `{"password":"éé"}`, ""));
        ok("native minimum counts UTF8 bytes", r.last.reasonCode == "password_length");
        r.run(r.request(ServiceAction.accountRegister, `{"password":"abcdef","account":"other"}`, ""));
        ok("custom account requires advertised support", r.last.reasonCode == "custom_account_name_unsupported");
        ServicesQuietMarker marker;
        marker.native = NativeQuietMarker("", "", "", "invalid", true);
        r.t.restoreQuiet(marker);
        r.run(r.request(ServiceAction.accountConfirm, `{"code":"next"}`, ""));
        verdict(r, ":irc.test VERIFY SUCCESS me :Cannot drain malformed ownership");
        ok("malformed transferred marker fails closed until socket replacement",
            r.last.reasonCode == "native_auth_unresolved" && r.t.marker().native.unresolved);
    }
    {
        auto r = nativeRig();
        r.run(r.request(ServiceAction.accountRegister, `{"password":"valid pw"}`, ""));
        auto marker = r.t.marker();
        r.t.onDetach();
        auto adopted = nativeRig();
        adopted.t.restoreQuiet(marker);
        verdict(adopted, ":irc.test REGISTER VERIFICATION_REQUIRED me :Old private instructions", false, true);
        ok("holder terminal drains transferred ownership without delivering private instructions",
            !adopted.t.marker().native.unresolved && !adopted.results.length && !adopted.host.adopted.length);
        ok("tagged and prefixed native manual commands are sensitive",
            sensitiveServiceLine("@label=x :me!u@h REGISTER * * :canary pw", r.host.cfg)
            && sensitiveServiceLine("VERIFY * :canary code", r.host.cfg));
    }
    {
        auto r = nativeRig();
        ok("manual native raw uses the same protected unlabelled lane",
            r.t.submitManualNative("@label=client REGISTER * * :manual pw", r.host.epoch)
            && r.host.written == ["REGISTER * * :manual pw"] && !r.results.length);
        r.host.epoch = randomUUID().toString;
        r.t.onEpoch();
        r.run(r.request(ServiceAction.accountConfirm, `{"code":"next"}`, ""));
        ok("epoch replacement on retained socket never clears native uncertainty",
            r.last.reasonCode == "native_auth_unresolved" && r.host.written.length == 1);
        verdict(r, ":irc.test REGISTER SUCCESS me :Drain old manual work");
        ok("manual late drain cannot fabricate identity", !r.host.adopted.length);
    }
    {
        import std.array : replicate;
        auto r = nativeRig();
        r.host.caps.remove("draft/account-registration");
        r.run(r.request(ServiceAction.accountRegister, `{"password":"valid pw"}`, ""));
        ok("unACKed native capability uses the real legacy unsupported path",
            r.last.reasonCode == "services_disabled" && !r.host.written.length);
        r.host.caps["draft/account-registration"] = "";
        r.run(r.request(ServiceAction.accountRegister, Json(["password": Json("p".replicate(500))]).toString, ""));
        ok("actual IRC line budget is enforced without splitting native secrets",
            r.last.reasonCode == "line_too_long" && !r.host.written.length);
        r.host.caps["draft/account-registration"] = "before-connect,custom-account-name,email-required";
        r.run(r.request(ServiceAction.accountRegister,
            `{"password":"valid pw","account":"custom","email":"scratch@example.test"}`, ""));
        ok("advertised custom account and email survive native wire admission",
            r.host.written == ["REGISTER custom scratch@example.test :valid pw"]);
        verdict(r, ":irc.test REGISTER SUCCESS CUSTOM :Created");
        ok("server-returned account spelling is retained as identity evidence", r.host.adopted == "CUSTOM");
    }
    {
        auto r = nativeRig();
        r.host.paced = true;
        r.run(r.request(ServiceAction.accountRegister, `{"password":"valid pw"}`, ""));
        r.t.prepareNativeDetach();
        ok("graceful handoff never quarantines a native command that was not dispatched",
            r.last.status == ServiceStatus.stale && !r.t.marker().native.unresolved && !r.t.queued);
        r.run(r.request(ServiceAction.accountConfirm, `{"code":"next"}`, ""));
        r.t.failClosedMeta();
        ok("failed holder marker write drops unsent native secret and releases lane",
            r.last.reasonCode == "meta_unavailable" && !r.t.marker().native.unresolved && !r.t.queued);
    }
}

void wireChecks() {
    stderr.writeln("\n[services.wire] PersistentIRCClient over a localhost fake Anope");
    string[] wire;
    foreach (c; servicesTransportWireChecks(wire)) ok(c.name, c.passed);
    stderr.writeln("  wire (", wire.length, " lines):");
    foreach (l; wire) {
        string shown;
        foreach (ch; l) shown ~= ch == '\x01' ? "\\x01" : [ch];
        stderr.writeln("    > ", shown);
    }
}

/// RECOVER keeps its verified frame across a live own-nick transition.
/// These controls exercise the real externally pinned 2.0 adapter: neither
/// the recognized acknowledgement nor the rename can replace an end fence.
void recoveryTransitionChecks() {
    import ircfiber.irc.services_identity : registerIdentityServicesOperations;

    stderr.writeln("\n[services.recovery] Anope 2.0 own-nick transition controls");
    registerIdentityServicesOperations();
    scope (exit) {
        clearServicesOperations();
        setLegacyAuthTerminalClassifier(null);
    }
    foreach (ordering; ["nick_before_fence", "missing_fence", "captured_fence_before_nick"]) {
        const captured = ordering == "captured_fence_before_nick";
        const completeFence = ordering != "missing_fence";
        auto r = Rig.make(false);
        r.host.cfg.provider = ServicesProvider.anope;
        r.host.cfg.server = "svc.extnet.test";
        r.host.cfg.pins[ServiceId.nickServ] = ServicePin("NickSvc", "services", "agents.extnet.test");
        enum external = ":NickSvc!services@agents.extnet.test ";
        r.run(r.request(ServiceAction.accountRecover, `{"nick":"reclaimed","password":"private-test-password"}`));
        r.verify("agents.extnet.test", "svc.extnet.test", "NickSvc", "Anope-2.0.20 svc.extnet.test");
        r.fenceReply(0, external);
        r.feed(external ~ "NOTICE me :Syntax: RECOVER nickname [password]");
        r.fenceReply(1, external);
        // safe-wire-live7c8.jsonl, 2026-11-26 13:28:41 UTC: the actor's
        // own socket receives echo, regained NOTICE, end fence, then NICK.
        // Other sockets see NICK earlier, but cannot reorder this stream.
        r.feed("@time=2026-11-26T13:28:41.696Z;msgid=7EX~1795699181~30247 "
            ~ external ~ "NOTICE me :\x01PING " ~ r.fence(2) ~ "\x01");
        r.feed("@time=2026-11-26T13:28:41.746Z;msgid=7EX~1795699181~30248;inspircd.org/echo;account=acct "
            ~ ":me!user@client.test PRIVMSG NickSvc :RECOVER reclaimed private-test-password");
        r.feed("@time=2026-11-26T13:28:41.747Z;msgid=7EX~1795699181~30252;inspircd.org/service;bot "
            ~ external ~ "NOTICE me :You have regained control of \x02reclaimed\x02.");
        ok("recognized RECOVER acknowledgement alone cannot complete before end fence",
            r.results.length == 0);
        if (captured) {
            r.feed("@time=2026-11-26T13:28:41.747Z;msgid=7EX~1795699181~30253;inspircd.org/service;bot "
                ~ external ~ "NOTICE me :\x01PING " ~ r.fence(3) ~ "\x01");
            ok("captured actor-socket old-nick end fence confirms before queued own NICK",
                r.results.length == 1 && r.last.status == ServiceStatus.confirmed
                && r.last.data["effect"].get!string == "nicknameRecovered"
                && r.last.data["currentNick"].get!string == "me"
                && !r.last.data["nickHeld"].get!bool);
        }
        r.feed("@time=2026-11-26T13:28:41.748Z;account=acct :me!user@client.test NICK :reclaimed");
        r.host.nick = "reclaimed";
        if (captured) {
            r.host.now += 31_000;
            r.t.tick();
            ok("later own NICK cannot rewrite or duplicate the captured RECOVER result",
                r.results.length == 1 && r.last.status == ServiceStatus.confirmed
                && r.last.data["currentNick"].get!string == "me"
                && !r.last.data["nickHeld"].get!bool);
        } else {
            r.fenceReply(3, ":NickSvc!services@impostor.test ", "reclaimed");
            r.fenceReply(3, external, "bystander");
            r.feed(external ~ "NOTICE reclaimed :\x01PING " ~ r.fence(3) ~ "\x01", true);
            ok("own NICK does not permit unpinned, unrelated-recipient or historical fences",
                r.results.length == 0);
            if (completeFence) r.fenceReply(3, external, "reclaimed");
            else {
                r.host.now += 31_000;
                r.t.tick();
            }
            if (completeFence) {
                ok("verified end fence after own NICK confirms real 2.0 RECOVER once",
                    r.results.length == 1 && r.last.status == ServiceStatus.confirmed
                    && r.last.data["effect"].get!string == "nicknameRecovered"
                    && r.last.data["currentNick"].get!string == "reclaimed"
                    && r.last.data["nickHeld"].get!bool);
            } else {
                ok("own NICK plus recognized RECOVER acknowledgement cannot replace missing fence",
                    r.results.length == 1 && r.last.status == ServiceStatus.unconfirmed);
            }
        }
        ok("credential-bearing RECOVER details remain private", r.last.details.length == 0);
        ok("RECOVER mutation is never replayed across own NICK or deadline",
            r.host.written.filter!(line => line.canFind(" :RECOVER ")).array.length == 1);
    }
}

/// Account hub adapters end to end through the real transport: HELP gates,
/// pre-reads, review revisions, writes and read-backs against scripted
/// Anope 2.1 replies, plus the managed-network and 2.0 refusals.
void accountHubChecks() {
    import ircfiber.irc.services_identity : registerIdentityServicesOperations;
    import ircfiber.irc.services_grammar : ANOPE_21_VERSION;
    stderr.writeln("\n[services.account.hub] NickServ account hub adapters");
    registerIdentityServicesOperations();
    scope (exit) {
        clearServicesOperations();
        setLegacyAuthTerminalClassifier(null);
    }
    // Consumes the Rig's wire in order: pin WHOIS/VERSION, fences, then the
    // scripted service reply to every other NickServ body.
    void drive(ref Rig r, ref size_t cursor, string[] delegate(string) reply,
            string versionText = ANOPE_21_VERSION ~ " services.test") {
        size_t guard;
        while (cursor < r.host.written.length && guard++ < 500) {
            const line = r.host.written[cursor++];
            if (line == "WHOIS NickServ") {
                r.verify("services.test", "services.test", "NickServ", versionText);
                continue;
            }
            if (!line.startsWith("PRIVMSG ")) continue;
            const at = line.indexOf(" :");
            if (at < 0) continue;
            const body = line[at + 2 .. $];
            if (body.startsWith("\x01PING ")) r.feed(SVC ~ "NOTICE me :" ~ body);
            else if (body != "\x01VERSION\x01") foreach (t; reply(body)) r.feed(SVC ~ "NOTICE me :" ~ t);
        }
    }
    bool wrote(ref Rig r, string body) {
        return r.host.written.any!(l => l.endsWith(" :" ~ body));
    }

    // Scripted account `acct` on 2.1.
    bool protect;
    string[] nicks = ["acct", "acct_"];
    string[] reply(string body) {
        if (body == "INFO acct") {
            string[] rows = ["Information about nick \x02acct\x02:", "Account: acct (ID: 1)",
                "Email address: acct@example.org", protect ? "Options: Auto op, Protection" : "Options: Auto op"];
            if (protect) rows ~= "Protection after: 20 seconds";
            return rows;
        }
        if (body == "HELP SET")
            return ["Syntax: \x02SET \x1Foption\x1F \x1Fparameters\x1F\x02", " ",
                "Sets various nickname options. option can be one of:",
                "    SET\x1BAUTOOP       Should services op you automatically.",
                "    SET\x1BPROTECT      Enable protection for your nickname",
                "Type \x02/msg NickServ HELP SET \x1Foption\x1F\x02 for more information on a specific option."];
        if (body.startsWith("HELP ")) return ["Syntax: \x02" ~ body[5 .. $] ~ "\x02"];
        if (body == "SET PROTECT 20") {
            protect = true;
            return ["Protection is now \x02on\x02 after \x0220 seconds\x02 for \x02acct\x02."];
        }
        if (body == "AJOIN LIST")
            return ["acct's auto join list:", "1: \x02#a\x02", "2: \x02#k\x02 (key: hunter2)"];
        if (body == "GLIST") {
            string[] rows = ["List of nicknames belonging to your account:"];
            foreach (n; nicks) rows ~= "\x02" ~ n ~ "\x02: registered on Nov 06 2026";
            rows ~= nicks.length.to!string ~ (nicks.length == 1 ? " nickname in the account." : " nicknames in the account.");
            return rows;
        }
        if (body == "DROP acct_")
            return ["Please confirm that you want to drop \x02acct_\x02 with \x02/msg NickServ DROP\x1Bacct_\x1BCode42\x02"];
        if (body == "DROP acct_ Code42") {
            nicks = ["acct"];
            return ["Nickname \x02acct_\x02 has been dropped."];
        }
        return ["Unknown command \x02" ~ body ~ "\x02."];
    }

    {
        auto r = Rig.make();
        r.host.managed = true;
        size_t cursor;
        r.run(r.request(ServiceAction.accountDrop, `{"nick":"acct_"}`));
        drive(r, cursor, &reply);
        ok("account hub: the Fiber network never drops its NickServ account",
            r.last.status == ServiceStatus.rejected && r.last.reasonCode == "managed_account"
            && !r.host.written.any!(l => l.canFind(":DROP") || l.canFind(":HELP DROP")));
    }
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.accountSettings, `{}`));
        drive(r, cursor, &reply, "Anope-2.0.20 services.test");
        ok("account hub: the Anope 2.0 grammar answers unavailable/unsupported without a command",
            r.last.status == ServiceStatus.unavailable && r.last.reasonCode == "unsupported"
            && r.last.capabilities["accountSettings"]["state"].get!string == "unsupported"
            && !wrote(r, "INFO acct"));
    }
    string revision;
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.accountSettings, `{}`));
        drive(r, cursor, &reply);
        auto d = r.last.data;
        ok("account hub: own settings come from own INFO plus the HELP SET option list",
            r.last.status == ServiceStatus.confirmed && d["kind"].get!string == "accountSettings"
            && d["email"].get!string == "acct@example.org" && d["autoop"].get!bool && !d["protect"].get!bool
            && d["availableOptions"].length == 2 && d["availableOptions"][1].get!string == "protect"
            && r.last.capabilities["accountSet"]["state"].get!string == "allowed"
            && r.last.capabilities["accountLogout"]["state"].get!string == "allowed"
            && r.last.revision.length == 64 && !r.last.details.length);
        revision = r.last.revision;

        auto q = r.request(ServiceAction.accountSet, `{"option":"protect","value":"20s"}`);
        q.expectedRevision = revision;
        r.run(q);
        drive(r, cursor, &reply);
        ok("account hub: SET PROTECT sends whole seconds and is confirmed by the INFO read-back",
            wrote(r, "SET PROTECT 20") && r.last.status == ServiceStatus.confirmed
            && r.last.data["verification"].get!string == "readback" && r.last.data["effect"].get!string == "changed");

        auto stale = r.request(ServiceAction.accountSet, `{"option":"protect","value":"off"}`);
        stale.expectedRevision = revision;
        r.run(stale);
        drive(r, cursor, &reply);
        ok("account hub: a write reviewed against older settings is stale and sends nothing",
            r.last.status == ServiceStatus.stale && !wrote(r, "SET PROTECT OFF"));
    }
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.accountAjoinList, `{}`));
        drive(r, cursor, &reply);
        const text = r.last.toJson().toString;
        ok("account hub: AJOIN LIST reports key presence only",
            r.last.status == ServiceStatus.confirmed && r.last.data["entries"].length == 2
            && r.last.data["entries"][1]["hasKey"].get!bool && !text.canFind("hunter2"));
    }
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.accountGroups, `{}`));
        drive(r, cursor, &reply);
        const groupsRevision = r.last.revision;
        ok("account hub: GLIST offers ungroup and drop on an external network",
            r.last.status == ServiceStatus.confirmed
            && r.last.capabilities["accountUngroup"]["state"].get!string == "allowed"
            && r.last.capabilities["accountDrop"]["state"].get!string == "allowed");
        auto q = r.request(ServiceAction.accountDrop, `{"nick":"acct_"}`);
        q.expectedRevision = groupsRevision;
        r.run(q);
        drive(r, cursor, &reply);
        ok("account hub: DROP answers its own confirmation code once and verifies with GLIST",
            wrote(r, "DROP acct_ Code42") && r.last.status == ServiceStatus.confirmed
            && r.last.data["kind"].get!string == "dropped" && !r.last.details.length);
    }
    {
        auto r = Rig.make();
        r.host.managed = true;
        size_t cursor;
        nicks = ["acct", "acct_"];
        r.run(r.request(ServiceAction.accountGroups, `{}`));
        drive(r, cursor, &reply);
        ok("account hub: GLIST on the Fiber network marks drop managed without asking HELP",
            r.last.capabilities["accountDrop"]["state"].get!string == "unsupported"
            && r.last.capabilities["accountDrop"]["reasonCode"].get!string == "managed_account"
            && !wrote(r, "HELP DROP"));
    }
    {
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.accountLogout, `{}`));
        drive(r, cursor, (string body) {
            if (body != "LOGOUT") return reply(body);
            // ns_logout acknowledges first; the ircd's logout (901) follows.
            r.feed(SVC ~ "NOTICE me :Your nick has been logged out.");
            r.host.who = ServicesActor(ServicesActorState.none, "");
            r.t.onOwnAccount(r.host.who);
            return cast(string[]) null;
        });
        ok("account hub: LOGOUT is confirmed by the server-stated logout, never cancelled by it",
            r.last.status == ServiceStatus.confirmed && r.last.data["kind"].get!string == "loggedOut");
    }

    // SET LANGUAGE is acknowledged in the new language already, and so is every
    // reply after it. Texts are those of Anope's own catalogs.
    static struct Localized {
        string code;
        string ack;
        string[] info;
        string[] help;
    }
    foreach (l; [
        Localized("de_DE", "Die Sprache wurde auf \x02Deutsch\x02 geändert."),
        Localized("el_GR", "Η γλώσσα άλλαξε σε \x02Ελληνικά\x02."),
        Localized("es_ES", "El idioma se ha cambiado a \x02Español\x02."),
        Localized("fr_FR", "Votre langue est maintenant \x02Français\x02."),
        Localized("it_IT", "Lingua cambiata in \x02Italiano\x02."),
        Localized("nl_NL", "Taal gewijzigd naar \x02Nederlands\x02."),
        Localized("pl_PL", "Zmieniono język na \x02Polski\x02."),
        Localized("pt_PT", "Idioma alterado para \x02Português\x02.",
            // Fixed layout: keys padded by characters, not bytes.
            ["Informação sobre o nick \x02acct\x02:", "Conta:             acct (ID: 1)",
                "Endereço de email: acct@example.org", "Opções:            Auto op, Proteção"],
            ["Sintaxe: \x02SET \x1Fopção\x1F \x1Fparâmetros\x1F\x02"]),
        Localized("ro_RO", "Limba a fost schimbată în \x02Română\x02.",
            ["Informațiile despre pseudonimul \x02acct\x02 sunt după cum urmează:",
                "\x02Cont\x02: acct (Identificator: 1)", "\x02Adresa de email\x02: acct@example.org",
                "\x02Opțiuni\x02: Operare Automată, Protecție"],
            ["Sintaxă: \x02SET \x1Fopțiune\x1F \x1Fparametri\x1F\x02"]),
        Localized("tr_TR", "Dil \x02Türkçe\x02 olarak değiştirildi."),
    ]) {
        protect = false;
        bool changed;
        string[] localized(string body) {
            if (body == "SET LANGUAGE " ~ l.code) {
                changed = true;
                return [l.ack];
            }
            if (changed && l.info.length && body == "INFO acct") return l.info;
            if (changed && l.help.length && body == "HELP SET")
                return l.help ~ [" ", "    SET\x1BPROTECT      -", "    SET\x1BLANGUAGE     -"];
            return reply(body);
        }
        {
            auto r = Rig.make();
            size_t cursor;
            r.run(r.request(ServiceAction.accountSettings, `{}`));
            drive(r, cursor, &localized);
            auto q = r.request(ServiceAction.accountSet, `{"option":"language","value":"` ~ l.code ~ `"}`);
            q.expectedRevision = r.last.revision;
            r.run(q);
            drive(r, cursor, &localized);
            // INFO never shows the language: accepted is all there is to know.
            ok("account hub: SET LANGUAGE " ~ l.code ~ " is acknowledged in its own language",
                changed && r.last.reasonCode == "language_unverified"
                && r.last.data["verification"].get!string == "acceptedOnly");
        }
        if (!l.info.length) continue;
        auto r = Rig.make();
        size_t cursor;
        r.run(r.request(ServiceAction.accountSettings, `{}`));
        drive(r, cursor, &localized);
        auto d = r.last.data;
        ok("account hub: own settings are read in " ~ l.code ~ " after the change",
            r.last.status == ServiceStatus.confirmed && d["email"].get!string == "acct@example.org"
            && d["autoop"].get!bool && d["protect"].get!bool && !d["keepmodes"].get!bool
            && d["availableOptions"].length == 2);
    }
}

int main() {
    recoveryTransitionChecks();
    nativeChecks();
    transportChecks();
    mutationPreflightChecks();
    frameBoundsChecks();
    nativeIdentityChecks();
    accountHubChecks();
    fingerprintChecks();
    foreach (c; servicesLegacyAuthChecks()) ok(c.name, c.passed);
    foreach (c; servicesLegacyMetaChecks()) ok(c.name, c.passed);
    servicesGrammarChecks((n, c) => ok(n, c));
    servicesOperationChecks((n, c) => ok(n, c));
    channelServicesChecks((n, c) => ok(n, c));
    staffServicesChecks((n, c) => ok(n, c));
    credentialDetailsChecks();
    wireChecks();
    stderr.writeln("\n", passed, " passed, ", failed, " failed");
    return failed ? 1 : 0;
}
