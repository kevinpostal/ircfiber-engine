module ircfiber.irc.services_atheme_personal;

import std.algorithm : any, canFind, endsWith, startsWith;
import std.conv : to;
import std.string : indexOf, strip;
import std.uni : icmp;
import vibe.data.json : Json;

import ircfiber.irc.services;
import ircfiber.irc.services_atheme;
import ircfiber.irc.services_identity : printfCapture, vhostMatches;
import ircfiber.irc.services_operation : putServiceCapability, requireServicesRevision, serviceParam,
    servicesRevision, verifyServicesTarget;
import ircfiber.services.config : ServiceId, isValidServiceNick;
import ircfiber.services.protocol : ServiceAction, ServiceStatus;

void registerAthemePersonalOperations() {
    foreach (a; [ServiceAction.hostInfo, ServiceAction.hostRequest, ServiceAction.hostOn, ServiceAction.hostOff])
        registerAtheme(a, &hostOperation);
    foreach (a; [ServiceAction.memoList, ServiceAction.memoRead, ServiceAction.memoDelete])
        registerAtheme(a, &inboxOperation);
    foreach (a; [ServiceAction.memoIgnoreList, ServiceAction.memoIgnoreAdd, ServiceAction.memoIgnoreRemove])
        registerAtheme(a, &ignoreOperation);
    registerAtheme(ServiceAction.memoSend, &sendMemo);
}

private void readHost(ServicesTransaction txn, void delegate(Json) done) {
    const account = txn.actor.account;
    const own = txn.ownNick;
    athemeFrame(txn, ServiceId.nickServ, "INFO " ~ account, false, (ServiceFrame f, string[] lines) {
        string bound;
        if (lines.length < 2 || lines[$ - 1] != "*** End of Info ***"
                || (!athemeValue(lines[0], "Information on ", " (account " ~ account ~ "):", bound)
                    && !athemeValue(lines[0], "Information on ", ":", bound))
                || !txn.sameNick(bound, account)) return athemeFailed(txn, lines);
        string assigned, aliasHost;
        bool hostRow;
        foreach (line; lines[1 .. $ - 1]) {
            string value;
            if (athemeRow(line, "vHost", value)) {
                if (hostRow) { txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply"); return; }
                hostRow = true;
                const suffix = value.indexOf(" (");
                if (suffix >= 0) value = value[0 .. suffix];
                if (!value.startsWith("unassigned")) assigned = value;
            } else if (athemeRow(line, "vHostNick", value)) {
                string[] caps;
                if (printfCapture("%s (on %s)", value, [true, true], caps) && txn.sameNick(caps[1], own))
                    aliasHost = caps[0];
            }
        }
        if (aliasHost.length) assigned = aliasHost;
        txn.whois(own, (ServicesWhois w) {
            if (!w.complete || !w.present || !txn.sameNick(w.nick, own) || !txn.sameNick(w.account, account)) {
                txn.complete(ServiceStatus.unconfirmed, "readback_unavailable");
                return;
            }
            auto j = Json(["kind": Json("hostname"), "currentHost": Json(w.host), "vhostAssigned": Json(assigned.length != 0)]);
            if (assigned.length) j["assignedVhost"] = assigned;
            done(j);
        });
    });
}

/// HostServ's own top-level HELP lists the loaded modules in both releases.
private void hostCommands(ServicesTransaction txn, void delegate(string[]) done) {
    athemeFrame(txn, "HELP", false, (ServiceFrame f, string[] lines) {
        if (lines.length < 3 || lines[0] != "***** " ~ txn.endpoint.nick ~ " Help *****"
                || lines[$ - 1] != "***** End of Help *****") return athemeFailed(txn, lines);
        bool list;
        string[] commands;
        foreach (i, line; lines[1 .. $ - 1]) {
            if (line == "The following commands are available:") { list = true; continue; }
            if (!list) continue;
            const raw = f.lines[i + 1].text.strip;
            if (!raw.startsWith("\x02")) continue;
            const end = raw[1 .. $].indexOf('\x02');
            if (end >= 0) commands ~= raw[1 .. 1 + end].strip;
        }
        if (!list) return athemeFailed(txn, lines);
        done(commands);
    });
}

private void hostOperation(ServicesTransaction txn) {
    const a = txn.request.action;
    hostCommands(txn, (string[] commands) {
        readHost(txn, (Json before) {
            Json caps;
            const hasVhost = before["vhostAssigned"].get!bool;
            putServiceCapability(caps, ServiceAction.hostInfo, "allowed");
            foreach (mutation, command; [ServiceAction.hostRequest: "REQUEST", ServiceAction.hostOn: "ON", ServiceAction.hostOff: "OFF"]) {
                const offered = commands.canFind(command);
                putServiceCapability(caps, mutation, !offered ? "unsupported" : (mutation == ServiceAction.hostRequest || hasVhost)
                    ? "allowed" : "denied", !offered ? "module_unavailable" : !hasVhost && mutation != ServiceAction.hostRequest
                    ? "vhost_not_assigned" : "");
            }
            const revision = servicesRevision(txn, before);
            if (a == ServiceAction.hostInfo) { txn.complete(ServiceStatus.confirmed, "", before, revision, caps); return; }
            if (!requireServicesRevision(txn, revision, before, caps)) return;
            const c = caps[a.to!string];
            if (c["state"].get!string != "allowed") {
                txn.complete(ServiceStatus.rejected, c["reasonCode"].get!string);
                return;
            }
            const requested = serviceParam(txn, "host");
            const command = a == ServiceAction.hostRequest ? "REQUEST " ~ requested : a == ServiceAction.hostOn ? "ON" : "OFF";
            athemeFrame(txn, command, true, (ServiceFrame wf, string[] replies) {
                string match;
                if (a == ServiceAction.hostRequest) {
                    if (!replies.any!(s => (athemeValue(s, "You have requested vhost ", ".", match)
                            || athemeValue(s, "You have already requested vhost ", ".", match)) && icmp(match, requested) == 0))
                        return athemeFailed(txn, replies);
                    before["requestedVhost"] = match;
                    before["pending"] = true;
                    txn.complete(ServiceStatus.confirmed, "", before);
                    return;
                }
                const mask = before["assignedVhost"].get!string;
                const suffix = a == ServiceAction.hostOn ? " is now activated." : " is now deactivated.";
                if (replies.length != 1 || !athemeValue(replies[0], "Your vhost of ", suffix, match) || !vhostMatches(mask, match))
                    return athemeFailed(txn, replies);
                readHost(txn, (Json after) {
                    const active = vhostMatches(after["currentHost"].get!string, mask);
                    const ok = active == (a == ServiceAction.hostOn);
                    txn.complete(ok ? ServiceStatus.confirmed : ServiceStatus.unconfirmed, ok ? "" : "readback_mismatch",
                        after, servicesRevision(txn, after), caps);
                });
            });
        });
    });
}

private struct Memo {
    string sender;
    string sentAt;
    bool unread;
}

private void readInbox(ServicesTransaction txn, void delegate(Memo[], Json) done) {
    athemeFrame(txn, "LIST", false, (ServiceFrame f, string[] lines) {
        string[] cap;
        uint n, unread;
        if (!lines.length || (!printfCapture("You have %u memos (%u new).", lines[0], [], cap)
                && !printfCapture("You have %u memo (%u new).", lines[0], [], cap))
                || !athemeCount(cap[0], n) || !athemeCount(cap[1], unread) || n > lines.length)
            return athemeFailed(txn, lines);
        uint newCount;
        Memo[] memos;
        auto rows = Json.emptyArray;
        foreach (line; lines[1 .. $]) {
            if (!line.strip.length) continue;
            const isNew = line.endsWith(" [unread]");
            const row = isNew ? line[0 .. $ - " [unread]".length] : line;
            uint index;
            if (!printfCapture("- %u From: %s Sent: %s", row, [true, true, false], cap)
                    || !athemeCount(cap[0], index) || index != memos.length + 1 || !cap[2].length)
                return athemeFailed(txn, lines);
            memos ~= Memo(cap[1], cap[2], isNew);
            newCount += isNew;
            rows ~= Json(["number": Json(index), "sender": Json(cap[1]), "sentAt": Json(cap[2]), "unread": Json(isNew)]);
        }
        if (memos.length != n || newCount != unread) return athemeFailed(txn, lines);
        done(memos, Json(["kind": Json("memoInbox"), "account": Json(txn.actor.account), "entries": rows,
            "unreadCount": Json(unread)]));
    });
}

private bool memoDivider(string line) {
    return line.length >= 20 && !line.any!(c => c != '-');
}

private void inboxOperation(ServicesTransaction txn) {
    if (serviceParam(txn, "channel").length) {
        txn.complete(ServiceStatus.unavailable, "module_unavailable");
        return;
    }
    const a = txn.request.action;
    readInbox(txn, (Memo[] memos, Json inbox) {
        const revision = servicesRevision(txn, inbox);
        Json caps;
        putServiceCapability(caps, ServiceAction.memoSend, "allowed");
        foreach (op; [ServiceAction.memoRead, ServiceAction.memoDelete])
            putServiceCapability(caps, op, memos.length ? "allowed" : "denied", memos.length ? "" : "no_memos");
        if (a == ServiceAction.memoList) { txn.complete(ServiceStatus.confirmed, "", inbox, revision, caps); return; }
        if (!requireServicesRevision(txn, revision, inbox, caps)) return;
        const read = a == ServiceAction.memoRead;
        const all = !read && serviceParam(txn, "all") == "true";
        const select = serviceParam(txn, read ? "selection" : "number");
        uint number;
        if (read && icmp(select, "LAST") == 0) number = cast(uint) memos.length;
        else if (!all && !athemeCount(select, number)) { txn.complete(ServiceStatus.rejected, "memo_not_found"); return; }
        if (!memos.length || (!all && (!number || number > memos.length))) {
            txn.complete(ServiceStatus.rejected, "memo_not_found");
            return;
        }
        const arg = all ? "ALL" : number.to!string;
        athemeFrame(txn, (read ? "READ " : "DELETE ") ~ arg, true, (ServiceFrame f, string[] replies) {
            Json memo;
            if (read) {
                string[] cap;
                if (replies.length != 4 || !memoDivider(replies[1]) || replies[1] != replies[3]
                        || !printfCapture("Memo %u - Sent by %s, %s", replies[0], [true, true, false], cap)
                        || cap[0] != arg || !txn.sameNick(cap[1], memos[number - 1].sender)
                        || cap[2] != memos[number - 1].sentAt) {
                    // Never interpret a memo's body as a success or refusal.
                    txn.complete(ServiceStatus.unconfirmed, "unrecognised_reply");
                    return;
                }
                memo = Json(["kind": Json("memo"), "account": Json(txn.actor.account), "number": Json(number),
                    "sender": Json(cap[1]), "sentAt": Json(cap[2]), "text": Json(f.lines[2].text)]);
                memos[number - 1].unread = false;
            } else {
                const count = all ? memos.length : 1;
                if (replies != [count.to!string ~ (count == 1 ? " memo deleted." : " memos deleted.")])
                    return athemeFailed(txn, replies);
            }
            readInbox(txn, (Memo[] after, Json next) {
                if (!read && !all) memos = memos[0 .. number - 1] ~ memos[number .. $];
                const ok = all ? !after.length : memos == after;
                if (read) memo["inbox"] = next;
                txn.complete(ok ? ServiceStatus.confirmed : ServiceStatus.unconfirmed, ok ? "" : "readback_mismatch",
                    ok && read ? memo : next, servicesRevision(txn, next));
            });
        });
    });
}

private void sendMemo(ServicesTransaction txn) {
    const recipient = serviceParam(txn, "recipient");
    if (!isValidServiceNick(recipient)) { txn.complete(ServiceStatus.rejected, "invalid_account"); return; }
    verifyServicesTarget(txn, recipient, serviceParam(txn, "targetNick"), (bool valid) {
        if (!valid) return;
        athemeFrame(txn, "SEND " ~ recipient ~ " " ~ serviceParam(txn, "text"), true, (ServiceFrame f, string[] lines) {
            string named;
            if (!lines.any!(s => athemeValue(s, "The memo has been successfully sent to ", ".", named)
                    && txn.sameNick(named, recipient))) return athemeFailed(txn, lines);
            txn.complete(ServiceStatus.confirmed, "", Json(["kind": Json("memoSent"), "recipient": Json(recipient)]));
        });
    });
}

private void readIgnore(ServicesTransaction txn, void delegate(string[], Json) done) {
    athemeFrame(txn, "IGNORE LIST", false, (ServiceFrame f, string[] lines) {
        if (lines.length < 4 || lines[0] != "Ignore list:" || !memoDivider(lines[1]) || lines[1] != lines[$ - 1])
            return athemeFailed(txn, lines);
        auto entries = Json.emptyArray;
        string[] names;
        if (!(lines.length == 4 && (lines[2] == "list empty" || lines[2] == "List empty."))) {
            foreach (i, line; lines[2 .. $ - 1]) {
                string nick;
                if (!athemeValue(line, (i + 1).to!string ~ " - ", "", nick) || !isValidServiceNick(nick)
                        || names.any!(v => txn.sameNick(v, nick))) return athemeFailed(txn, lines);
                names ~= nick;
                entries ~= Json(["mask": Json(nick)]);
            }
        }
        done(names, Json(["kind": Json("memoIgnore"), "account": Json(txn.actor.account), "entries": entries]));
    });
}

private void ignoreOperation(ServicesTransaction txn) {
    const a = txn.request.action;
    readIgnore(txn, (string[] before, Json view) {
        Json caps;
        putServiceCapability(caps, ServiceAction.memoIgnoreAdd, "allowed");
        putServiceCapability(caps, ServiceAction.memoIgnoreRemove, before.length ? "allowed" : "denied",
            before.length ? "" : "not_ignored");
        const rev = servicesRevision(txn, view);
        if (a == ServiceAction.memoIgnoreList) { txn.complete(ServiceStatus.confirmed, "", view, rev, caps); return; }
        if (!requireServicesRevision(txn, rev, view, caps)) return;
        const entry = serviceParam(txn, "entry");
        const add = a == ServiceAction.memoIgnoreAdd;
        if (!isValidServiceNick(entry)) { txn.complete(ServiceStatus.rejected, "invalid_entry"); return; }
        if (before.any!(v => txn.sameNick(v, entry)) == add) {
            txn.complete(ServiceStatus.rejected, add ? "already_ignored" : "not_ignored");
            return;
        }
        athemeFrame(txn, (add ? "IGNORE ADD " : "IGNORE DEL ") ~ entry, true, (ServiceFrame f, string[] lines) {
            string named;
            if (lines.length != 1 || !athemeValue(lines[0], "Account ",
                    add ? " added to your ignore list." : " removed from ignore list.", named)
                    || !txn.sameNick(named, entry)) return athemeFailed(txn, lines);
            readIgnore(txn, (string[] after, Json next) {
                const ok = after.any!(v => txn.sameNick(v, entry)) == add;
                txn.complete(ok ? ServiceStatus.confirmed : ServiceStatus.unconfirmed, ok ? "" : "readback_mismatch",
                    next, servicesRevision(txn, next));
            });
        });
    });
}
