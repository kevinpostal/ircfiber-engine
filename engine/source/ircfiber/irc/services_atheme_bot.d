module ircfiber.irc.services_atheme_bot;

import std.algorithm : any, canFind, endsWith, startsWith;
import std.array : split;
import std.conv : to;
import std.string : strip;
import vibe.data.json : Json;

import ircfiber.irc.services;
import ircfiber.irc.services_atheme;
import ircfiber.irc.services_identity : printfCapture;
import ircfiber.irc.services_operation : putServiceCapability, requireServicesRevision, serviceParam, servicesRevision;
import ircfiber.services.config : ServiceId, isValidServiceNick;
import ircfiber.services.protocol : ServiceAction, ServiceStatus;

void registerAthemeBotOperations() {
    registerAtheme(ServiceAction.botList, &botList);
    foreach (a; [ServiceAction.botInfo, ServiceAction.botAssign, ServiceAction.botUnassign,
            ServiceAction.botAdd, ServiceAction.botRemove, ServiceAction.botMain, ServiceAction.botFantasy])
        registerAtheme(a, &botChannel);
}

private bool botInventory(ServicesTransaction txn, const string[] lines, out Json entries) {
    entries = Json.emptyArray;
    if (!lines.length || !lines[0].startsWith("Listing of bots available on ") || !lines[0].endsWith(":"))
        return false;
    uint count;
    ubyte phase; // public rows, public footer, private rows, private footer, usage
    string[] nicks;
    foreach (line; lines[1 .. $]) {
        if (phase == 1 && line.startsWith("Listing of private bots available on ") && line.endsWith(":")) {
            phase = 2;
            count = 0;
            continue;
        }
        if ((phase == 1 || phase == 3) && line == "Use /msg " ~ txn.endpoint.nick
                ~ " ASSIGN #chan botnick to assign one to your channel.") {
            phase = 4;
            continue;
        }
        if (phase != 0 && phase != 2) return false;
        string n;
        if (phase == 0 ? (athemeValue(line, "", " bots available.", n) || athemeValue(line, "", " bot available.", n))
                : athemeValue(line, "", " private bots available.", n)) {
            uint total;
            if (!athemeCount(n, total) || total != count) return false;
            ++phase;
            continue;
        }
        string[] cap;
        uint index;
        if (!printfCapture("%s: %s (%s) [%s]", line, [true, true, true, false], cap)
                || !athemeCount(cap[0], index) || index != ++count || !isValidServiceNick(cap[1])
                || nicks.any!(v => txn.sameNick(v, cap[1]))) return false;
        auto row = Json(["nick": Json(cap[1])]);
        if (cap[3].length) row["description"] = cap[3];
        nicks ~= cap[1];
        entries ~= row;
    }
    return phase == 1 || phase == 3 || phase == 4;
}

private void botList(ServicesTransaction txn) {
    athemeFrame(txn, "BOTLIST", false, (ServiceFrame f, string[] lines) {
        Json entries;
        if (!botInventory(txn, lines, entries)) return athemeFailed(txn, lines);
        txn.complete(ServiceStatus.confirmed, "", Json(["kind": Json("bots"), "entries": entries]));
    });
}

private struct BotState {
    bool registered;
    string main;
    bool several;
    bool fantasy;
    bool noBot;
    bool authorityKnown;
    bool canSet;
    string[] others;

    bool has(ServicesTransaction txn, string bot) const {
        return (main.length && txn.sameNick(main, bot)) || others.any!(n => txn.sameNick(n, bot));
    }
}

private bool parseInfo(ServicesTransaction txn, string channel, string[] lines, out BotState b) {
    if (lines == ["Insufficient parameters for INFO.", "Syntax: INFO <#channel>", "Syntax: INFO <botnick>"])
        return true;
    string value;
    if (lines.length < 3 || !athemeValue(lines[0], "Information for channel ", ":", value)
            || !txn.sameNick(channel, value) || !athemeRow(lines[1], "Bot nick", value)) return false;
    b.registered = true;
    if (value != "not assigned yet") {
        if (!isValidServiceNick(value)) return false;
        b.main = value;
    }
    size_t i = 2;
    if (athemeRow(lines[i], "Other bots", value)) {
        b.several = true;
        ++i;
        if (value != "none yet") {
            while (true) {
                const wrapped = value.endsWith(",");
                foreach (entry; (wrapped ? value[0 .. $ - 1] : value).split(',')) {
                    const nick = entry.strip;
                    if (!isValidServiceNick(nick) || b.has(txn, nick)) return false;
                    b.others ~= nick;
                }
                if (!wrapped) break;
                if (i + 1 >= lines.length) return false;
                value = lines[i++].strip;
            }
        }
    }
    if (i + 1 != lines.length || !athemeRow(lines[i], "Options", value)) return false;
    if (value != "None") foreach (option; value.split(',')) {
        switch (option.strip) {
            case "Fantasy": b.fantasy = true; break;
            case "No bot": b.noBot = true; break;
            case "Say Caller": break;
            default: return false;
        }
    }
    return true;
}

private Json botView(string channel, const ref BotState b) {
    auto j = Json(["kind": Json("channelBot"), "provider": Json("atheme"),
        "channel": Json(channel), "registered": Json(b.registered)]);
    if (b.registered) {
        j["assignedBot"] = b.main.length ? Json(b.main) : Json(null);
        if (b.main.length) j["fantasy"] = b.fantasy;
        if (b.several) {
            auto others = Json.emptyArray;
            foreach (nick; b.others) others ~= Json(["nick": Json(nick)]);
            j["otherBots"] = others;
        }
    }
    return j;
}

private Json botCaps(ServicesTransaction txn, const ref BotState b) {
    Json caps;
    putServiceCapability(caps, ServiceAction.botInfo, "allowed");
    foreach (a; [ServiceAction.botAssign, ServiceAction.botUnassign, ServiceAction.botAdd,
            ServiceAction.botRemove, ServiceAction.botMain, ServiceAction.botFantasy]) {
        string reason;
        if (!b.registered) reason = "channel_unregistered";
        else if (!b.several && (a == ServiceAction.botAdd || a == ServiceAction.botRemove || a == ServiceAction.botMain))
            reason = "one_bot_only";
        else if (b.noBot && (a == ServiceAction.botAdd || a == ServiceAction.botAssign)) reason = "denied";
        else if (!b.main.length && (a == ServiceAction.botUnassign || a == ServiceAction.botFantasy)) reason = "no_bot_assigned";
        if (reason.length) putServiceCapability(caps, a, "unsupported", reason);
        else if (txn.actor.state != ServicesActorState.account) putServiceCapability(caps, a, "denied", "not_identified");
        else if (!b.authorityKnown) putServiceCapability(caps, a, "unknown", "authority_unavailable");
        else if (!b.canSet) putServiceCapability(caps, a, "denied", "denied");
        else putServiceCapability(caps, a, "service_checked");
    }
    return caps;
}

private bool boundReply(ServicesTransaction txn, string line, string format_, string channel, string target = "") {
    string[] caps;
    return printfCapture(format_, line, target.length ? [true, true] : [true], caps)
        && txn.sameNick(caps[$ - 1], channel) && (!target.length || txn.sameNick(caps[0], target));
}

private void botChannel(ServicesTransaction txn) {
    const channel = serviceParam(txn, "channel");
    athemeFrame(txn, "INFO " ~ channel, false, (ServiceFrame f, string[] lines) {
        BotState before;
        if (!parseInfo(txn, channel, lines, before)) return athemeFailed(txn, lines);
        if (!before.registered || txn.actor.state != ServicesActorState.account) return botState(txn, channel, before);
        txn.resolveService(ServiceId.chanServ, (bool ok, string reason, ServicesEndpoint ep) {
            if (!ok) return botState(txn, channel, before);
            athemeFrame(txn, ServiceId.chanServ, "STATUS " ~ channel, false, (ServiceFrame status, string[] rows) {
                string[] caps;
                if (rows.length == 1 && printfCapture("You have access flags +%s on %s.", rows[0], [true, true], caps)
                        && txn.sameNick(caps[1], channel)) {
                    before.authorityKnown = true;
                    before.canSet = caps[0].canFind('s');
                } else if (rows.length == 1 && (boundReply(txn, rows[0], "You have no special access to %s.", channel)
                        || boundReply(txn, rows[0], "You are banned from %s.", channel))) {
                    before.authorityKnown = true;
                }
                botState(txn, channel, before);
            });
        });
    });
}

private void botState(ServicesTransaction txn, string channel, BotState before) {
    const bot = serviceParam(txn, "bot");
    const enabled = serviceParam(txn, "enabled") == "true";
    const a = txn.request.action;
    const info = "INFO " ~ channel;
    void apply() {
        const view = botView(channel, before);
        const caps = botCaps(txn, before);
        const revision = servicesRevision(txn, view);
        if (a == ServiceAction.botInfo) {
            txn.complete(ServiceStatus.confirmed, "", view, revision, caps);
            return;
        }
        if (!requireServicesRevision(txn, revision, view, caps)) return;
        const cap = caps[a.to!string];
        if (cap["state"].get!string != "service_checked") {
            txn.complete(ServiceStatus.rejected, cap["reasonCode"].get!string, view, revision, caps);
            return;
        }
        const there = bot.length && before.has(txn, bot);
        const isMain = before.main.length && bot.length && txn.sameNick(before.main, bot);
        if ((a == ServiceAction.botAdd && there) || ((a == ServiceAction.botMain || a == ServiceAction.botAssign) && isMain)) {
            txn.complete(ServiceStatus.rejected, "already_assigned");
            return;
        }
        if ((a == ServiceAction.botRemove || a == ServiceAction.botMain) && !there) {
            txn.complete(ServiceStatus.rejected, "not_assigned");
            return;
        }
        string body, accept;
        switch (a) {
            case ServiceAction.botAssign: body = "ASSIGN " ~ channel ~ " " ~ bot; accept = "Assigned the bot %s to %s."; break;
            case ServiceAction.botUnassign: body = "UNASSIGN " ~ channel; accept = "Unassigned the bot from %s."; break;
            case ServiceAction.botAdd: body = "ADDBOT " ~ channel ~ " " ~ bot; accept = "Bot %s has been added to %s."; break;
            case ServiceAction.botRemove: body = "DELBOT " ~ channel ~ " " ~ bot; accept = "Bot %s has been removed from %s."; break;
            case ServiceAction.botMain: body = "ADDBOT " ~ channel ~ " " ~ bot ~ " MAIN"; accept = "Bot %s is now the main bot of %s."; break;
            case ServiceAction.botFantasy:
                const mode = enabled ? "ON" : "OFF";
                body = "SET " ~ channel ~ " FANTASY " ~ mode;
                accept = "Fantasy mode is now " ~ mode ~ " on channel %s.";
                break;
            default: assert(0);
        }
        athemeFrame(txn, body, true, (ServiceFrame write, string[] replies) {
            if (replies.length != 1 || !boundReply(txn, replies[0], accept, channel, bot)) {
                string reason;
                if (replies.length == 1) {
                    const l = replies[0];
                    if (boundReply(txn, l, "There are not enough users in %s to be able to assign a bot.", channel))
                        reason = "insufficient_users";
                    else if (boundReply(txn, l, "You are not authorized to assign bots on %s.", channel)
                          || boundReply(txn, l, "You cannot assign bots to %s.", channel)) reason = "denied";
                }
                return athemeFailed(txn, replies, reason);
            }
            athemeFrame(txn, info, false, (ServiceFrame read, string[] observed) {
                BotState after;
                if (!parseInfo(txn, channel, observed, after) || !after.registered) {
                    txn.complete(ServiceStatus.unconfirmed, "readback_unavailable");
                    return;
                }
                bool expected;
                switch (a) {
                    case ServiceAction.botAssign:
                    case ServiceAction.botMain: expected = after.main.length && txn.sameNick(after.main, bot); break;
                    case ServiceAction.botUnassign: expected = !after.main.length; break;
                    case ServiceAction.botAdd:
                        expected = after.has(txn, bot) && (before.main.length
                            ? txn.sameNick(before.main, after.main) : txn.sameNick(after.main, bot)); break;
                    case ServiceAction.botRemove:
                        expected = !after.has(txn, bot) && (isMain ? !after.main.length : txn.sameNick(before.main, after.main)); break;
                    case ServiceAction.botFantasy: expected = after.fantasy == enabled; break;
                    default: assert(0);
                }
                if (a == ServiceAction.botAdd || a == ServiceAction.botMain || a == ServiceAction.botRemove) {
                    bool keeps(const ref BotState x, const ref BotState y) {
                        return (!x.main.length || txn.sameNick(x.main, bot) || y.has(txn, x.main))
                            && !x.others.any!(n => !txn.sameNick(n, bot) && !y.has(txn, n));
                    }
                    expected = expected && after.several && keeps(before, after) && keeps(after, before);
                }
                after.authorityKnown = before.authorityKnown;
                after.canSet = before.canSet;
                const next = botView(channel, after);
                txn.complete(expected ? ServiceStatus.confirmed : ServiceStatus.unconfirmed,
                    expected ? "" : "readback_mismatch", next, servicesRevision(txn, next), botCaps(txn, after));
            });
        });
    }
    apply();
}
