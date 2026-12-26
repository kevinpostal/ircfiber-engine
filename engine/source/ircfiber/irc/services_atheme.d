/// Framed, actual-user commands shared by the Atheme adapters.
module ircfiber.irc.services_atheme;

import std.algorithm : endsWith, startsWith;
import std.ascii : isDigit;
import std.string : strip;

import ircfiber.irc.services;
import ircfiber.irc.services_grammar : isAthemeVersion;
import ircfiber.irc.services_operation : frameComplete, servicePlainLines;
import ircfiber.services.config : ServiceId;
import ircfiber.services.protocol : ServiceAction, ServiceStatus;

alias AthemeRun = void function(ServicesTransaction);

void registerAtheme(ServiceAction action, AthemeRun run) {
    registerServicesOperation(action, new AthemeOperation(run));
}

private final class AthemeOperation : ServicesOperation {
    private AthemeRun invoke;
    this(AthemeRun run) { invoke = run; }
    bool supports(const ref ServicesEndpoint ep) { return isAthemeVersion(ep.version_); }
    void run(ServicesTransaction txn) { invoke(txn); }
}

/// Only completed frames reach the parser. Adapters decide if the reply
/// proves the operation; no raw reply text is returned as a receipt.
void athemeFrame(ServicesTransaction txn, ServiceId id, string body, bool mutating,
        void delegate(ServiceFrame, string[]) then) {
    if (id == txn.endpoint.service && !txn.fits(body)) {
        txn.complete(ServiceStatus.rejected, "line_too_long");
        return;
    }
    auto spec = ServiceFrameSpec([body], ServiceFrameKind.ordinary, null, null, mutating);
    txn.frameOn(id, spec, (ServiceFrame f) {
        if (!frameComplete(f)) {
            const status = f.outcome == ServiceFrameOutcome.unavailable && !mutating
                ? ServiceStatus.unavailable : ServiceStatus.unconfirmed;
            txn.complete(status, f.reason.length ? f.reason : "frame_incomplete");
            return;
        }
        then(f, servicePlainLines(f));
    });
}

void athemeFrame(ServicesTransaction txn, string body, bool mutating,
        void delegate(ServiceFrame, string[]) then) {
    athemeFrame(txn, txn.endpoint.service, body, mutating, then);
}

/// Anchored prefix/suffix with a nonempty value between them.
bool athemeValue(string line, string prefix, string suffix, out string value) {
    if (line.length <= prefix.length + suffix.length || !line.startsWith(prefix) || !line.endsWith(suffix))
        return false;
    value = line[prefix.length .. $ - suffix.length];
    return true;
}

bool athemeRow(string line, string name, out string value) {
    import std.string : indexOf;
    const at = line.indexOf(':');
    if (at < 0 || line[0 .. at].strip != name) return false;
    value = line[at + 1 .. $].strip;
    return true;
}

bool athemeCount(string text, out uint n) {
    if (!text.length) return false;
    foreach (c; text) {
        if (!isDigit(c) || n > (uint.max - (c - '0')) / 10) return false;
        n = n * 10 + (c - '0');
    }
    return true;
}

/// Refusals with no ambiguity about whether the command ran. Specific target
/// and privilege-dependent replies are bound by the calling adapter.
string athemeRefusal(const string[] lines, string service) {
    foreach (line; lines) {
        if (line == "You are not logged in.") return "not_identified";
        if (line == "You are not authorized to perform this operation."
                || line == "You are not authorized to perform this command.") return "denied";
        if (line == "Invalid " ~ service ~ " command."
                || line == "Invalid " ~ service ~ " SET subcommand."
                || line.startsWith("Invalid command. Use /msg " ~ service ~ " help for a command listing.")
                || line.startsWith("Invalid set command. Use /msg " ~ service ~ " help"))
            return "module_unavailable";
    }
    return "";
}

void athemeFailed(ServicesTransaction txn, const string[] lines, string reason = "") {
    if (!reason.length) reason = athemeRefusal(lines, txn.endpoint.nick);
    txn.complete(reason == "module_unavailable" ? ServiceStatus.unavailable
        : reason.length ? ServiceStatus.rejected : ServiceStatus.unconfirmed,
        reason.length ? reason : "unrecognised_reply");
}
