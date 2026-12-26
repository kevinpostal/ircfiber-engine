/**
 * NickServ account operations for Atheme 7.2 and 7.3, as the connection's own
 * user.
 *
 * Atheme has no command to list a user's settings or nicks: INFO about the own
 * account shows them. Which commands and SET options the network offers depends
 * on the modules it loaded, and `HELP COMMANDS` / `HELP SET` list exactly those.
 * Atheme counts every line it gets, so what HELP said is kept for the epoch.
 *
 * Commands are answered synchronously: all replies, and the login changes they
 * cause, come before the end fence. No reply text is ever passed on: 7.2 echoes
 * passwords (REGISTER, DROP), and INFO shows its owner private rows.
 *
 * Only English replies are recognised. An account set to another language gets
 * `unrecognized_reply`, so SET LANGUAGE is not offered.
 */
module ircfiber.irc.services_atheme_identity;

import std.algorithm : canFind, endsWith, map, sort, startsWith;
import std.array : array, split;
import std.ascii : isDigit, isHexDigit, isUpper;
import std.conv : to;
import std.string : indexOf, stripLeft, toLower;
import std.uni : icmp;

import vibe.data.json : Json;

import ircfiber.irc.services;
import ircfiber.irc.services_grammar : ServicesFamily, servicesFamily;
import ircfiber.irc.services_identity : legacyAuthTerminal, resolveTargetAccount;
import ircfiber.irc.services_operation : HelpEvidence, frameComplete, putServiceCapability,
    requireServicesRevision, serviceParam, servicesRevision, verifyServicesTarget;
import ircfiber.services.protocol : ServiceAction, ServiceStatus;

// ── Registration ───────────────────────────────────────────────────────────

/// Installs the Atheme account adapters. Call after
/// `registerIdentityServicesOperations`: this also replaces its classifier of
/// manual sign-in replies with one that knows both packages.
void registerAthemeIdentityOperations() {
    setLegacyAuthTerminalClassifier(&identityAuthTerminal);
    void add(ServiceAction action, Runner runner) {
        registerServicesOperation(action, new AthemeIdentityOperation(runner));
    }
    add(ServiceAction.accountInfo, &runInfo);
    add(ServiceAction.accountIdentify, &runIdentify);
    add(ServiceAction.accountRegister, &runRegister);
    add(ServiceAction.accountConfirm, &runConfirm);
    add(ServiceAction.accountGroups, &runGroups);
    add(ServiceAction.accountGroup, &runGroup);
    add(ServiceAction.accountRecover, &runRecover);
    add(ServiceAction.accountPrivacy, &runPrivacy);
    add(ServiceAction.accountSettings, &runSettings);
    add(ServiceAction.accountSet, &runSet);
    add(ServiceAction.accountConfirmEmail, &runConfirmEmail);
    add(ServiceAction.accountUngroup, &runUngroup);
    add(ServiceAction.accountDrop, &runDrop);
    add(ServiceAction.accountLogout, &runLogout);
    add(ServiceAction.accountCertList, &runCertList);
    add(ServiceAction.accountCertDel, &runCertDel);
    add(ServiceAction.accountAlist, &runListChans);
    // Atheme keeps no auto-join list.
    foreach (action; [ServiceAction.accountAjoinList, ServiceAction.accountAjoinAdd, ServiceAction.accountAjoinDel])
        add(action, &runUnsupported);
}

private alias Runner = void function(ServicesTransaction);

private final class AthemeIdentityOperation : ServicesOperation {
    private Runner runner;

    this(Runner runner_) {
        runner = runner_;
    }

    bool supports(const ref ServicesEndpoint endpoint) {
        return servicesFamily(endpoint.version_) == ServicesFamily.atheme;
    }

    void run(ServicesTransaction txn) {
        runner(txn);
    }
}

private void runUnsupported(ServicesTransaction txn) {
    completeUnavailable(txn, HelpEvidence("unsupported", "command_unavailable"));
}

// ── Reply matching ─────────────────────────────────────────────────────────

/// Matches one formatting-free reply. `%s` stands for a word, `%*` for any text.
private bool matchReply(string tmpl, string line, out string[] caps) {
    size_t at = tmpl.indexOf('%');
    if (at == size_t.max) return tmpl == line;
    if (!line.startsWith(tmpl[0 .. at])) return false;
    line = line[at .. $];
    tmpl = tmpl[at .. $];
    while (tmpl.length) {
        const word = tmpl[1] == 's';
        tmpl = tmpl[2 .. $];
        const next = tmpl.indexOf('%');
        const literal = next < 0 ? tmpl : tmpl[0 .. next];
        size_t end;
        if (next < 0) {
            if (line.length <= literal.length || !line.endsWith(literal)) return false;
            end = line.length - literal.length;
        } else {
            const found = line.length ? line.indexOf(literal, 1) : -1;
            if (found < 0) return false;
            end = found;
        }
        const value = line[0 .. end];
        if (word && value.canFind(' ')) return false;
        caps ~= value;
        line = line[end + literal.length .. $];
        tmpl = tmpl[literal.length .. $];
    }
    return !line.length;
}

private bool findReply(const ref ServiceFrame f, string tmpl, out string[] caps) {
    foreach (ref l; f.lines) if (matchReply(tmpl, l.plain, caps)) return true;
    return false;
}

private bool hasReply(const ref ServiceFrame f, string tmpl) {
    string[] caps;
    return findReply(f, tmpl, caps);
}

private alias Same = bool delegate(string a, string b);

/// `tmpl` is in the frame and its first word is `name`.
private bool replyNames(const ref ServiceFrame f, string tmpl, string name, Same same) {
    foreach (ref l; f.lines) {
        string[] caps;
        if (matchReply(tmpl, l.plain, caps) && same(caps[0], name)) return true;
    }
    return false;
}

/// Reply, "r" rejected / "u" unavailable, reason.
private alias Refusals = immutable(string[3])[];

private static immutable string[3][] COMMON_REFUSALS = [
    ["You are not logged in.", "r", "not_identified"],
    ["You are not authorized to perform this operation.", "r", "access_denied"],
    ["You do not have the %* privilege.", "r", "access_denied"],
    ["Insufficient parameters for %*.", "r", "syntax_error"],
    ["Invalid parameters for %*.", "r", "syntax_error"],
    ["Invalid command. Use %*", "u", "command_unavailable"],
    ["Invalid %s command.", "u", "command_unavailable"],
];

private static immutable string[3][] IDENTIFY_REFUSALS = [
    ["%s is not a registered nickname.", "r", "not_registered"],
    ["You are already logged in as %s.", "r", "already_identified"],
    ["You are already performing an SASL login.", "u", "temporarily_unavailable"],
    ["You cannot log in as %s because the server configuration disallows it.", "r", "access_denied"],
    ["You cannot identify to %s because the server configuration disallows it.", "r", "access_denied"],
    ["You cannot log in as %s because the account has been frozen.", "r", "suspended"],
    ["You cannot identify to %s because the nickname has been frozen.", "r", "suspended"],
    ["Password authentication is disabled for this account.", "r", "password_disabled"],
    ["There are already %s sessions logged in to %s (maximum allowed: %s).", "r", "max_logins"],
    ["Invalid password for %s.", "r", "password_incorrect"],
];

private static immutable string[3][] REGISTER_REFUSALS = [
    ["You are already logged in as %s.", "r", "already_identified"],
    ["%s is already registered.", "r", "already_registered"],
    ["Registration passwords may not be longer than %s characters.", "r", "password_too_long"],
    ["You cannot use your nickname as a password.", "r", "weak_password"],
    ["The password provided is insecure: %*", "r", "weak_password"],
    ["Registration denied due to insecure password", "r", "weak_password"],
    ["For security reasons, you can't register your UID.", "r", "nick_not_allowed"],
    ["The account name %s is invalid.", "r", "nick_not_allowed"],
    ["The nick %s is reserved and cannot be registered.", "r", "nick_not_allowed"],
    ["The nickname %s is reserved and cannot be registered.", "r", "nick_not_allowed"],
    ["%s is not a valid email address.", "r", "invalid_email"],
    ["%s is not a valid e-mail address.", "r", "invalid_email"],
    ["%s has too many accounts registered.", "r", "email_limit"],
    ["Sorry, we do not accept registrations with email addresses from that domain. %*", "r", "invalid_email"],
    ["You cannot register so soon after connecting. Please wait %s seconds and try again.", "r", "too_soon"],
    ["The system is currently too busy to process your registration, please try again later.", "u",
        "temporarily_unavailable"],
    ["There was an error setting your password. %*", "u", "temporarily_unavailable"],
    ["Sending email failed, sorry! Registration aborted.", "u", "email_failed"],
    ["Invalid password for %s.", "r", "password_incorrect"],
];

private static immutable string[3][] CONFIRM_REFUSALS = [
    ["%s is not awaiting authorization.", "r", "not_pending"],
    ["%s is not awaiting verification.", "r", "not_pending"],
    ["Verification failed. Invalid key for %s.", "r", "code_incorrect"],
    ["Please log in before attempting to verify your registration.", "r", "identify_required"],
    ["%s is not registered.", "r", "not_registered"],
];

private static immutable string[3][] CONFIRM_EMAIL_REFUSALS = [
    ["%s is not awaiting authorization.", "r", "no_pending_change"],
    ["%s is not awaiting verification.", "r", "no_pending_change"],
    ["Verification failed. Invalid key for %s.", "r", "invalid_code"],
    ["Please log in before attempting to verify your registration.", "r", "not_identified"],
    ["Please log in before attempting to verify an email address change.", "r", "not_identified"],
    ["%s has too many accounts registered.", "r", "email_limit"],
    ["%s is not registered.", "r", "not_registered"],
];

private static immutable string[3][] GROUP_REFUSALS = [
    ["Nickname ownership is disabled.", "u", "ownership_disabled"],
    ["You have too many nicks registered already.", "r", "too_many_nicks"],
    ["Nick %s is already registered to your account.", "r", "already_member"],
    ["Nick %s is already registered to %s.", "r", "nick_registered"],
    ["For security reasons, you can't register your UID.", "r", "nick_not_allowed"],
    ["The nick %s is reserved and cannot be registered.", "r", "nick_not_allowed"],
    ["The nickname %s is reserved and cannot be registered.", "r", "nick_not_allowed"],
    ["You have been restricted from grouping nicks by network staff.", "r", "access_denied"],
];

private static immutable string[3][] UNGROUP_REFUSALS = [
    ["Nick %s is not registered.", "r", "not_registered"],
    ["%s is not registered.", "r", "not_registered"],
    ["Nick %s is not registered to your account.", "r", "not_in_group"],
    ["Nick %s is your account name; you may not remove it.", "r", "display_nick"],
];

private static immutable string[3][] REGAIN_REFUSALS = [
    ["REGAIN is disabled.", "u", "ownership_disabled"],
    ["%s is not a registered nickname.", "r", "not_registered"],
    ["You cannot REGAIN yourself.", "r", "self_target"],
    ["You cannot regain %s because the account has been frozen.", "r", "suspended"],
    ["Password authentication is disabled for this account.", "r", "password_disabled"],
    ["%s is not a valid nick.", "r", "nick_not_allowed"],
    ["You can not regain your nickname while banned or quieted on a channel.", "r", "access_denied"],
    ["You can not regain your nickname while banned or quieted on a channel: %s", "r", "access_denied"],
    ["You can not regain a reserved nickname.", "r", "nick_not_allowed"],
    ["You cannot regain a network service.", "r", "nick_not_allowed"],
    ["Invalid password for %s.", "r", "password_incorrect"],
];

/// 7.2 also says this after it gave the nick back but could not log us in.
private static immutable string[3][] REGAIN_LOGIN_REFUSALS = [
    ["There are already %s sessions logged in to %s (maximum allowed: %s).", "r", "max_logins"],
];

private static immutable string[3][] DROP_REFUSALS = [
    ["%s is a grouped nick, use %s to remove it.", "r", "not_in_group"],
    ["%s is not registered.", "r", "not_registered"],
    ["You are not logged in as %s.", "r", "not_identified"],
    ["You cannot login as %s because the account has been frozen.", "r", "suspended"],
    ["You cannot identify to %s because the nickname has been frozen.", "r", "suspended"],
    ["Authentication failed. Invalid password for %s.", "r", "password_incorrect"],
    ["Account %s has %s other nick(s) grouped to it, remove those first.", "r", "other_nicks_grouped"],
    ["The nickname %s belongs to a services operator%*", "r", "access_denied"],
    ["The account %s is held; it cannot be dropped.", "r", "access_denied"],
    ["Invalid key for %s.", "r", "code_incorrect"],
    ["Failed to create challenge", "u", "temporarily_unavailable"],
];

private static immutable string[3][] SET_REFUSALS = [
    ["Invalid set command. Use %*", "u", "unsupported"],
    ["Invalid %s SET subcommand.", "u", "unsupported"],
    ["The %s flag is already set for account %s.", "r", "unchanged"],
    ["The %s flag is not set for account %s.", "r", "unchanged"],
    ["The %s flag is already set for %s.", "r", "unchanged"],
    ["The %s flag is not set for %s.", "r", "unchanged"],
    ["Your account name is already set to %s.", "r", "unchanged"],
    ["The email address for account %s is already set to %s.", "r", "unchanged"],
    ["You may not modify your account name because %*", "r", "access_denied"],
    ["You have been restricted from changing your account name by network staff.", "r", "access_denied"],
    ["You cannot change account name because the server configuration disallows it.", "r", "access_denied"],
    ["Nick %s is not registered.", "r", "not_registered"],
    ["%s is not registered.", "r", "not_registered"],
    ["Nick %s is not registered to your account.", "r", "not_in_group"],
    ["%s is not a valid email address.", "r", "invalid_email"],
    ["%s is not a valid e-mail address.", "r", "invalid_email"],
    ["%s has too many accounts registered.", "r", "email_limit"],
    ["Sending email failed, sorry! Your email address is unchanged.", "u", "email_failed"],
];

private static immutable string[3][] LOGOUT_REFUSALS = [
    ["You cannot log out %s because the server configuration disallows it.", "r", "access_denied"],
];

private static immutable string[3][] CERT_REFUSALS = [
    ["Fingerprint %s is not on your fingerprint list.", "r", "not_found"],
];

private bool findRefusal(const ref ServiceFrame f, Refusals specific, out ServiceStatus status, out string reason) {
    // Specific first: they explain what a general one next to them only reports.
    foreach (list; [specific, COMMON_REFUSALS])
        foreach (ref r; list)
            if (hasReply(f, r[0])) {
                status = r[1] == "u" ? ServiceStatus.unavailable : ServiceStatus.rejected;
                reason = r[2];
                return true;
            }
    return false;
}

// ── Manual sign-in replies ─────────────────────────────────────────────────

private enum IDENTIFIED = "You are now identified for %s.";
private enum LOGGED_IN = "You are now logged in as %s.";
/// 7.2 goes on with the password.
private enum REGISTERED = "%s is now registered to %*";
private enum VERIFIED = "%s has now been verified.";
private enum GROUPED = "Nick %s is now registered to your account.";
private enum REGAINED = "%s has been regained.";

private static immutable string[] AUTH_TERMINALS = [
    IDENTIFIED, LOGGED_IN, REGISTERED, VERIFIED, GROUPED, REGAINED,
    "%s has been ghosted.", "%s has been released.", "%s is not online.",
    "You may not ghost yourself.", "You may not ghost %s.", "You cannot ghost a network service.",
    "You cannot ghost users as %s because the account has been frozen.",
    "RELEASE is disabled.", "You cannot RELEASE yourself.",
    "You cannot release %s because the account has been frozen.",
    "Please log in before attempting to verify an email address change.",
    "Invalid operation specified for VERIFY.",
    "You are not logged in.", "You are not authorized to perform this operation.",
    "You do not have the %* privilege.", "Invalid command. Use %*", "Invalid %s command.",
];

/// Whether `line` is the one reply that ends an IDENTIFY, LOGIN, REGISTER,
/// VERIFY, GROUP, REGAIN, RELEASE or GHOST the user typed.
private bool athemeAuthTerminal(string line) {
    foreach (command; ["IDENTIFY", "LOGIN", "REGISTER", "VERIFY", "GROUP", "REGAIN", "RELEASE", "GHOST"])
        if (line.startsWith("Syntax: " ~ command ~ " ")) return true;
    string[] caps;
    foreach (tmpl; AUTH_TERMINALS) if (matchReply(tmpl, line, caps)) return true;
    foreach (list; [IDENTIFY_REFUSALS, REGISTER_REFUSALS, CONFIRM_REFUSALS, GROUP_REFUSALS, REGAIN_REFUSALS])
        foreach (ref r; list)
            // Its Syntax line follows and counts.
            if (r[0] != "You cannot use your nickname as a password." && matchReply(r[0], line, caps)) return true;
    return false;
}

private bool identityAuthTerminal(string versionText, string plainLine) {
    final switch (servicesFamily(versionText)) {
        case ServicesFamily.atheme: return athemeAuthTerminal(plainLine);
        case ServicesFamily.anope20:
        case ServicesFamily.anope21: return legacyAuthTerminal(versionText, plainLine);
        case ServicesFamily.unknown: return athemeAuthTerminal(plainLine) || legacyAuthTerminal(versionText, plainLine);
    }
}

// ── Frames ─────────────────────────────────────────────────────────────────

private string incompleteReason(const ref ServiceFrame f) {
    if (f.reason.length) return f.reason;
    if (f.outcome == ServiceFrameOutcome.deadline) return "deadline";
    if (f.truncated) return "truncated";
    return f.ambiguous ? "ambiguous_reply" : "frame_incomplete";
}

private string unrecognizedReason(const ref ServiceFrame f) {
    if (!frameComplete(f)) return incompleteReason(f);
    return f.lines.length ? "unrecognized_reply" : "no_reply";
}

/// A complete read, or the request is answered.
private void readFrame(ServicesTransaction txn, string body_, void delegate(ServiceFrame) done) {
    if (!txn.fits(body_)) return txn.complete(ServiceStatus.rejected, "line_too_long");
    ServiceFrameSpec spec;
    spec.bodies = [body_];
    txn.frame(spec, (ServiceFrame f) {
        if (frameComplete(f)) done(f);
        else txn.complete(txn.dispatched && f.outcome != ServiceFrameOutcome.unavailable && wrote(txn)
            ? ServiceStatus.unconfirmed : ServiceStatus.unavailable, incompleteReason(f));
    });
}

/// The request changes something, so a lost read-back leaves it unconfirmed.
private bool wrote(ServicesTransaction txn) {
    import ircfiber.services.protocol : isMutation;
    return isMutation(txn.request.action);
}

/// One state-changing command. `guard` is checked again right before it leaves.
private void writeFrame(ServicesTransaction txn, string body_, void delegate(ServiceFrame) done,
        bool delegate() guard = null) {
    if (!txn.fits(body_)) return txn.complete(ServiceStatus.rejected, "line_too_long");
    ServiceFrameSpec spec;
    spec.bodies = [body_];
    spec.mutating = true;
    const generation = txn.capabilityGeneration();
    spec.preflight = () => txn.capabilityGeneration() == generation && (guard is null || guard());
    txn.frame(spec, done);
}

/// Whether the command was acknowledged; otherwise the request is answered.
private bool accepted(ServicesTransaction txn, const ref ServiceFrame f, bool ack, Refusals refusals) {
    ServiceStatus status;
    string reason;
    if (f.ambiguous) {
        txn.complete(ServiceStatus.unconfirmed, "ambiguous_reply");
        return false;
    }
    const refused = findRefusal(f, refusals, status, reason);
    if (ack && !refused) return true;
    if (ack) txn.complete(ServiceStatus.unconfirmed, "conflicting_replies");
    else if (refused) txn.complete(status, reason);
    else txn.complete(ServiceStatus.unconfirmed, unrecognizedReason(f));
    return false;
}

/// The login the server last stated during the frame ("" none, or logged out).
private string observedLogin(const ref ServiceFrame f) {
    return f.accountChanges.length && f.accountChanges[$ - 1].state == ServicesActorState.account
        ? f.accountChanges[$ - 1].account : "";
}

private bool signedIn(ServicesTransaction txn) {
    return txn.actor.state == ServicesActorState.account && txn.actor.account.length > 0;
}

private bool requireSignedIn(ServicesTransaction txn) {
    if (signedIn(txn)) return true;
    txn.complete(ServiceStatus.rejected, "not_identified");
    return false;
}

// ── HELP: what this network offers ─────────────────────────────────────────

private struct Offer {
    /// Services answered with a list, or said that there is none.
    bool known;
    string reason;
    string[] names;

    /// `needsLogin`: HELP lists the command only to those signed in.
    HelpEvidence evidence(string command, bool missingLogin = false) const {
        if (names.canFind(command)) return HelpEvidence("allowed");
        if (!known) return HelpEvidence("unknown", reason);
        return missingLogin ? HelpEvidence("denied", "identify_required")
            : HelpEvidence("unsupported", "command_unavailable");
    }
}

/// Rows of `HELP COMMANDS` and `HELP SET`: the name padded to 15 columns, then
/// what it does. 7.3 indents them.
private string[] helpRows(const ref ServiceFrame f) {
    string[] names;
    foreach (ref l; f.lines) {
        const line = l.plain.startsWith("  ") ? l.plain[2 .. $] : l.plain;
        const end = line.indexOf(' ');
        if (end < 2) continue;
        bool name = true;
        foreach (char c; line[0 .. end]) if (!isUpper(c) && !isDigit(c) && c != '_') name = false;
        if (!name) continue;
        size_t text = end;
        while (text < line.length && line[text] == ' ') ++text;
        if (text == line.length || text != (end > 15 ? end : 15) + 1) continue;
        names ~= line[0 .. end];
    }
    return names;
}

private Offer parseOffer(const ref ServiceFrame f) {
    if (!frameComplete(f)) return Offer(false, incompleteReason(f));
    auto names = helpRows(f);
    // `general::output_limit` cuts a list short.
    if (hasReply(f, "Output limit (%s) exceeded, halting output")) return Offer(false, "truncated", names);
    if (names.length) return Offer(true, "", names);
    if (hasReply(f, "No such command %*.") || hasReply(f, "No help available for %*.")) return Offer(true);
    return Offer(false, "help_unavailable");
}

/// `topic` is COMMANDS or SET.
private void readOffer(ServicesTransaction txn, string topic, void delegate(Offer) done) {
    // The list depends on who asks.
    const fact = "atheme.nickserv." ~ topic ~ "." ~ (signedIn(txn) ? txn.actor.account.toLower : "");
    if (auto names = txn.serviceFact(fact)) return done(Offer(true, "", names));
    ServiceFrameSpec spec;
    spec.bodies = ["HELP " ~ topic];
    txn.frame(spec, (ServiceFrame f) {
        auto offer = parseOffer(f);
        if (offer.known && offer.names.length) txn.rememberServiceFact(fact, offer.names);
        done(offer);
    });
}

/// The arguments `HELP <command>` names, for commands which differ by release or
/// configuration.
private struct Form {
    HelpEvidence evidence;
    size_t arguments;
}

private Form parseForm(const ref ServiceFrame f, string command) {
    if (!frameComplete(f)) return Form(HelpEvidence("unknown", incompleteReason(f)));
    foreach (ref l; f.lines)
        if (l.plain.startsWith("Syntax: " ~ command ~ " <")) {
            size_t n;
            foreach (char c; l.plain) if (c == '<') ++n;
            return Form(HelpEvidence("allowed"), n);
        }
    if (hasReply(f, "No such command %*.") || hasReply(f, "No help available for %*."))
        return Form(HelpEvidence("unsupported", "command_unavailable"));
    return Form(HelpEvidence("unknown", "help_unavailable"));
}

private void readForm(ServicesTransaction txn, string command, void delegate(Form) done) {
    const fact = "atheme.nickserv.form." ~ command;
    if (auto n = txn.serviceFact(fact)) return done(Form(HelpEvidence("allowed"), n[0].to!size_t));
    ServiceFrameSpec spec;
    spec.bodies = ["HELP " ~ command];
    txn.frame(spec, (ServiceFrame f) {
        auto form = parseForm(f, command);
        if (form.arguments) txn.rememberServiceFact(fact, [form.arguments.to!string]);
        done(form);
    });
}

private void completeUnavailable(ServicesTransaction txn, HelpEvidence e) {
    Json caps;
    putServiceCapability(caps, txn.request.action, e.state, e.reasonCode);
    txn.complete(e.state == "denied" ? ServiceStatus.rejected : ServiceStatus.unavailable, e.reasonCode,
        Json.undefined, "", caps);
}

/// Goes on only when the network offers `name`.
private void requireOffer(ServicesTransaction txn, string topic, string name, void delegate() proceed) {
    readOffer(txn, topic, (Offer offer) {
        auto e = offer.evidence(name);
        if (e.state == "allowed") proceed();
        else completeUnavailable(txn, e);
    });
}

private void putEvidence(ref Json caps, ServiceAction action, HelpEvidence e) {
    putServiceCapability(caps, action, e.state, e.reasonCode);
}

private enum size_t PASSWORD_MAX = 288;

/// Atheme always wants an email address. Without nickname ownership, which is
/// when LOGIN takes IDENTIFY's place, accounts have names of their own.
private void putRegistration(ref Json caps, ServiceAction action, HelpEvidence e, const Offer offer) {
    putEvidence(caps, action, e);
    auto capability = caps[action.to!string];
    capability["registration"] = Json(["protocol": Json("nickserv"), "beforeConnect": Json(false),
        "customAccountName": Json(!offer.names.canFind("IDENTIFY") && offer.names.canFind("LOGIN")),
        "emailRequired": Json(true), "maxPasswordBytes": Json(cast(long) PASSWORD_MAX)]);
    caps[action.to!string] = capability;
}

// ── INFO ───────────────────────────────────────────────────────────────────

private struct AccountInfo {
    /// The whole answer was read.
    bool ok;
    bool registered;
    string nick;
    string account;
    /// The network has nicknames owned by accounts.
    bool ownership;
    /// Services showed this session the owner's rows.
    bool own;
    string nickRegistered;
    string accountRegistered;
    string lastSeen;
    bool online;
    string[] nicks;
    string email;
    string[] flags;
    string channels;
    bool protect;
    bool unverified;
    string pendingEmail;

    bool flag(string name) const { return flags.canFind(name); }
}

private AccountInfo parseInfo(const ref ServiceFrame f, string requested, Same same) {
    AccountInfo r;
    string[] caps;
    size_t at;
    for (; at < f.lines.length; ++at) {
        const line = f.lines[at].plain;
        if (matchReply("Information on %s (account %s):", line, caps)) {
            r.ownership = true;
            r.nick = caps[0];
            r.account = caps[1];
            break;
        }
        if (matchReply("Information on %s:", line, caps)) {
            r.nick = r.account = caps[0];
            break;
        }
        if ((matchReply("%s is not registered.", line, caps)
                || matchReply("%s is not registered anymore, but was marked by %*", line, caps))
                && same(caps[0], requested)) {
            r.ok = true;
            r.nick = caps[0];
            return r;
        }
    }
    if (at == f.lines.length) return r;
    r.registered = true;

    string value;
    bool row(string line, string name) {
        if (!line.startsWith(name)) return false;
        const rest = line[name.length .. $].stripLeft;
        if (!rest.startsWith(": ")) return false;
        value = rest[2 .. $];
        return true;
    }
    foreach (ref l; f.lines[at + 1 .. $]) {
        const line = l.plain;
        if (line == "*** End of Info ***") {
            r.ok = true;
            break;
        }
        if (row(line, "Registered")) r.nickRegistered = value;
        else if (row(line, "User reg.")) r.accountRegistered = value;
        else if (row(line, "Last seen")) {
            if (value == "now") r.online = true;
            // Operators get a second row about a private account.
            else if (!value.startsWith("(hidden)")) r.lastSeen = value;
        } else if (row(line, "Logins from")) r.own = true;
        else if (row(line, "Nicks")) r.nicks ~= value.split;
        else if (row(line, "Email")) r.email = value.endsWith(" (hidden)") ? value[0 .. $ - " (hidden)".length] : value;
        else if (row(line, "Flags")) r.flags = value.split(", ");
        else if (row(line, "Channels")) r.channels = value;
        else if (line == r.account ~ " has enabled nick protection") r.protect = true;
        else if (line.startsWith(r.account ~ " has NOT COMPLETED registration verification")) r.unverified = true;
        else if (matchReply("%s has requested an email address change to %s on %*", line, caps) && caps[0] == r.account)
            r.pendingEmail = caps[1];
    }
    // Without nickname ownership the account's name is all there is to list.
    if (!r.ownership) r.nicks = [r.account];
    return r;
}

private void readInfo(ServicesTransaction txn, string name, void delegate(AccountInfo) done) {
    readFrame(txn, "INFO " ~ name, (ServiceFrame f) {
        auto info = parseInfo(f, name, &txn.sameNick);
        if (info.ok) return done(info);
        ServiceStatus status;
        string reason;
        if (!wrote(txn) && findRefusal(f, null, status, reason)) txn.complete(status, reason);
        else txn.complete(ServiceStatus.unconfirmed, unrecognizedReason(f));
    });
}

private bool ownInfo(ServicesTransaction txn, const ref AccountInfo info, string account) {
    return info.registered && info.own && info.nicks.length && txn.sameNick(info.account, account);
}

/// The own account as services show it to its owner, or the request is answered.
private void readOwnInfo(ServicesTransaction txn, void delegate(AccountInfo) done) {
    const account = txn.actor.account;
    readInfo(txn, account, (AccountInfo info) {
        if (ownInfo(txn, info, account)) done(info);
        // Services do not know this session is signed in.
        else txn.complete(ServiceStatus.unavailable, "not_identified");
    });
}

/// `readOwnInfo` after an acknowledged change.
private void readBack(ServicesTransaction txn, string account, void delegate(AccountInfo) done) {
    readInfo(txn, account, (AccountInfo info) {
        if (ownInfo(txn, info, account)) done(info);
        else txn.complete(ServiceStatus.unconfirmed, "readback_unavailable");
    });
}

private bool hasNick(ServicesTransaction txn, const string[] nicks, string nick) {
    foreach (n; nicks) if (txn.sameNick(n, nick)) return true;
    return false;
}

private Json jsonStrings(const string[] items) {
    return Json(items.map!(s => Json(s)).array);
}

private Json view(string kind) {
    return Json(["kind": Json(kind), "provider": Json("atheme")]);
}

private Json infoJson(const ref AccountInfo i, bool own) {
    auto j = view("account");
    j["nick"] = i.nick;
    j["registered"] = i.registered;
    if (!i.registered) return j;
    j["account"] = i.account;
    j["confirmed"] = !i.unverified;
    if (i.online) j["online"] = true;
    Json[] fields;
    void field(string name, string value) {
        if (value.length) fields ~= Json(["name": Json(name), "value": Json(value)]);
    }
    field("Account registered", i.accountRegistered.length ? i.accountRegistered : i.nickRegistered);
    if (i.accountRegistered.length) field("Nick registered", i.nickRegistered);
    field("Last seen", i.lastSeen);
    string flags;
    foreach (f; i.flags) flags ~= (flags.length ? ", " : "") ~ f;
    field("Flags", flags);
    if (i.protect) field("Nick protection", "on");
    if (own) {
        string nicks;
        foreach (n; i.nicks) nicks ~= (nicks.length ? ", " : "") ~ n;
        field("Nicks", nicks);
        field("Email address", i.email);
        field("Pending email address", i.pendingEmail);
        field("Channels", i.channels);
        j["ownAccount"] = true;
    }
    j["fields"] = Json(fields);
    return j;
}

private string accountRevision(ServicesTransaction txn, const ref AccountInfo i) {
    return servicesRevision(txn, Json(["kind": Json("account"), "account": Json(i.account.toLower),
        "confirmed": Json(!i.unverified), "hideEmail": Json(i.flag("HideMail"))]));
}

private void runInfo(ServicesTransaction txn) {
    const reviewed = serviceParam(txn, "account");
    const targetNick = serviceParam(txn, "targetNick");

    void query(string account) {
        readInfo(txn, account, (AccountInfo info) {
            if (info.registered && !txn.sameNick(info.account, account)
                    && (!reviewed.length || !txn.sameNick(info.nick, account)))
                return txn.complete(ServiceStatus.unconfirmed, "account_mismatch");
            const own = signedIn(txn) && ownInfo(txn, info, txn.actor.account);
            auto data = infoJson(info, own);
            if (targetNick.length) {
                data["targetNick"] = targetNick;
                data["targetAccount"] = account;
            }
            if (own) return readOffer(txn, "COMMANDS", (Offer commands) {
                readOffer(txn, "SET", (Offer options) {
                    Json caps;
                    putEvidence(caps, ServiceAction.accountGroups, HelpEvidence("allowed"));
                    putEvidence(caps, ServiceAction.accountGroup, commands.evidence("GROUP"));
                    putEvidence(caps, ServiceAction.accountRecover, commands.evidence("REGAIN"));
                    putEvidence(caps, ServiceAction.accountPrivacy, options.evidence("HIDEMAIL"));
                    txn.complete(ServiceStatus.confirmed, "", data, accountRevision(txn, info), caps);
                });
            });
            if (signedIn(txn) || !txn.sameNick(account, txn.ownNick()))
                return txn.complete(ServiceStatus.confirmed, "", data);
            readOffer(txn, "COMMANDS", (Offer commands) {
                Json caps;
                auto identify = commands.evidence("IDENTIFY");
                if (identify.state == "unsupported") identify = commands.evidence("LOGIN");
                putEvidence(caps, ServiceAction.accountIdentify, identify);
                auto register = commands.evidence("REGISTER");
                if (info.registered && register.state == "allowed") register = HelpEvidence("denied", "nick_registered");
                putRegistration(caps, ServiceAction.accountRegister, register, commands);
                putRegistration(caps, ServiceAction.accountConfirm, commands.evidence("VERIFY"), commands);
                putEvidence(caps, ServiceAction.accountGroup, commands.evidence("GROUP", true));
                putEvidence(caps, ServiceAction.accountRecover, commands.evidence("REGAIN"));
                txn.complete(ServiceStatus.confirmed, "", data, "", caps);
            });
        });
    }

    if (reviewed.length) return verifyServicesTarget(txn, reviewed, targetNick, (bool ok) {
        if (ok) query(reviewed);
    });
    txn.whois(targetNick, (ServicesWhois w) {
        auto t = resolveTargetAccount(w, targetNick, &txn.sameNick);
        if (t.ok) return query(t.account);
        Json data = Json.undefined;
        if (t.reason == "target_unidentified") {
            data = view("account");
            data["nick"] = targetNick;
            data["targetNick"] = targetNick;
        }
        txn.complete(t.status, t.reason, data);
    });
}

// ── IDENTIFY / REGISTER / VERIFY REGISTER ──────────────────────────────────

private Json registrationJson(string nick, string state) {
    return Json(["kind": Json("registration"), "nick": Json(nick), "state": Json(state)]);
}

private void runIdentify(ServicesTransaction txn) {
    const account = serviceParam(txn, "account");
    const password = serviceParam(txn, "password");
    readOffer(txn, "COMMANDS", (Offer commands) {
        auto e = commands.evidence("IDENTIFY");
        string command = "IDENTIFY";
        if (e.state == "unsupported") {
            e = commands.evidence("LOGIN");
            command = "LOGIN";
        }
        if (e.state != "allowed") return completeUnavailable(txn, e);
        writeFrame(txn, command ~ " " ~ account ~ " " ~ password, (ServiceFrame f) {
            string[] caps;
            const ack = findReply(f, IDENTIFIED, caps) || findReply(f, LOGGED_IN, caps);
            if (!accepted(txn, f, ack, IDENTIFY_REFUSALS)) return;
            // Services name the account, which differs from a grouped nick.
            const named = caps[0];
            void confirm() {
                txn.complete(ServiceStatus.confirmed, "", Json(["kind": Json("identity"), "account": Json(named)]));
            }
            if (txn.sameNick(observedLogin(f), named)) return confirm();
            // The server is not told about accounts whose email is not verified yet.
            readFrame(txn, "INFO " ~ named, (ServiceFrame back) {
                if (txn.sameNick(observedLogin(back), named)) return confirm();
                auto info = parseInfo(back, named, &txn.sameNick);
                if (info.ok && info.unverified)
                    txn.complete(ServiceStatus.unconfirmed, "awaiting_confirmation",
                        registrationJson(named, "awaiting_email"));
                else txn.complete(ServiceStatus.unconfirmed, "login_not_observed");
            });
        });
    });
}

/// Services split at spaces, so a secret with one would be cut short.
private bool requireToken(ServicesTransaction txn, string secret) {
    import ircfiber.services.protocol : token;
    try {
        token(secret);
        return true;
    } catch (Exception) {
        txn.complete(ServiceStatus.rejected, "legacy_token_required");
        return false;
    }
}

private void runRegister(ServicesTransaction txn) {
    const password = serviceParam(txn, "password");
    const email = serviceParam(txn, "email");
    const nick = txn.ownNick();
    const requested = serviceParam(txn, "account");
    if (!requireToken(txn, password)) return;
    if (password.length > PASSWORD_MAX) return txn.complete(ServiceStatus.rejected, "password_length");
    if (!email.length) return txn.complete(ServiceStatus.rejected, "email_required");
    readForm(txn, "REGISTER", (Form form) {
        if (form.evidence.state != "allowed") return completeUnavailable(txn, form.evidence);
        // `<account> <password> <email>` without nickname ownership.
        const named = form.arguments == 3;
        if (!named && form.arguments != 2)
            return completeUnavailable(txn, HelpEvidence("unsupported", "command_unavailable"));
        if (!named && requested.length && !txn.sameNick(requested, nick))
            return txn.complete(ServiceStatus.rejected, "custom_account_name_unsupported");
        const account = named && requested.length ? requested : nick;
        writeFrame(txn, "REGISTER " ~ (named ? account ~ " " : "") ~ password ~ " " ~ email, (ServiceFrame f) {
            if (!accepted(txn, f, replyNames(f, REGISTERED, account, &txn.sameNick), REGISTER_REFUSALS)) return;
            if (txn.sameNick(observedLogin(f), account)) {
                auto data = registrationJson(account, "identified");
                data["account"] = observedLogin(f);
                return txn.complete(ServiceStatus.confirmed, "", data);
            }
            if (!hasReply(f, "An email containing nickname activation instructions has been sent to %s."))
                return txn.complete(ServiceStatus.unconfirmed, "login_not_observed",
                    registrationJson(account, "registered_unconfirmed"));
            readOffer(txn, "COMMANDS", (Offer commands) {
                Json caps;
                putRegistration(caps, ServiceAction.accountConfirm, commands.evidence("VERIFY"), commands);
                txn.complete(ServiceStatus.confirmed, "", registrationJson(account, "awaiting_email"), "", caps);
            });
        }, () => txn.sameNick(txn.ownNick(), nick));
    });
}

private void runConfirm(ServicesTransaction txn) {
    const code = serviceParam(txn, "code");
    const requested = serviceParam(txn, "account");
    const account = requested.length ? requested : txn.ownNick();
    if (!requireToken(txn, code)) return;
    requireOffer(txn, "COMMANDS", "VERIFY", () {
        writeFrame(txn, "VERIFY REGISTER " ~ account ~ " " ~ code, (ServiceFrame f) {
            if (!accepted(txn, f, replyNames(f, VERIFIED, account, &txn.sameNick), CONFIRM_REFUSALS)) return;
            // Services log in only the sessions which had signed in before.
            const login = observedLogin(f);
            if (!txn.sameNick(login, account))
                return txn.complete(ServiceStatus.unconfirmed, "login_not_observed",
                    registrationJson(account, "registered_unconfirmed"));
            auto data = registrationJson(account, "identified");
            data["account"] = login;
            txn.complete(ServiceStatus.confirmed, "", data);
        });
    });
}

// ── Nicks: INFO / GROUP / UNGROUP / REGAIN ─────────────────────────────────

private Json groupsJson(const ref AccountInfo i) {
    auto j = view("groups");
    j["account"] = i.account;
    j["nicks"] = jsonStrings(i.nicks);
    return j;
}

private string groupsRevision(ServicesTransaction txn, const ref AccountInfo i) {
    auto nicks = i.nicks.map!(n => n.toLower).array;
    nicks.sort();
    return servicesRevision(txn, Json(["kind": Json("groups"), "account": Json(i.account.toLower),
        "nicks": jsonStrings(nicks)]));
}

private void runGroups(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    readOwnInfo(txn, (AccountInfo info) {
        readOffer(txn, "COMMANDS", (Offer commands) {
            Json caps;
            putEvidence(caps, ServiceAction.accountGroup, commands.evidence("GROUP"));
            putEvidence(caps, ServiceAction.accountUngroup, commands.evidence("UNGROUP"));
            auto data = groupsJson(info);
            auto drop = commands.evidence("DROP");
            if (txn.managed) drop = HelpEvidence("unsupported", "managed_account");
            void finish() {
                const block = dropBlock(info, txn.actor.account, &txn.sameNick);
                if (drop.state == "allowed" && block.length) drop = HelpEvidence("denied", block);
                putEvidence(caps, ServiceAction.accountDrop, drop);
                txn.complete(ServiceStatus.confirmed, "", data, groupsRevision(txn, info), caps);
            }
            if (drop.state != "allowed") return finish();
            readForm(txn, "DROP", (Form form) {
                drop = form.evidence;
                if (form.arguments == 2) data["dropPasswordRequired"] = true;
                finish();
            });
        });
    });
}

private void runGroup(ServicesTransaction txn) {
    // GROUP takes no account or password: it adds the nick in use to the account
    // this session is signed in to.
    if (!requireSignedIn(txn)) return;
    const account = txn.actor.account;
    if (!txn.sameNick(serviceParam(txn, "account"), account))
        return txn.complete(ServiceStatus.rejected, "not_identified");
    const nick = txn.ownNick();
    requireOffer(txn, "COMMANDS", "GROUP", () {
        writeFrame(txn, "GROUP", (ServiceFrame f) {
            if (!accepted(txn, f, replyNames(f, GROUPED, nick, &txn.sameNick), GROUP_REFUSALS)) return;
            readBack(txn, account, (AccountInfo info) {
                const listed = hasNick(txn, info.nicks, nick);
                txn.complete(listed ? ServiceStatus.confirmed : ServiceStatus.unconfirmed,
                    listed ? "" : "readback_mismatch", groupsJson(info), groupsRevision(txn, info));
            });
        }, () => txn.sameNick(txn.ownNick(), nick));
    });
}

private void runUngroup(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    const nick = serviceParam(txn, "nick");
    const account = txn.actor.account;
    requireOffer(txn, "COMMANDS", "UNGROUP", () {
        readOwnInfo(txn, (AccountInfo info) {
            if (!requireServicesRevision(txn, groupsRevision(txn, info))) return;
            if (!hasNick(txn, info.nicks, nick)) return txn.complete(ServiceStatus.rejected, "not_in_group");
            if (txn.sameNick(nick, account)) return txn.complete(ServiceStatus.rejected, "display_nick");
            writeFrame(txn, "UNGROUP " ~ nick, (ServiceFrame f) {
                if (!accepted(txn, f, replyNames(f, "Nick %s has been removed from your account.", nick,
                        &txn.sameNick), UNGROUP_REFUSALS)) return;
                readBack(txn, account, (AccountInfo back) {
                    const gone = !hasNick(txn, back.nicks, nick);
                    txn.complete(gone ? ServiceStatus.confirmed : ServiceStatus.unconfirmed,
                        gone ? "" : "readback_mismatch", Json(["kind": Json("ungrouped"), "nick": Json(nick)]),
                        groupsRevision(txn, back));
                });
            });
        });
    });
}

private void runRecover(ServicesTransaction txn) {
    const nick = serviceParam(txn, "nick");
    const password = serviceParam(txn, "password");
    requireOffer(txn, "COMMANDS", "REGAIN", () {
        writeFrame(txn, "REGAIN " ~ nick ~ (password.length ? " " ~ password : ""), (ServiceFrame f) {
            const ack = replyNames(f, REGAINED, nick, &txn.sameNick);
            if (!accepted(txn, f, ack, ack ? REGAIN_REFUSALS : REGAIN_REFUSALS ~ REGAIN_LOGIN_REFUSALS)) return;
            const current = txn.ownNick();
            auto data = Json(["kind": Json("recovery"), "nick": Json(nick), "effect": Json("nicknameRecovered"),
                "currentNick": Json(current), "nickHeld": Json(txn.sameNick(current, nick))]);
            if (observedLogin(f).length) data["account"] = observedLogin(f);
            txn.complete(ServiceStatus.confirmed, "", data);
        });
    });
}

// ── DROP ───────────────────────────────────────────────────────────────────

/// Why the account may not be dropped, "" when services list it as its own only
/// nick. Without nickname ownership they list none, which proves nothing.
private string dropBlock(const ref AccountInfo i, string account, Same same) {
    if (!i.ownership) return "ownership_disabled";
    if (i.nicks.length > 1) return "other_nicks_grouped";
    return i.nicks.length && same(i.nicks[0], account) ? "" : "not_in_group";
}

/// The key from the prompt to repeat the command: two hex numbers and a colon.
/// Only the key is taken; what to send is never read from the reply.
private string dropKey(const ref ServiceFrame f, string account, string password, Same same) {
    enum prompt = "To avoid accidental use of this command, this operation has to be confirmed. "
        ~ "Please confirm by replying with /";
    bool hex(string s) {
        if (!s.length || s.length > 8) return false;
        foreach (char c; s) if (!isHexDigit(c)) return false;
        return true;
    }
    foreach (ref l; f.lines) {
        if (!l.plain.startsWith(prompt)) continue;
        auto words = l.plain[prompt.length .. $].split(' ');
        // `msg NickServ DROP account [password] key`, or `NickServ DROP ...`.
        const tail = password.length ? 4 : 3;
        if (words.length != tail + 1 && !(words.length == tail + 2 && words[0] == "msg")) return "";
        words = words[$ - tail .. $];
        if (words[0] != "DROP" || !same(words[1], account) || (password.length && words[2] != password)) return "";
        const parts = words[$ - 1].split(':');
        return parts.length == 2 && hex(parts[0]) && hex(parts[1]) ? words[$ - 1] : "";
    }
    return "";
}

private void runDrop(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    // The Fiber network's account is the website login's; it is never dropped here.
    if (txn.managed) return txn.complete(ServiceStatus.rejected, "managed_account");
    const nick = serviceParam(txn, "nick");
    const account = txn.actor.account;
    enum DROPPED = "The account %s has been dropped.";
    readForm(txn, "DROP", (Form form) {
        if (form.evidence.state != "allowed") return completeUnavailable(txn, form.evidence);
        // 7.2 wants the password; 7.3 would take it for the key.
        const password = form.arguments == 2 ? serviceParam(txn, "password") : "";
        if (form.arguments == 2 && !password.length)
            return txn.complete(ServiceStatus.rejected, "password_required");
        readOwnInfo(txn, (AccountInfo info) {
            if (!requireServicesRevision(txn, groupsRevision(txn, info))) return;
            if (!txn.sameNick(nick, account)) return txn.complete(ServiceStatus.rejected, "not_in_group");
            const block = dropBlock(info, account, &txn.sameNick);
            if (block.length) return txn.complete(ServiceStatus.rejected, block);
            const first = "DROP " ~ nick ~ (password.length ? " " ~ password : "");
            writeFrame(txn, first, (ServiceFrame f) {
                const key = dropKey(f, account, password, &txn.sameNick);
                if (!accepted(txn, f, key.length > 0, DROP_REFUSALS)) return;
                if (!frameComplete(f)) return txn.complete(ServiceStatus.unconfirmed, incompleteReason(f));
                writeFrame(txn, first ~ " " ~ key, (ServiceFrame done) {
                    if (!accepted(txn, done, replyNames(done, DROPPED, account, &txn.sameNick), DROP_REFUSALS)) return;
                    readInfo(txn, account, (AccountInfo back) {
                        txn.complete(back.registered ? ServiceStatus.unconfirmed : ServiceStatus.confirmed,
                            back.registered ? "readback_mismatch" : "",
                            Json(["kind": Json("dropped"), "nick": Json(nick)]));
                    });
                });
            });
        });
    });
}

// ── LOGOUT ─────────────────────────────────────────────────────────────────

private void runLogout(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    requireOffer(txn, "COMMANDS", "LOGOUT", () {
        writeFrame(txn, "LOGOUT", (ServiceFrame f) {
            if (!accepted(txn, f, hasReply(f, "You have been logged out."), LOGOUT_REFUSALS)) return;
            if (f.accountChanges.length && f.accountChanges[$ - 1].state == ServicesActorState.none)
                txn.complete(ServiceStatus.confirmed, "", Json(["kind": Json("loggedOut")]));
            else txn.complete(ServiceStatus.unconfirmed, "logout_not_observed");
        });
    });
}

// ── SET ────────────────────────────────────────────────────────────────────

/// Our option and Atheme's. Its LANGUAGE is left out (see the module comment);
/// it has no KEEPMODES and no GREET.
private static immutable string[2][] SET_OPTIONS = [["display", "ACCOUNTNAME"], ["protect", "ENFORCE"],
    ["autoop", "NOOP"], ["unlisted", "PRIVATE"], ["email", "EMAIL"]];

private string settingsRevision(ServicesTransaction txn, const ref AccountInfo i) {
    return servicesRevision(txn, Json(["kind": Json("accountSettings"), "display": Json(i.account.toLower),
        "email": Json(i.email), "pendingEmail": Json(i.pendingEmail), "protect": Json(i.protect),
        "autoop": Json(!i.flag("NoOp")), "unlisted": Json(i.flag("Private"))]));
}

private void runSettings(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    readOwnInfo(txn, (AccountInfo info) {
        readOffer(txn, "COMMANDS", (Offer commands) {
            readOffer(txn, "SET", (Offer options) {
                string[] available;
                foreach (ref o; SET_OPTIONS) if (options.names.canFind(o[1])) available ~= o[0];
                auto data = view("accountSettings");
                data["account"] = info.account;
                data["display"] = info.account;
                if (info.email.length) data["email"] = info.email;
                if (info.pendingEmail.length) data["emailConfirmationPending"] = true;
                data["protect"] = info.protect;
                data["autoop"] = !info.flag("NoOp");
                data["keepmodes"] = false;
                data["unlisted"] = info.flag("Private");
                data["availableOptions"] = jsonStrings(available);
                if (available.canFind("protect") && options.names.canFind("ENFORCETIME"))
                    data["protectDelaySupported"] = true;
                Json caps;
                putEvidence(caps, ServiceAction.accountSet, available.length ? HelpEvidence("allowed")
                    : options.known ? HelpEvidence("unsupported", "command_unavailable")
                    : HelpEvidence("unknown", options.reason));
                putEvidence(caps, ServiceAction.accountConfirmEmail, commands.evidence("VERIFY"));
                putEvidence(caps, ServiceAction.accountLogout, commands.evidence("LOGOUT"));
                txn.complete(ServiceStatus.confirmed, "", data, settingsRevision(txn, info), caps);
            });
        });
    });
}

/// The flag's acknowledgement for exactly this account and direction.
private bool flagAck(const ref ServiceFrame f, string flag, bool on, string account, Same same) {
    // PRIVATE leaves out "account".
    foreach (whose; ["account %s.", "%s."])
        if (replyNames(f, "The " ~ flag ~ (on ? " flag has been set for " : " flag has been removed for ") ~ whose,
                account, same)) return true;
    return false;
}

private bool emailAck(const ref ServiceFrame f, string account, string email, Same same) {
    string[] caps;
    return (findReply(f, "The email address for account %s has been changed to %s.", caps)
            && same(caps[0], account) && icmp(caps[1], email) == 0)
        // Asking for the current address withdraws a change awaiting its code.
        || hasReply(f, "The email address change to %s has been cancelled.");
}

private void runSet(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    const option = serviceParam(txn, "option");
    const value = serviceParam(txn, "value");
    const account = txn.actor.account;
    string name;
    foreach (ref o; SET_OPTIONS) if (o[0] == option) name = o[1];
    if (!name.length) return completeUnavailable(txn, HelpEvidence("unsupported", "unsupported"));

    // `20s`: protection on, after that many seconds.
    string delay;
    if (option == "protect" && value != "on" && value != "off") {
        delay = value[0 .. $ - 1];
        if (delay.to!uint > 180) return txn.complete(ServiceStatus.rejected, "protect_delay_range");
    }
    // NOOP is the opposite of our setting.
    const on = option == "autoop" ? value == "off" : value != "off";

    void finish(string effect, string verification, ServiceStatus status, string reason, string revision = "") {
        txn.complete(status, reason, Json(["kind": Json("accountSetting"), "option": Json(option),
            "value": Json(value), "effect": Json(effect), "verification": Json(verification)]), revision);
    }
    void verify() {
        readBack(txn, option == "display" ? value : account, (AccountInfo now) {
            bool matches;
            switch (option) {
                case "display": matches = true; break;
                case "protect": matches = now.protect == on; break;
                case "autoop": matches = now.flag("NoOp") == on; break;
                case "unlisted": matches = now.flag("Private") == on; break;
                default: matches = icmp(now.email, value) == 0; break;
            }
            if (!matches) return txn.complete(ServiceStatus.unconfirmed, "readback_mismatch");
            // INFO never shows the delay.
            if (delay.length) return finish("changed", "acceptedOnly", ServiceStatus.unconfirmed,
                "protect_delay_unverified", settingsRevision(txn, now));
            // A new account name ends the review, which was bound to the old one.
            finish("changed", "readback", ServiceStatus.confirmed, "",
                option == "display" ? "" : settingsRevision(txn, now));
        });
    }
    void setDelay(bool enabledNow) {
        writeFrame(txn, "SET ENFORCETIME " ~ delay, (ServiceFrame f) {
            string[] caps;
            const ack = findReply(f, "The ENFORCETIME for account %s has been set to %s seconds.", caps)
                && txn.sameNick(caps[0], account) && caps[1] == delay;
            // Protection is on already, so a refusal here is not "nothing happened".
            if (!ack && enabledNow) return txn.complete(ServiceStatus.unconfirmed, "partial");
            if (accepted(txn, f, ack, SET_REFUSALS)) verify();
        });
    }

    readOffer(txn, "SET", (Offer options) {
        auto e = options.evidence(name);
        if (e.state == "allowed" && delay.length) e = options.evidence("ENFORCETIME");
        if (e.state == "unsupported") e.reasonCode = "unsupported";
        if (e.state != "allowed") return completeUnavailable(txn, e);
        readOwnInfo(txn, (AccountInfo before) {
            if (!requireServicesRevision(txn, settingsRevision(txn, before))) return;
            if (option == "display" && !hasNick(txn, before.nicks, value))
                return txn.complete(ServiceStatus.rejected, "not_in_group");
            if (delay.length && before.protect) return setDelay(false);
            const text = option == "display" || option == "email" ? value : on ? "ON" : "OFF";
            writeFrame(txn, "SET " ~ name ~ " " ~ text, (ServiceFrame f) {
                if (option == "email" && replyNames(f, "An email containing email changing instructions has been sent to %s.",
                        value, (a, b) => icmp(a, b) == 0)) {
                    if (accepted(txn, f, true, SET_REFUSALS)) finish("confirmationSent", "acceptedOnly",
                        ServiceStatus.unconfirmed, "email_confirmation_required");
                    return;
                }
                const ack = option == "email" ? emailAck(f, account, value, &txn.sameNick)
                    : option == "display" ? replyNames(f, "Your account name is now set to %s.", value, &txn.sameNick)
                    : flagAck(f, name, on, account, &txn.sameNick);
                if (!accepted(txn, f, ack, SET_REFUSALS)) return;
                if (delay.length) setDelay(true);
                else verify();
            });
        });
    });
}

private void runPrivacy(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    // Atheme hides one thing by itself: the email address.
    const field = serviceParam(txn, "field");
    if (field != "email") return completeUnavailable(txn, HelpEvidence("unsupported", "unsupported"));
    const on = serviceParam(txn, "enabled") == "true";
    const account = txn.actor.account;
    requireOffer(txn, "SET", "HIDEMAIL", () {
        readOwnInfo(txn, (AccountInfo before) {
            const revision = accountRevision(txn, before);
            if (!requireServicesRevision(txn, revision, infoJson(before, true), Json.undefined)) return;
            writeFrame(txn, on ? "SET HIDEMAIL ON" : "SET HIDEMAIL OFF", (ServiceFrame f) {
                if (!accepted(txn, f, flagAck(f, "HIDEMAIL", on, account, &txn.sameNick), SET_REFUSALS)) return;
                readBack(txn, account, (AccountInfo now) {
                    if (now.flag("HideMail") != on)
                        return txn.complete(ServiceStatus.unconfirmed, "readback_mismatch");
                    txn.complete(ServiceStatus.confirmed, "", Json(["kind": Json("privacy"), "field": Json(field),
                        "requestedEnabled": Json(on), "verification": Json("readback"),
                        "readback": Json("completed")]), accountRevision(txn, now));
                });
            });
        });
    });
}

private void runConfirmEmail(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    const code = serviceParam(txn, "code");
    const account = txn.actor.account;
    requireOffer(txn, "COMMANDS", "VERIFY", () {
        writeFrame(txn, "VERIFY EMAILCHG " ~ account ~ " " ~ code, (ServiceFrame f) {
            string email;
            foreach (ref l; f.lines) {
                string[] caps;
                // 7.3 may confirm the account with the same words.
                if (matchReply(VERIFIED, l.plain, caps) && caps[0].canFind('@')) email = caps[0];
            }
            if (!accepted(txn, f, email.length > 0, CONFIRM_EMAIL_REFUSALS)) return;
            readBack(txn, account, (AccountInfo now) {
                if (icmp(now.email, email) != 0 || now.pendingEmail.length)
                    return txn.complete(ServiceStatus.unconfirmed, "readback_mismatch");
                txn.complete(ServiceStatus.confirmed, "", Json(["kind": Json("emailConfirmed"), "email": Json(email)]),
                    settingsRevision(txn, now));
            });
        });
    });
}

// ── CERT ───────────────────────────────────────────────────────────────────

private struct Fingerprints {
    bool ok;
    string account;
    string[] entries;

    bool has(string fingerprint) const { return entries.canFind!(e => icmp(e, fingerprint) == 0); }
}

private Fingerprints parseFingerprints(const ref ServiceFrame f) {
    Fingerprints r;
    string[] caps;
    foreach (ref l; f.lines) {
        if (!r.account.length) {
            if (matchReply("Fingerprint list for %s:", l.plain, caps)) r.account = caps[0];
        } else if (matchReply("- %s", l.plain, caps)) r.entries ~= caps[0];
        else {
            r.ok = matchReply("End of %s fingerprint list.", l.plain, caps) && caps[0] == r.account;
            break;
        }
    }
    return r;
}

private string certRevision(ServicesTransaction txn, const ref Fingerprints c) {
    auto entries = c.entries.map!(e => e.toLower).array;
    entries.sort();
    return servicesRevision(txn, Json(["kind": Json("certs"), "account": Json(c.account.toLower),
        "fingerprints": jsonStrings(entries)]));
}

private void readFingerprints(ServicesTransaction txn, void delegate(Fingerprints) done) {
    readFrame(txn, "CERT LIST", (ServiceFrame f) {
        auto certs = parseFingerprints(f);
        accountListed(txn, f, certs.ok && txn.sameNick(certs.account, txn.actor.account), () => done(certs));
    });
}

/// Goes on with a whole list of the own account; otherwise the request is answered.
private void accountListed(ServicesTransaction txn, const ref ServiceFrame f, bool listed, void delegate() proceed) {
    if (accepted(txn, f, listed, null)) proceed();
}

private void runCertList(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    readFingerprints(txn, (Fingerprints certs) {
        Json caps;
        // The same command deletes.
        putEvidence(caps, ServiceAction.accountCertDel, HelpEvidence("allowed"));
        auto data = view("certs");
        data["account"] = certs.account;
        data["entries"] = Json(certs.entries.map!(e => Json(["fingerprint": Json(e)])).array);
        txn.complete(ServiceStatus.confirmed, "", data, certRevision(txn, certs), caps);
    });
}

private void runCertDel(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    const fingerprint = serviceParam(txn, "fingerprint");
    readFingerprints(txn, (Fingerprints before) {
        if (!requireServicesRevision(txn, certRevision(txn, before))) return;
        if (!before.has(fingerprint)) return txn.complete(ServiceStatus.rejected, "not_found");
        writeFrame(txn, "CERT DEL " ~ fingerprint, (ServiceFrame f) {
            if (!accepted(txn, f, replyNames(f, "Deleted fingerprint %s from your fingerprint list.", fingerprint,
                    (a, b) => icmp(a, b) == 0), CERT_REFUSALS)) return;
            readFingerprints(txn, (Fingerprints now) {
                const gone = !now.has(fingerprint);
                txn.complete(gone ? ServiceStatus.confirmed : ServiceStatus.unconfirmed,
                    gone ? "" : "readback_mismatch",
                    Json(["kind": Json("certRemoved"), "fingerprint": Json(fingerprint)]), certRevision(txn, now));
            });
        });
    });
}

// ── LISTCHANS ──────────────────────────────────────────────────────────────

private struct ChannelAccess {
    bool ok;
    string account;
    /// Channel, flags.
    string[2][] entries;
}

private ChannelAccess parseListChans(const ref ServiceFrame f) {
    ChannelAccess r;
    foreach (ref l; f.lines) {
        string[] caps;
        if (matchReply("Access flag(s) %s in %s", l.plain, caps)) {
            string[2] entry = [caps[1], caps[0]];
            r.entries ~= entry;
        } else if (matchReply("No channel access was found for the nickname %s.", l.plain, caps)) {
            r.account = caps[0];
            r.ok = !r.entries.length;
            break;
        } else if (matchReply("%s channel access match for the nickname %s", l.plain, caps)
                || matchReply("%s channel access matches for the nickname %s", l.plain, caps)) {
            r.account = caps[1];
            r.ok = caps[0] == r.entries.length.to!string;
            break;
        } else break;
    }
    return r;
}

private void runListChans(ServicesTransaction txn) {
    if (!requireSignedIn(txn)) return;
    readFrame(txn, "LISTCHANS", (ServiceFrame f) {
        auto list = parseListChans(f);
        accountListed(txn, f, list.ok && txn.sameNick(list.account, txn.actor.account), () {
            auto data = view("alist");
            data["account"] = list.account;
            data["entries"] = Json(list.entries.map!(e => Json(["channel": Json(e[0]), "access": Json(e[1]),
                "noExpire": Json(false)])).array);
            txn.complete(ServiceStatus.confirmed, "", data);
        });
    });
}

// ── Tests ──────────────────────────────────────────────────────────────────

version (unittest) {
    private ref ServiceFrame reply(string[] lines...) {
        auto f = new ServiceFrame;
        f.outcome = ServiceFrameOutcome.completed;
        f.startFenced = f.endFenced = true;
        foreach (text; lines) {
            ServiceReplyLine l;
            l.text = text;
            l.plain = stripIrcFormatting(text);
            f.lines ~= l;
        }
        return *f;
    }

    private bool sameText(string a, string b) { return icmp(a, b) == 0; }
}

@("services atheme identity: INFO of 7.2 and 7.3, own, foreign and cut short")
unittest {
    import std.functional : toDelegate;
    auto same = toDelegate(&sameText);
    auto own = reply("Information on \x02alice\x02 (account \x02alice\x02):",
        "Registered : Dec 01 10:00:00 2026 +0000 (3 weeks ago)", "Last seen  : now", "User seen  : now",
        "Logins from: alice", "Nicks      : alice alice_", "Nicks      : al",
        "Email      : a@example.org (hidden)", "Metadata   : Flags = Flags      : NoOp",
        "Flags      : HideMail, Private", "Channels   : 1 founder, 2 other",
        "alice has requested an email address change to \x02b@example.org\x02 on \x02Dec 24 10:00:00 2026 +0000\x02.",
        "alice has enabled nick protection", "*** \x02End of Info\x02 ***");
    auto i = parseInfo(own, "alice", same);
    assert(i.ok && i.own && i.online && i.protect && !i.unverified && i.nicks == ["alice", "alice_", "al"]);
    assert(i.email == "a@example.org" && i.pendingEmail == "b@example.org" && i.flags == ["HideMail", "Private"]);

    own.lines = own.lines[0 .. $ - 1];
    assert(!parseInfo(own, "alice", same).ok);

    i = parseInfo(reply("Information on \x02bob\x02:", "Email      : bob@example.org",
        "bob has \x02NOT COMPLETED\x02 registration verification", "*** \x02End of Info\x02 ***"), "bob", same);
    assert(i.ok && !i.own && i.unverified && i.nicks == ["bob"]);
    // Only its owner is shown an address here, even one services show to everybody.
    assert(!infoJson(i, false).toString().canFind("example.org"));

    assert(parseInfo(reply("\x02bob\x02 is not registered."), "bob", same).ok);
    assert(!parseInfo(reply("\x02eve\x02 is not registered."), "bob", same).ok);
}

@("services atheme identity: HELP lists loaded commands and the arguments of DROP")
unittest {
    auto new_ = reply("***** \x02NickServ Help\x02 *****", " ", "The following commands are available:", " ",
        "  \x02DROP           \x02 Drops an account registration.", "  \x02GROUP          \x02 Adds a nickname to your account.",
        " ", "***** \x02End of Help\x02 *****");
    auto offer = parseOffer(new_);
    assert(offer.names == ["DROP", "GROUP"]);
    assert(offer.evidence("REGAIN").state == "unsupported" && offer.evidence("GROUP").state == "allowed");
    assert(parseOffer(reply("\x02ENFORCE        \x02 Enables or disables automatic protection of a nickname."))
        .names == ["ENFORCE"]);
    assert(parseOffer(reply("Invalid command. Use \x02/msg NickServ help\x02 for a command listing.")).evidence("SET").state
        == "unknown");
    assert(parseForm(reply("Syntax: DROP <nickname> <password>"), "DROP").arguments == 2);
    assert(parseForm(reply("Syntax: DROP <nickname>"), "DROP").arguments == 1);
}

@("services atheme identity: the DROP key comes only from the prompt for this account")
unittest {
    import std.functional : toDelegate;
    auto same = toDelegate(&sameText);
    enum prompt = "To avoid accidental use of this command, this operation has to be confirmed. "
        ~ "Please confirm by replying with \x02/";
    assert(dropKey(reply(prompt ~ "msg NickServ DROP alice 1A2B:FF\x02"), "alice", "", same) == "1A2B:FF");
    assert(dropKey(reply(prompt ~ "msg NickServ DROP alice s3cret 1a2b:ff\x02"), "alice", "s3cret", same) == "1a2b:ff");
    assert(dropKey(reply(prompt ~ "NickServ DROP alice s3cret 1a2b:ff\x02"), "alice", "s3cret", same) == "1a2b:ff");
    assert(!dropKey(reply(prompt ~ "msg NickServ DROP bob 1A2B:FF\x02"), "alice", "", same).length);
    assert(!dropKey(reply(prompt ~ "msg NickServ DROP alice s3cret\x02"), "alice", "s3cret", same).length);
    assert(!dropKey(reply(prompt ~ "msg NickServ DROP alice s3cret 1a2b:ff\x02"), "alice", "", same).length);
}

@("services atheme identity: DROP needs the account listed as its own only nick")
unittest {
    import std.functional : toDelegate;
    auto same = toDelegate(&sameText);
    string block(string header, string[] nicks...) {
        auto i = parseInfo(reply([header, "Logins from: alice"] ~ nicks ~ ["*** \x02End of Info\x02 ***"]), "alice", same);
        assert(i.ok && i.own);
        return dropBlock(i, "alice", same);
    }
    enum owned = "Information on \x02alice\x02 (account \x02alice\x02):";
    assert(block(owned, "Nicks      : alice") == "");
    assert(block(owned, "Nicks      : alice al") == "other_nicks_grouped");
    assert(block(owned, "Nicks      : al") == "not_in_group");
    assert(block(owned) == "not_in_group");
    assert(block("Information on \x02alice\x02:") == "ownership_disabled");
}

@("services atheme identity: acknowledgements name the account, the flag and the direction")
unittest {
    import std.functional : toDelegate;
    auto same = toDelegate(&sameText);
    auto set = reply("The \x02NOOP\x02 flag has been set for account \x02alice\x02.");
    assert(flagAck(set, "NOOP", true, "alice", same));
    assert(!flagAck(set, "NOOP", false, "alice", same) && !flagAck(set, "ENFORCE", true, "alice", same)
        && !flagAck(set, "NOOP", true, "bob", same));
    assert(flagAck(reply("The \x02PRIVATE\x02 flag has been removed for \x02alice\x02."), "PRIVATE", false, "alice", same));
    auto registered = reply("\x02alice\x02 is now registered to \x02a@b.c\x02, with the password \x02s3cret\x02.");
    assert(replyNames(registered, REGISTERED, "alice", same) && !replyNames(registered, REGISTERED, "bob", same));
    ServiceStatus status;
    string reason;
    assert(findRefusal(reply("Nick \x02al\x02 is already registered to \x02bob\x02."), GROUP_REFUSALS, status, reason)
        && reason == "nick_registered");
    assert(findRefusal(reply("Nick \x02al\x02 is already registered to your account."), GROUP_REFUSALS, status, reason)
        && reason == "already_member");
}

@("services atheme identity: CERT LIST and LISTCHANS are read whole or not at all")
unittest {
    auto certs = parseFingerprints(reply("Fingerprint list for \x02alice\x02:", "- abcd", "End of \x02alice\x02 fingerprint list."));
    assert(certs.ok && certs.has("ABCD"));
    assert(!parseFingerprints(reply("Fingerprint list for \x02alice\x02:", "- abcd")).ok);
    auto list = parseListChans(reply("Access flag(s) +AFR in #a", "Access flag(s) \x02+V\x02 in \x02#b\x02",
        "\x022\x02 channel access matches for the nickname \x02alice\x02"));
    assert(list.ok && list.account == "alice" && list.entries == [["#a", "+AFR"], ["#b", "+V"]]);
    assert(!parseListChans(reply("Access flag(s) +V in #b", "\x022\x02 channel access matches for the nickname \x02alice\x02")).ok);
}

@("services atheme identity: a typed sign-in ends with exactly one of its replies")
unittest {
    enum version_ = "atheme 7.2.12. services.example";
    assert(identityAuthTerminal(version_, "You are now identified for alice."));
    assert(identityAuthTerminal(version_, "Invalid password for alice."));
    assert(identityAuthTerminal(version_, "Syntax: IDENTIFY [nick] <password>"));
    assert(!identityAuthTerminal(version_, "Insufficient parameters for IDENTIFY."));
    assert(!identityAuthTerminal(version_, "Last login from: a@b on Dec 24 10:00:00 2026 +0000."));
}
