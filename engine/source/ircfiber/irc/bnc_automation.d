module ircfiber.irc.bnc_automation;

/// Owning-engine channel automation: stickychan, kickrejoin, keepnick,
/// autocycle, autovoice and autoop.
///
/// The owning connection consumes network rules, never a downstream
/// client's view. Pending effects expire at the socket/config boundary.
mixin template BncChannelAutomation() {
    import ircfiber.bnc_settings : stickyChannelKept, kickRejoinApplies, keepnickResumed,
        autocycleApplies, findAutovoiceRule, findAutoopRule;
    import ircfiber.models.network : ircCaseMapping, IrcCaseMapping;
    private bool enqueueModuleWrite(string line) {
        return enqueuePaced(line, BncCommandOwner.init, "", "", "", true);
    }

    /// Pacing can outlive a JOIN, an account login or even a rule. Recheck
    /// the live roster immediately before writing; never queue a channel key.
    private bool prepareModuleWrite(ref string line, uint netRevision, uint userRevision) {
        import std.string : split;
        const current = netRevision == config.bncModules.revision;
        if (line.startsWith("NOTICE "))
            return current && userRevision == accountModules.revision && isAway
                && effectiveAutoreply(config.bncModules, accountModules).loaded;
        if (line.startsWith("NICK ")) {
            if (current && !bncKeepnickSuppressed && config.bncModules.keepnick.loaded
                    && keepnickResumed(config.bncModules.keepnick) && line[5 .. $] == bncAutoWantedNick()
                    && !identityStillOwned(line[5 .. $])) return true;
            bncKeepnickOutstanding = false;
            return false;
        }
        const fields = line.split(" ");
        const chan = fields[1];
        const key = channelIntentKey(chan);
        const mapping = casemapping();
        const valid = current && (key in bncAutoStickyRefused) is null
            && !config.disabledChannels.canFind!(c => nicksEqualMapped(c, chan, mapping))
            && !config.partedChannels.canFind!(c => nicksEqualMapped(c, chan, mapping));
        if (fields[0] == "JOIN") {
            if (!valid || (bncAutoJoined(chan) && (key in bncAutoCycling) is null)) {
                bncAutoJoinSent.remove(key);
                return false;
            }
            const secret = automaticJoinKey(chan);
            if (secret.length) {
                if (!safeAutomaticJoinKey(chan, secret)) return false;
                line ~= " " ~ secret;
            }
            return true;
        }
        if (fields[0] == "PART") {
            if (valid && (key in bncAutoCycling) !is null && bncAutoAloneWithoutOp(chan)) return true;
            bncAutoCycling.remove(key);
            return false;
        }
        if (!valid || fields[0] != "MODE" || chan !in channelState) return false;
        const op = fields[2] == "+o";
        const nick = fields[3];
        if (!bncAutoWeHold(chan, op) || bncAutoHasStatus(chan, nick, op)) return false;
        foreach (member; channelUsers.get(chan, null)) {
            if (!sameNick(member, nick)) continue;
            const host = member[nickPrefix(member).length .. $];
            if (!op) return config.bncModules.autovoice.loaded
                && findAutovoiceRule(config.bncModules.autovoice, host, chan, bncAutoMapping()) >= 0;
            const account = accounts.get(identityCacheKey(accounts, nick), "");
            return config.bncModules.autoop.loaded && account.length && account != "*"
                && findAutoopRule(config.bncModules.autoop, account, host, chan, bncAutoMapping()) >= 0;
        }
        return false;
    }
    /// Fired rejoin: kickrejoin delay elapsed. `wasSaved` restores intent.
    private struct BncAutoRejoin {
        string chan;
        long dueMs;
        bool wasSaved;
    }

    private enum long BNC_AUTO_TICK_MS = 1_000;       // timer granularity
    private enum long BNC_AUTO_STICKY_SWEEP_MS = 60_000; // ZNC sticky interval
    private enum long BNC_AUTO_KEEPNICK_RETRY_MS = 30_000; // ZNC keepnick cadence
    private enum long BNC_AUTO_KEEPNICK_BLOCK_MS = 3_600_000; // 433/432 backoff
    private enum long BNC_AUTO_CYCLE_FLOOR_MS = 15_000; // ZNC recently-cycled TTL
    private enum long BNC_AUTO_REJOIN_FAIL_MS = 30_000; // queue-full retry
    private enum size_t BNC_AUTO_GRANT_SWEEP_MAX = 8;  // MODE lines per trigger

    private BncAutoRejoin[string] bncAutoRejoins;  // chanKey -> pending rejoin
    private bool[string] bncAutoCycling;           // chanKey -> cycle PART/JOIN in flight
    private bool[string] bncAutoStickyRefused;     // chanKey -> server refused JOIN
    private long[string] bncAutoCycleCooldown;     // chanKey -> not-before ms
    private long[string] bncAutoAloneSince;        // chanKey -> ms sole-occupancy began
    private string[string] bncAutoJoinSent;        // chanKey -> chan, automation JOIN on wire
    private string[string] bncAutoLastRun;         // chanKey -> our last seen prefix run
    private bool bncKeepnickSuppressed;            // manual nick-away from wanted
    private bool bncKeepnickOutstanding;           // reclaim NICK awaiting echo
    private long bncKeepnickBlockedUntilMs;        // 433/432 backoff deadline
    private long bncKeepnickNextTryMs;             // periodic cadence deadline
    private long bncAutoSweepMs;                    // sticky sweep last run
    private long bncAutoTickMs;                     // tick throttle

    /// Clears every pending timer and transient flag. Called on socket reset
    /// (disconnect/reconnect), owner change and handoff restore: stale work
    /// from another socket, owner or generation must never fire.
    private void bncAutomationReset() nothrow {
        bncAutoRejoins = null;
        bncAutoCycling = null;
        bncAutoStickyRefused = null;
        bncAutoCycleCooldown = null;
        bncAutoAloneSince = null;
        bncAutoJoinSent = null;
        bncAutoLastRun = null;
        bncKeepnickSuppressed = false;
        bncKeepnickOutstanding = false;
        bncKeepnickBlockedUntilMs = 0;
        bncKeepnickNextTryMs = 0;
        bncAutoSweepMs = 0;
        bncAutoTickMs = 0;
    }

    /// This connection's negotiated CASEMAPPING as the canonical enum the
    /// shared selectors match with.
    private IrcCaseMapping bncAutoMapping() {
        return ircCaseMapping(casemapping());
    }

    /// Our configured primary nick, truncated like ZNC's GetNick to what the
    /// server accepts. Compared with `sameNick` (server casemapping).
    private string bncAutoWantedNick() {
        auto want = config.nick;
        const maxLen = serverFeatures.maxNickLen > 0 ? serverFeatures.maxNickLen : 30;
        if (want.length > cast(size_t) maxLen) want = want[0 .. maxLen];
        return want;
    }

    /// Whether we currently hold grant power in `chan`: op-level (~&@) when
    /// `needOp`, op-or-halfop (~&@%) for voice.
    private bool bncAutoWeHold(string chan, bool needOp) {
        auto members = chan in channelUsers;
        if (members is null) return false;
        foreach (entry; *members) {
            if (!sameNick(entry, sessionNick)) continue;
            foreach (c; nickPrefix(entry)) {
                if (c == '~' || c == '&' || c == '@') return true;
                if (!needOp && c == '%') return true;
            }
        }
        return false;
    }

    /// True when the roster shows exactly us in `chan` and we hold no
    /// op-level status.
    private bool bncAutoAloneWithoutOp(string chan) {
        auto members = chan in channelUsers;
        if (members is null || members.length != 1) return false;
        if (!sameNick((*members)[0], sessionNick)) return false;
        foreach (c; nickPrefix((*members)[0]))
            if (c == '~' || c == '&' || c == '@') return false;
        return true;
    }

    /// Sends one automation JOIN for a channel we are not in. The key comes
    /// only from the authoritative saved channel keys
    /// (`config.bncChannelKeys`); key material never appears in logs,
    /// responses or snapshots. Returns false when the paced queue refused
    /// the line (caller retries).
    private bool bncAutoSendJoin(string chan) {
        string line = "JOIN " ~ chan;
        if (!enqueueModuleWrite(line)) return false;
        bncAutoJoinSent[channelIntentKey(chan)] = chan;
        return true;
    }

    // ── Config ───────────────────────────────────────────────────────────

    /// Diffs the previous effective modules against the fresh `config` after
    /// `updateConfig`. Unload clears that module's pending work immediately;
    /// fresh voice/op loads sweep channels where we already hold status.
    private void bncAutomationOnConfigChanged(const BncModuleSettings oldMods) {
        const now = unixMsNow();
        const ref newMods = config.bncModules;
        if (oldMods.kickrejoin != newMods.kickrejoin)
            bncAutoRejoins = null;
        if (oldMods.autocycle != newMods.autocycle && !newMods.autocycle.loaded) {
            bncAutoCycleCooldown = null;
            bncAutoAloneSince = null;
            bncAutoCycling = null;
        }
        if (oldMods.keepnick != newMods.keepnick) {
            // Any keepnick change clears the transient lifecycle: fresh load
            // re-arms, unload or Disable stops attempts. The persisted
            // `paused` flag itself gates every attempt separately.
            bncKeepnickOutstanding = false;
            bncKeepnickSuppressed = false;
            bncKeepnickBlockedUntilMs = 0;
            bncKeepnickNextTryMs = 0;
        }
        if (oldMods.stickychan != newMods.stickychan)
            bncAutoStickyRefused = null;
        if ((oldMods.autovoice != newMods.autovoice && newMods.autovoice.loaded)
                || (oldMods.autoop != newMods.autoop && newMods.autoop.loaded))
            bncAutoSweepAllGrants(now);
    }

    // ── Tick ─────────────────────────────────────────────────────────────

    /// Timer pass, called from the event loop next to the ownership tick.
    /// Throttled to one pass per second; every action re-checks liveness so
    /// a config change or disconnect between passes cancels stale work.
    private void bncAutomationTick() {
        if (state != ConnectionState.connected || !transportAlive
                || detachedForHotSwap || isShutdownRequested
                || metaDetachPending || relayRecoveryPending)
            return;
        const now = unixMsNow();
        if (now - bncAutoTickMs < BNC_AUTO_TICK_MS) return;
        bncAutoTickMs = now;
        bncAutoFireDueRejoins(now);
        bncAutoKeepnickTick(now);
        bncAutoStickySweep(now);
        bncAutoCycleTick(now);
    }

    /// Sends rejoins whose delay elapsed and drops ones that no longer apply
    /// (disabled, rejoined by hand, refused, module unloaded).
    private void bncAutoFireDueRejoins(long now) {
        if (!config.bncModules.kickrejoin.loaded || !bncAutoRejoins.length) return;
        string[] due;
        foreach (key, ref r; bncAutoRejoins)
            if (now >= r.dueMs) due ~= key;
        foreach (key; due) {
            auto r = bncAutoRejoins[key];
            bncAutoRejoins.remove(key);
            if (bncAutoJoined(r.chan)) continue;
            if (!bncKickRejoinLive(r.chan)) continue;
            if (r.wasSaved) {
                removeChannelIntent(config.partedChannels, r.chan);
                const mapping = casemapping();
                if (!config.autoJoinChannels.canFind!(c => nicksEqualMapped(c, r.chan, mapping)))
                    config.autoJoinChannels ~= r.chan;
            }
            if (!bncAutoSendJoin(r.chan)) {
                // Queue full: bounded retry, not a spin.
                r.dueMs = now + BNC_AUTO_REJOIN_FAIL_MS;
                bncAutoRejoins[key] = r;
            }
        }
    }

    private bool bncAutoJoined(string chan) {
        return (foldNick(chan) in confirmedMembership) !is null || (chan in channelState) !is null;
    }

    /// Still eligible to (re)join: module loaded and selected, not disabled,
    /// not refused, not already pending on the wire.
    private bool bncKickRejoinLive(string chan) {
        const ref kj = config.bncModules.kickrejoin;
        if (!kj.loaded) return false;
        const key = channelIntentKey(chan);
        if ((key in bncAutoStickyRefused) !is null) return false;
        const mapping = casemapping();
        if (config.disabledChannels.canFind!(c => nicksEqualMapped(c, chan, mapping))) return false;
        return kickRejoinApplies(kj, chan, bncAutoMapping());
    }

    /// Periodic keepnick: reclaim the primary nick when it reads free and no
    /// backoff or suppression holds. Event triggers (QUIT/NICK releases)
    /// attempt immediately; this is the backstop.
    private void bncAutoKeepnickTick(long now) {
        const ref kn = config.bncModules.keepnick;
        if (!kn.loaded || !keepnickResumed(kn)) return;
        if (bncKeepnickSuppressed || bncKeepnickOutstanding) return;
        if (now < bncKeepnickNextTryMs || now < bncKeepnickBlockedUntilMs) return;
        bncKeepnickNextTryMs = now + BNC_AUTO_KEEPNICK_RETRY_MS;
        bncAutoTryKeepnick(now);
    }

    private void bncAutoTryKeepnick(long now) {
        const ref kn = config.bncModules.keepnick;
        if (!kn.loaded || !keepnickResumed(kn)) return;
        if (state != ConnectionState.connected || bncKeepnickSuppressed || bncKeepnickOutstanding) return;
        if (now < bncKeepnickBlockedUntilMs) return;
        const want = bncAutoWantedNick();
        if (!want.length || sameNick(want, sessionNick)) return;
        // Never fight a visible holder: the NICK would just bounce. Someone
        // holding the nick outside our channels is unknowable; the attempt
        // resolves it and a 433 parks us for an hour.
        if (identityStillOwned(want)) return;
        if (enqueueModuleWrite("NICK " ~ want)) bncKeepnickOutstanding = true;
    }

    /// Sticky sweep (ZNC's 60 s StickyChanTimer): rejoin listed channels we
    /// are out of. Explicit PARTs and disables stay out (intent lists still
    /// carry them); refused channels wait for a config change or a manual
    /// join; in-flight joins are never doubled.
    private void bncAutoStickySweep(long now) {
        const ref st = config.bncModules.stickychan;
        if (!st.loaded || st.channels.length == 0) return;
        if (now - bncAutoSweepMs < BNC_AUTO_STICKY_SWEEP_MS) return;
        bncAutoSweepMs = now;
        const mapping = casemapping();
        foreach (string channel; st.channels) {
            if (!channel.length) continue;
            const chan = normalizeChannelName(channel);
            if (!chan.length || bncAutoJoined(chan)) continue;
            const key = channelIntentKey(chan);
            if ((key in bncAutoCycling) !is null) continue;
            if ((key in bncAutoStickyRefused) !is null) continue;
            if ((key in bncAutoJoinSent) !is null) continue;
            if (config.disabledChannels.canFind!(c => nicksEqualMapped(c, chan, mapping))) continue;
            if (config.partedChannels.canFind!(c => nicksEqualMapped(c, chan, mapping))) continue;
            if (joinsAwaitingConfirm.canFind!(c => nicksEqualMapped(c, chan, mapping))) continue;
            bncAutoSendJoin(chan);
        }
    }

    /// Idle-wait autocycle: channels stamped alone past `idleSeconds` cycle
    /// once the cooldown also clears. Re-validates everything at fire time.
    private void bncAutoCycleTick(long now) {
        if (!config.bncModules.autocycle.loaded || !bncAutoAloneSince.length) return;
        const idleMs = cast(long) config.bncModules.autocycle.idleSeconds * 1_000;
        if (idleMs <= 0) return;
        string[] fire;
        foreach (key, since; bncAutoAloneSince)
            if (now - since >= idleMs) fire ~= key;
        foreach (key; fire) {
            bncAutoAloneSince.remove(key);
            // Stamps are keyed by intent key; recover the spelling from the
            // live channel table (channels are few; the tick runs at 1 Hz).
            foreach (live; channelState.byKey)
                if (channelIntentKey(live) == key) { bncAutoMaybeCycle(live, now, true); break; }
        }
    }

    // ── Join / part / kick / quit ─────────────────────────────────────────

    /// Our own JOIN echo (live only): the channel is joined, so every
    /// pending automation for it is done. Never touch intent lists here;
    /// the core handler owns them.
    private void bncAutomationOnSelfJoin(ref IRCRawEvent event, string chan) {
        if (fiberHistorical(event)) return;
        const key = channelIntentKey(chan);
        bncAutoRejoins.remove(key);
        bncAutoCycling.remove(key);
        bncAutoStickyRefused.remove(key);
        bncAutoJoinSent.remove(key);
        bncAutoAloneSince.remove(key);
    }

    /// Another user's live JOIN: voice/op grants when we hold status and a
    /// rule matches. At most one MODE per kind; grants never target us.
    private void bncAutomationOnJoin(ref IRCRawEvent event, string chan) {
        if (fiberHistorical(event)) return;
        bncAutoAloneSince.remove(channelIntentKey(chan));
        if (sameNick(event.nick, sessionNick)) return;
        auto params = event.getParams();
        string account;
        if (params.length >= 3) {
            account = params[1];
            if (account == "*") account = "";
        }
        else {
            account = event.getTag("account");
            if (account.length && account != "*") recordOwnedIdentity(accounts, event.nick, account);
        }
        string host = event.prefix; // full nick!user@host as the server states it
        if (!host.length) host = event.nick;
        if (config.bncModules.autovoice.loaded && bncAutoWeHold(chan, false)) {
            const vidx = findAutovoiceRule(config.bncModules.autovoice, host, chan, bncAutoMapping());
            if (vidx >= 0 && !bncAutoHasStatus(chan, event.nick, false)) {
                enqueueModuleWrite("MODE " ~ chan ~ " +v " ~ event.nick);
            }
        }
        if (config.bncModules.autoop.loaded && bncAutoWeHold(chan, true)) {
            const oidx = findAutoopRule(config.bncModules.autoop, account, host, chan, bncAutoMapping());
            if (oidx >= 0 && !bncAutoHasStatus(chan, event.nick, true)) {
                enqueueModuleWrite("MODE " ~ chan ~ " +o " ~ event.nick);
            }
        }
        // A matching op/voice candidate that we cannot grant (no status)
        // stays silent: no queue, no retry, no log.
    }

    /// Whether `nick` already holds voice (any of ~&@%+) or op (~&@).
    private bool bncAutoHasStatus(string chan, string nick, bool needOp) {
        auto members = chan in channelUsers;
        if (members is null) return false;
        foreach (entry; *members) {
            if (!sameNick(entry, nick)) continue;
            foreach (c; nickPrefix(entry)) {
                if (c == '~' || c == '&' || c == '@') return true;
                if (!needOp && (c == '%' || c == '+')) return true;
            }
        }
        return false;
    }

    /// Self PART echo (live only), after the core handler ran. The cycling
    /// flag marks automation-internal PARTs and undoes the intent mutation;
    /// explicit PARTs cancel pending rejoins; forced PARTs of sticky
    /// channels rejoin immediately.
    private void bncAutomationOnPart(ref IRCRawEvent event, string chan) {
        if (fiberHistorical(event)) return;
        const key = channelIntentKey(chan);
        bncAutoAloneSince.remove(key);
        if (sameNick(event.nick, sessionNick)) {
            if ((key in bncAutoCycling) !is null) {
                // Cycle PART: restore the saved intent the core handler
                // just recorded as parted so the queued JOIN lands clean.
                if (event.channelIntentSaved) {
                    removeChannelIntent(config.partedChannels, chan);
                    const mapping = casemapping();
                    if (!config.autoJoinChannels.canFind!(c => nicksEqualMapped(c, chan, mapping)))
                        config.autoJoinChannels ~= chan;
                }
                return;
            }
            if (event.channelIntentExplicit) {
                // Explicit PART (typed, BNC-client or script): user intent
                // wins over every pending rejoin.
                bncAutoRejoins.remove(key);
                bncAutoJoinSent.remove(key);
                return;
            }
            // Forced removal (SAPART and friends). Only a listed sticky
            // channel rejoins; anything else stays parted. The sticky list
            // is independent of the saved auto-join set, so selection keys
            // off the list, not off saved intent. Disabled channels and
            // refused channels never rejoin.
            const ref st = config.bncModules.stickychan;
            const mapping = casemapping();
            if (st.loaded && stickyChannelKept(st, chan, bncAutoMapping())
                    && (key in bncAutoStickyRefused) is null
                    && !config.disabledChannels.canFind!(c => nicksEqualMapped(c, chan, mapping))) {
                removeChannelIntent(config.partedChannels, chan);
                if (event.channelIntentSaved
                        && !config.autoJoinChannels.canFind!(c => nicksEqualMapped(c, chan, mapping)))
                    config.autoJoinChannels ~= chan;
                bncAutoSendJoin(chan);
            }
        } else {
            bncAutoNoteMembershipChange(chan);
            bncAutoMaybeCycle(chan, unixMsNow(), false);
        }
    }

    /// KICK (live only), after the core handler ran. Our own kick schedules
    /// a delayed rejoin when selected; another member's removal may leave us
    /// alone and arm the cycle.
    private void bncAutomationOnKick(ref IRCRawEvent event, string chan, string targetNick) {
        if (fiberHistorical(event)) return;
        const key = channelIntentKey(chan);
        if (sameNick(targetNick, sessionNick)) {
            bncAutoAloneSince.remove(key);
            bncAutoCycling.remove(key);
            const ref kj = config.bncModules.kickrejoin;
            if (kj.loaded && !event.channelIntentDisabled
                    && kickRejoinApplies(kj, chan, bncAutoMapping())) {
                BncAutoRejoin r;
                r.chan = chan;
                r.dueMs = unixMsNow() + cast(long) kj.delaySeconds * 1_000;
                r.wasSaved = event.channelIntentSaved;
                bncAutoRejoins[key] = r;
            }
        } else {
            // Our own kick of the last member is deliberate: never cycle it.
            if (sameNick(event.nick, sessionNick)) return;
            bncAutoNoteMembershipChange(chan);
            bncAutoMaybeCycle(chan, unixMsNow(), false);
        }
    }

    /// QUIT (live only), before the hold-return: published channels are
    /// evaluated for the cycle, and a released wanted nick is reclaimed.
    /// Flap-held quits resolve on settle without triggering; the next real
    /// membership event covers the channel.
    private void bncAutomationOnQuit(ref IRCRawEvent event, const string[] quitChannels, bool selfQuit) {
        if (selfQuit || fiberHistorical(event)) return;
        bncAutoTryKeepnickOnRelease(event.nick);
        const now = unixMsNow();
        foreach (chan; quitChannels) {
            bncAutoNoteMembershipChange(chan);
            bncAutoMaybeCycle(chan, now, false);
        }
    }

    /// Records single-occupancy start (or clears it) after a membership
    /// change. Only tracks channels that are currently eligible; the tick
    /// re-validates at fire time.
    private void bncAutoNoteMembershipChange(string chan) {
        const key = channelIntentKey(chan);
        if (bncAutoAloneWithoutOp(chan)) {
            if ((key in bncAutoAloneSince) is null)
                bncAutoAloneSince[key] = unixMsNow();
        } else {
            bncAutoAloneSince.remove(key);
        }
    }

    /// Event-driven cycle attempt. With `idleSeconds == 0` the cycle sends
    /// immediately; otherwise the channel is only stamped (see
    /// `bncAutoNoteMembershipChange`) and the tick fires it after the wait.
    /// `fromTick` skips re-stamping and goes straight to the guards.
    private void bncAutoMaybeCycle(string chan, long now, bool fromTick) {
        const ref ac = config.bncModules.autocycle;
        if (!ac.loaded) return;
        const key = channelIntentKey(chan);
        if ((chan in channelState) is null) return;
        if ((key in bncAutoCycling) !is null) return;
        if ((key in bncAutoStickyRefused) !is null) return;
        if (!autocycleApplies(ac, chan, bncAutoMapping())) return;
        if (!bncAutoAloneWithoutOp(chan)) { bncAutoAloneSince.remove(key); return; }
        const idleMs = cast(long) ac.idleSeconds * 1_000;
        if (!fromTick && idleMs > 0) {
            if ((key in bncAutoAloneSince) is null) bncAutoAloneSince[key] = now;
            return;
        }
        if (auto cool = key in bncAutoCycleCooldown)
            if (now < *cool) return;
        bncAutoCycleCooldown[key] = now + (idleMs > BNC_AUTO_CYCLE_FLOOR_MS ? idleMs : BNC_AUTO_CYCLE_FLOOR_MS);
        bncAutoAloneSince.remove(key);
        bncAutoCycling[key] = true;
        if (!enqueueModuleWrite("PART " ~ chan)) {
            bncAutoCycling.remove(key);
            return;
        }
        if (!bncAutoSendJoin(chan)) {
            // JOIN refused by a full queue: the PART already left, so drop
            // the cycling flag and let the sticky sweep or a later event
            // bring us back instead of stranding the flag.
            bncAutoCycling.remove(key);
        }
        logJsonMap("info", "connection", "Autocycle",
            ["network": config.name, "channel": chan, "event": "bnc_autocycle"]);
    }

    // ── Nick ─────────────────────────────────────────────────────────────

    /// NICK (live only), before the core handler mutates the roster. A
    /// user-initiated rename away from the primary nick suppresses keepnick
    /// (manual nick changes win); a rename onto it clears suppression; any
    /// other member vacating the wanted nick triggers a reclaim.
    private void bncAutomationOnNick(ref IRCRawEvent event) {
        if (fiberHistorical(event)) return;
        auto params = event.getParams();
        if (!params.length) return;
        const newNick = params[$ - 1];
        if (!newNick.length) return;
        const want = bncAutoWantedNick();
        if (!want.length) return;
        const optimisticOld = optimisticNickOld;
        const bool userInitiated = optimisticOld.length > 0 && sameNick(event.nick, optimisticOld);
        if (sameNick(event.nick, sessionNick) || (optimisticOld.length && sameNick(event.nick, optimisticOld))) {
            // Our own rename.
            if (sameNick(newNick, want)) {
                bncKeepnickSuppressed = false;
                bncKeepnickOutstanding = false;
            } else if (userInitiated) {
                // Typed /nick away from the primary: opt out until a fresh
                // load, reconnect or return to the primary nick.
                bncKeepnickSuppressed = true;
                bncKeepnickOutstanding = false;
            }
            return;
        }
        // Another member's rename: they may have vacated the wanted nick.
        if (sameNick(event.nick, want) && !sameNick(newNick, want))
            bncAutoTryKeepnickOnRelease(event.nick);
    }

    /// A nick we want was released (QUIT/NICK of its holder): try to take it
    /// now instead of waiting for the periodic tick.
    private void bncAutoTryKeepnickOnRelease(string releasedNick) {
        const ref kn = config.bncModules.keepnick;
        if (!kn.loaded || !keepnickResumed(kn)) return;
        const want = bncAutoWantedNick();
        if (!want.length || sameNick(want, sessionNick)) return;
        if (!sameNick(releasedNick, want)) return;
        bncAutoTryKeepnick(unixMsNow());
    }

    /// 433/432 against our reclaim: park attempts for an hour. Only the
    /// wanted nick counts (a user's own rejected /nick must not park us).
    private void bncAutomationOnNickRejected(ref IRCRawEvent event) {
        if (!bncKeepnickOutstanding) return;
        if (fiberHistorical(event)) return;
        const want = bncAutoWantedNick();
        if (!want.length) return;
        foreach (p; event.getParams())
            if (sameNick(p, want)) {
                bncKeepnickOutstanding = false;
                bncKeepnickBlockedUntilMs = unixMsNow() + BNC_AUTO_KEEPNICK_BLOCK_MS;
                return;
            }
    }

    // ── Mode / numerics ──────────────────────────────────────────────────

    /// Channel MODE (live only), after the roster update. Sweeps voice/op
    /// grants only when our own status run changed and now holds power;
    /// the sweep itself only touches matching members that lack the status.
    private void bncAutomationOnMode(ref IRCRawEvent event, const string[] mp) {
        if (fiberHistorical(event)) return;
        if (mp.length < 2) return;
        const chan = normalizeChannelName(mp[0]);
        if ((chan in channelState) is null) return;
        const prefix = isupportMap.get("PREFIX", "(ov)@+");
        const letters = prefixModeLetters(prefix);
        bool touchesStatus;
        foreach (char ch; mp[1]) {
            if (ch == '+' || ch == '-') continue;
            foreach (lc; letters)
                if (lc == ch) { touchesStatus = true; break; }
            if (touchesStatus) break;
        }
        if (!touchesStatus) return;
        // Our current run decides, not the delta: an op we already held
        // plus a coincidental +v elsewhere must not re-sweep.
        string run;
        if (auto members = chan in channelUsers)
            foreach (entry; *members)
                if (sameNick(entry, sessionNick)) run ~= nickPrefix(entry);
        const key = channelIntentKey(chan);
        const before = bncAutoLastRun.get(key, null);
        bncAutoLastRun[key] = run;
        if (before !is null && before == run) return;
        bool op;
        foreach (c; run)
            if (c == '~' || c == '&' || c == '@') { op = true; break; }
        if (!op) return;
        bncAutoSweepGrants(chan);
    }

    /// Sweep every roster member against the voice/op rules. Runs when we
    /// gain status, on fresh module load and on rule edits. Bounded: at most
    /// BNC_AUTO_GRANT_SWEEP_MAX MODE lines per kind per sweep.
    private void bncAutoSweepGrants(string chan) {
        if ((chan in channelState) is null) return;
        auto members = chan in channelUsers;
        if (members is null) return;
        const voiceOn = config.bncModules.autovoice.loaded && bncAutoWeHold(chan, false);
        const opOn = config.bncModules.autoop.loaded && bncAutoWeHold(chan, true);
        if (!voiceOn && !opOn) return;
        size_t voiceSent, opSent;
        foreach (entry; *members) {
            if (voiceSent >= BNC_AUTO_GRANT_SWEEP_MAX && opSent >= BNC_AUTO_GRANT_SWEEP_MAX) break;
            import std.string : indexOf;
            string bare = entry;
            // Strip the prefix run, then any !user@host suffix.
            size_t i;
            while (i < bare.length && (bare[i] == '*' || bare[i] == '!' || bare[i] == '~'
                    || bare[i] == '&' || bare[i] == '@' || bare[i] == '%' || bare[i] == '+')) i++;
            bare = bare[i .. $];
            const bang = bare.indexOf('!');
            string nickOnly = bang > 0 ? bare[0 .. bang] : bare;
            if (!nickOnly.length || sameNick(nickOnly, sessionNick)) continue;
            string host = bare.indexOf('!') >= 0 ? bare : nickOnly;
            string account;
            if (auto known = identityCacheKey(accounts, nickOnly) in accounts)
                if (*known != "*") account = *known;
            if (voiceOn && voiceSent < BNC_AUTO_GRANT_SWEEP_MAX
                    && !bncAutoHasStatus(chan, nickOnly, false)
                    && findAutovoiceRule(config.bncModules.autovoice, host, chan, bncAutoMapping()) >= 0) {
                if (enqueueModuleWrite("MODE " ~ chan ~ " +v " ~ nickOnly)) voiceSent++;
            }
            if (opOn && opSent < BNC_AUTO_GRANT_SWEEP_MAX
                    && !bncAutoHasStatus(chan, nickOnly, true)
                    && findAutoopRule(config.bncModules.autoop, account, host, chan, bncAutoMapping()) >= 0) {
                if (enqueueModuleWrite("MODE " ~ chan ~ " +o " ~ nickOnly)) opSent++;
            }
        }
    }

    /// Sweep all joined channels (fresh load / rule edit).
    private void bncAutoSweepAllGrants(long now) {
        cast(void) now;
        foreach (chan; channelState.byKey) {
            const key = channelIntentKey(chan);
            bncAutoLastRun.remove(key); // force the sweep regardless of run cache
            bncAutoSweepGrants(chan);
        }
    }

    /// Join refusal numerics (live only): 403/437/470/471/473/474/475/476/
    /// 477/484/489 plus 479 (illegal name: the sticky unstick equivalent).
    /// Cancels pending rejoins, drops in-flight automation JOINs and marks
    /// the channel refused so neither the rejoin timer nor the sticky sweep
    /// loops against the ban. Cleared on config change or a manual join.
    private void bncAutomationOnJoinRefused(ref IRCRawEvent event, const string[] ps) {
        if (fiberHistorical(event)) return;
        if (ps.length < 2) return;
        const chan = normalizeChannelName(ps[1]);
        if (!chan.length) return;
        const key = channelIntentKey(chan);
        bncAutoRejoins.remove(key);
        bncAutoCycling.remove(key);
        bncAutoJoinSent.remove(key);
        bncAutoAloneSince.remove(key);
        bncAutoStickyRefused[key] = true;
    }

    /// Join throttle numerics (405/500, live only): an automation JOIN that
    /// hit the throttle is converted back into a delayed rejoin when the
    /// channel is still kickrejoin-eligible, so the attempt is not lost.
    /// Anything else (sticky sweep, cycle) retries through its own cadence.
    private void bncAutomationOnJoinThrottled(ref IRCRawEvent event, const string[] ps) {
        if (fiberHistorical(event)) return;
        if (ps.length < 2) return;
        const target = correlatedJoinTarget(ps[1]);
        if (!target.length) return;
        const key = channelIntentKey(target);
        if ((key in bncAutoJoinSent) is null) return;
        bncAutoJoinSent.remove(key);
        bncAutoCycling.remove(key);
        const ref kj = config.bncModules.kickrejoin;
        if (kj.loaded && bncKickRejoinLive(target) && (key in bncAutoRejoins) is null) {
            BncAutoRejoin r;
            r.chan = normalizeChannelName(target);
            r.dueMs = unixMsNow() + 60_000;
            r.wasSaved = true;
            bncAutoRejoins[key] = r;
        }
    }
}
