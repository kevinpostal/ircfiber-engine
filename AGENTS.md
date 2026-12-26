# IRC Fiber — Engine notes

Working notes for the connection engine. Notes for the web app and for deployment live with those projects.

## Engine IRC connections go through the holder

The engine's transport is always a vibe `TCPConnection` relay stream to
the connection holder (`ircfiber.holder_client`); TLS, SOCKS5 and
Happy Eyeballs live in `engine/holder/source/holder/dial.d`. Egress
policy (Mullvad slots, pins, bans) stays in `connection.d`
(`happyEyeballsConnect`), which issues one holder `DIAL` per candidate
egress. When the engine restarts, the sessions stay open in the holder and
the new engine re-attaches — see "Engine Lifecycle" below. Holder down ⇒
connect attempts retry every 5 s (`holder_unavailable_retry`), never a
direct dial.

## Test configurations

Run one with `dub run --root=engine --config=<name> --compiler=ldc2`:

- `parser-test`           — IRC line parser
- `consumer-test`         — reconnect-dedup helpers
- `connection-registration-test`   — **NEW**: ConnectionServer.registrationUnavailableFor JSON contract for the admin registration-stuck surface
- `observability-test`    — OTel metrics pipeline

For end-to-end tests that require a live IRC server, use the scripts in
`scripts/e2e/`.

## Connection registration timeout (RFC 2812)

`source/ircfiber/irc/connection.d` enforces a hard
`REGISTRATION_OVERALL_TIMEOUT_SECS = 30` on the CAP + NICK + USER + SASL
handshake. RFC 2812 §2.3 explicitly states: *"client should expect a
reply as specified but it is not advised to wait forever for the
reply"*. Before this, a black-holed server (open TCP, never sends 001)
would wedge the network's join state forever and operators would see
`Joining #channel…` with no clue why.

When the timeout fires, the engine:
1. Sets `client.registrationTimeoutSince` to unix-ms
2. Throws to let the connection loop's exponential backoff schedule a
   retry
3. Emits a `ircfiber.registration.timeout` counter (tagged by
   network / host)
4. Surfaces the network in
   `ConnectionServer.registrationUnavailableFor`, surfaced via
   `GET /api/admin/servers` so the admin SPA can show "this network
   is stuck in registration" with a real reason

Run `python3 scripts/e2e/registration_timeout.py` to verify end-to-end:
the test stands up a local Python TCP listener that accepts but never
sends 001, configures a network pointing at it, and asserts the
engine's `registrationUnavailableFor` array contains the network
within 75s.

# IRC Fiber — Engine Lifecycle (Hot Swap via Connection Holder)

> **Since 2026-09-09 every engine deploy is a hot swap.** The
> `irc-fiber-holder` process (`engine/holder/`, dub subpackage
> `irc-fiber:holder`, container `ircfiber-holder-<id>` / k8s
> `ircfiber-holder-*`) owns every IRC TCP/SOCKS5/TLS socket and relays
> plaintext IRC to the engine over `IRCFIBER_HOLDER_ADDR`
> (`unix:///run/ircfiber/holder.sock` on docker, `tcp://…:7690` + token on
> k8s). The engine never opens IRC sockets itself (`HolderClient.dial`,
> holder IPC protocol v1 in `source/ircfiber/engine/holder_client.d`).
>
> - **SIGTERM** (docker stop / recreate, k8s Recreate) = hot swap: the
>   engine publishes each session's `SessionSnapshot` as holder META,
>   closes its relay streams and exits; the registry keeps it healthy for
>   `HOTSWAP_GRACE_MS` (180 s, `hotswapAt`). The next engine attaches
>   (`ConnectionManager.attachNetwork` → `PersistentIRCClient.attachHeld`)
>   — same signon time, no QUIT, no `Connecting…` card.
> - **SIGINT** (`make engine-decommission`, `kill -INT`) = decommission:
>   QUIT every network, unregister, publish `irc:shutdown`.
> - Engine crashes survive too: the holder auto-answers `PING`, buffers
>   inbound lines (≤ 4 MiB, ≤ 600 s) and the returning engine re-syncs
>   member lists with `NAMES`.
> - Redeploying the **holder** reconnects every network (`make ship-holder`
>   prints that banner) — do it rarely.

The former `SCM_RIGHTS`/exec-reload handoff (`handoff.d`,
`reload_orchestrator.d`, `exec_reload.d`, `adopted_socket.d`,
`IRCFIBER_RELOAD_FROM_PID`, `/tmp/ircfiber-handoff-*.sock`) is deleted.
A direct-dial fallback in the engine must never be added back: two
processes dialing the same server double-socket it. Proof of the swap:
`scripts/e2e/hot_swap.sh` (`PASS graceful` / `PASS crash`).

# IRC Fiber — DM Persistence Invariant (2026-08-08)

**Bug:** Outgoing DM with `echo-message` cap was stored under your own
nick, not the recipient, so refresh lost it. Root cause:
`engine/source/ircfiber/irc/parser.d:208` did
`event.channel = nick` for all non-channel `PRIVMSG` (correct for
incoming, wrong for your own echo `:you!... PRIVMSG target :text` where
`nick==sessionNick`). `bufferManager.appendIRCEvent` then wrote
`scrollback:<srv>:<net>:#you` instead of `:#target`, and
`GET /api/channels/:net/:target/messages` returned empty.

**Invariant (must never regress):**
- For `PRIVMSG`/`NOTICE` where `params[0]` is not `#[&+!`, the buffer
  is the *counterparty*: `incoming → nick`, `outgoing echo (nick==sessionNick) → params[0]`.
- `connection.d:processLine` rewrites `event.channel` for `nick==sessionNick`
  before `queryBuffers` and `bufferManager` see it (see fix 2026-08-08).
- `queryBuffers` must track both directions (not `channel.length==0`).
- `parser.d` must not be the sole authority for DM channel — the
  session-aware fix in `connection.d` is authoritative.

**Test:** `e2e/chat-history-persist.spec.js` — sends DM to `Zodiac` on
`IRC Fiber`, asserts ` [role="log"]` contains it, reloads, asserts again.
Also covers channel `#ircfiber`. This is the regression gate.

# IRC Fiber — Engine Janitor

The `EngineJanitor` (in `source/ircfiber/irc/engine_janitor.d`) prevents orphan-engine garbage from accumulating in Redis after a crash. Without it, dead engines leave `irc:state:<id>:*`, `scrollback:<id>:*`, and `dedup:<id>:*` keys forever — the gateway keeps routing to a dead server while the frontend renders a frozen ghost of the channel.

## How it works

Three layers run automatically in **every** gateway and engine process:

1. **TTL auto-expiry** — every per-engine state key gets `EXPIRE 600s`. The engine heartbeat bumps TTL every 10 s. A dead engine's state self-evicts within 10 min, even if no janitor ever runs.
2. **Distributed janitor** — every process tries to acquire `irc:janitor:lock` via `SET NX EX 30`. Holder runs the reap; losers yield. Lua scripts make the reap atomic against late heartbeats.
3. **Bootstrap purge** — on engine boot (skipping handoff), `purgeLocalServerNamespace(serverId)` SCANs+UNLINKs `*:<serverId>:*` so reusing a `serverId` after a crash doesn't carry garbage across epochs.
