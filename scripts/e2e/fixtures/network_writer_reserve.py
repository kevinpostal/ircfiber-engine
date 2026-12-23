#!/usr/bin/env python3
"""Local-only regression for the gateway -> engine -> holder pause/resume path.

Run with already built gateway, engine and holder binaries, and a mongod binary.
All services, sockets, credentials and writer records belong to this invocation.
The upstream mock reports observations from accepted sockets, not app snapshots.
Use --capacity 512 16 for the provisioning and explicit reserve boundary checks.
Without it, run the original Support #20 pause/resume scenario at 256 writers.
"""

import argparse
import contextlib
import copy
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from fixture_http import LoopbackFixtureCookies
from routed_fixture import IRC, TCP, lock, serve, state

WRITERS = "irc:holder:maintenance:writers"
HB_PREFIX = "irc:holder:maintenance:writers:hb:"
HB_TTL = "3600"
EXCLUSION = "irc:holder:maintenance:write-exclusion"
ASSIGNMENTS = "irc:assignments"
HISTORICAL_COUNT = 256
HOST = "127.0.0.1"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def port():
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        return listener.getsockname()[1]


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait(label, predicate, processes, seconds=55):
    deadline = time.monotonic() + seconds
    last_error = None
    while time.monotonic() < deadline:
        for name, process in processes.items():
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited {process.returncode} while waiting for {label}")
        try:
            if result := predicate():
                return result
        except (OSError, subprocess.CalledProcessError, KeyError, ValueError) as error:
            last_error = error
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {label}: {last_error}")


def upstream(server):
    with lock:
        return copy.deepcopy([row for row in state["accepts"] if row["port"] == server.server_address[1]])


def paused(case, expected):
    return case.get("disabled", False) == expected and case.get("connected", False) != expected


def run(args, case_dir, stack):
    processes = {}
    password = secrets.token_urlsafe(24)
    gateway_port, redis_port, mongo_port, engine_port = [port() for _ in range(4)]
    assert len({gateway_port, redis_port, mongo_port, engine_port}) == 4
    mongo_path = case_dir / "mongo"
    mongo_path.mkdir(mode=0o700)
    (case_dir / "archive").mkdir(mode=0o700)
    ipc_path = case_dir / "holder.sock"
    assert len(os.fsencode(ipc_path)) < 100, "use a shorter scratch directory for the Unix socket"
    servers = [stack.enter_context(TCP((HOST, 0), IRC)) for _ in range(3 if args.capacity else 2)]
    target_irc, sibling_irc = servers[:2]
    default_irc = servers[-1]
    for server in servers:
        assert server.server_address[1] != 16669, "reserved TLS port in mock upstream"
        serve(server)
        stack.callback(server.shutdown)

    env = {
        "PATH": os.defpath,
        "HOME": str(case_dir),
        "TMPDIR": str(case_dir),
        "IRCFIBER_LOG_LEVEL": "info",
        "IRCFIBER_BUGSINK_ENABLED": "0",
        "IRCFIBER_OTEL_ENABLED": "0",
        "IRCFIBER_SUPPORT_BOT_ENABLED": "0",
        "IRCFIBER_VOICE_ENABLED": "0",
        "IRCFIBER_HTTP_PORT": str(gateway_port),
        "IRCFIBER_HTTP_BIND_ADDRESS": HOST,
        "IRCFIBER_SERVER_ID": "writer-reserve-fixture",
        "IRCFIBER_BIND_ADDRESS": HOST,
        "IRCFIBER_ADMIN_PORT": str(engine_port),
        "IRCFIBER_HOLDER_ADDR": f"unix://{ipc_path}",
        "IRCFIBER_HOLDER_TOKEN": secrets.token_urlsafe(24),
        "IRCFIBER_RUNTIME_MEMORY_PATH": str(case_dir / "runtime.json"),
        "IRCFIBER_ARCHIVE_DIR": str(case_dir / "archive"),
        "IRCFIBER_REDIS_URL": f"redis://{HOST}:{redis_port}/0",
        "IRCFIBER_MONGO_URL": f"mongodb://{HOST}:{mongo_port}/ircfiber_writer_reserve_fixture",
        "IRCFIBER_DIAL_PRIVATE_HOSTS": f"{HOST},localhost" if args.capacity else HOST,
        "IRCFIBER_DEFAULT_NETWORK_HOST": "localhost",
        "IRCFIBER_DEFAULT_NETWORK_PORT": str(default_irc.server_address[1]),
        "IRCFIBER_DEFAULT_NETWORK_TLS": "disabled",
        "IRCFIBER_ADMIN_PASSWORD": password,
    }

    def start(name, binary, *options):
        with (case_dir / f"{name}.log").open("xb") as log:
            process = subprocess.Popen([binary, *options], cwd=case_dir, env=env,
                                       stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop_process, process)
        processes[name] = process
        return process

    def redis(*options):
        return subprocess.check_output([args.redis_cli, "--raw", "-h", HOST, "-p", str(redis_port), *options],
                                       cwd=case_dir, env=env, text=True, timeout=5,
                                       stderr=subprocess.DEVNULL).strip()

    def holder(action):
        return json.loads(subprocess.check_output([args.holder, action], cwd=case_dir, env=env,
                                                  timeout=6, stderr=subprocess.DEVNULL))

    redis_process = start("redis", args.redis_server, "--bind", HOST, "--port", str(redis_port),
                          "--save", "", "--appendonly", "no")
    wait("owned Redis", lambda: f"process_id:{redis_process.pid}" in redis("INFO", "server").splitlines(), processes)
    assert redis("DBSIZE") == "0", "fixture Redis must be empty"
    policy = {"schema": 1, "revision": 0, "global": {"order": ["direct"], "blockedRoutes": []}, "hosts": []}
    assert redis("SET", "irc:config:egressRoutingPolicy", json.dumps(policy), "NX") == "OK"
    assert redis("SET", "irc:config:routingSchemaVersion", "1", "NX") == "OK"
    assert redis("SET", "irc:config:fiberEnabled", "0", "NX") == "OK"
    start("mongo", args.mongod, "--bind_ip", HOST, "--port", str(mongo_port), "--dbpath", str(mongo_path),
          "--nounixsocket", "--setParameter", "diagnosticDataCollectionEnabled=false")
    start("holder", args.holder)
    wait("holder status", lambda: holder("--status"), processes)
    engine_process = start("engine", args.predecessor_engine or args.engine)
    start("gateway", args.gateway)

    base = f"http://{HOST}:{gateway_port}"
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                       urllib.request.HTTPCookieProcessor(LoopbackFixtureCookies(base)))

    def request(method, path, body=None, status=200, form=False):
        assert path.startswith("/") and not path.startswith("//")
        content_type = "application/x-www-form-urlencoded" if form else "application/json"
        data = None if body is None else (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
        req = urllib.request.Request(base + path, data=data, method=method,
                                     headers={"Content-Type": content_type, "Origin": base})
        try:
            with http.open(req, timeout=8) as response:
                actual, payload = response.status, response.read()
        except urllib.error.HTTPError as error:
            actual, payload = error.code, error.read()
        if status is not None:
            assert actual in ((status,) if isinstance(status, int) else status), (method, path, actual, payload[:700])
        if form or status is None:
            return actual
        result = json.loads(payload) if payload else {}
        return result.get("data", result) if isinstance(result, dict) else result

    wait("gateway over loopback", lambda: request("GET", "/admin/login", status=None) == 200, processes)
    request("POST", "/admin/login", {"username": "admin", "password": password}, status=(302, 303), form=True)
    admin = request("GET", "/api/admin/me")
    assert admin["isAdmin"]
    wait("engine Redis heartbeat with routing capability", lambda: redis(
        "HGET", "irc:server:writer-reserve-fixture", "routingPolicyVersion") == "1", processes)

    def create(server, nick):
        return request("POST", "/api/networks", {
            "name": nick, "host": HOST, "port": server.server_address[1], "tls": "disabled",
            "nick": nick, "realName": "Writer reserve fixture", "autoJoinChannels": ["#fixture"],
            "routing": {"order": ["direct"], "preferredExit": ""},
        }, status=(200, 201, 202))["id"]

    def networks(*, fresh=False):
        if fresh:
            # Evict only this loopback invocation's owner-list cache so the
            # gateway reads the actual Mongo rows for persistence checks.
            redis("DEL", f"irc:user-networks:{admin['id']}")
        rows = request("GET", "/api/networks")
        by_id = {row["id"]: row for row in rows}
        assert len(by_id) == len(rows), "duplicate network ID in owner list"
        return by_id

    def held(ident):
        return next(((row["id"], row["connectedAtMs"]) for row in holder("--list")["connections"]
                     if row.get("tag", {}).get("networkId") == ident and row["state"] == "open"), None)

    def registered(server):
        return next((row for row in upstream(server) if row["registered"] and row["open"] and row["pongs"]), None)

    target = create(target_irc, "pausefixture")
    sibling = create(sibling_irc, "siblingfixture")
    wait("both physical IRC registrations and PONGs", lambda: registered(target_irc) and registered(sibling_irc), processes)
    wait("both connected API rows", lambda: all(networks()[ident]["connected"] for ident in (target, sibling)), processes)
    original = networks()
    target_held, sibling_held = held(target), held(sibling)
    target_socket, sibling_socket = registered(target_irc), registered(sibling_irc)
    assert target_held and sibling_held and target_socket and sibling_socket
    target_attempts, sibling_attempts = len(upstream(target_irc)), len(upstream(sibling_irc))
    settings = ("host", "port", "tls", "name", "nick", "realName", "autoJoinChannels", "routing")
    print("PASS: both independent real holder sessions registered and responding to upstream PINGs", flush=True)

    retained = set()

    def seed_writers(count):
        additional = {f"fixture-historical-writer-{number:03d}" for number in range(count)} - retained
        assert redis("SADD", WRITERS, *sorted(additional)) == str(len(additional))
        # Seeded writers must look live: the saturated gate reaps members
        # with no heartbeat key (orphaned by a past restart/crash).
        for token in sorted(additional):
            assert redis("SET", HB_PREFIX + token, "1", "EX", HB_TTL) == "OK"
        retained.update(additional)
        return additional

    def writer_acknowledged():
        roster = set(redis("SMEMBERS", WRITERS).splitlines())
        assert retained <= roster, "historical evidence was removed"
        assert redis("TTL", WRITERS) == "-1", "writer history acquired TTL"
        return roster == retained

    def preserved():
        rows = networks()
        for ident in (target, sibling):
            assert all(rows[ident][field] == original[ident][field] for field in settings), ident
        assert writer_acknowledged(), "an unresolved fixture writer is still present"
        assert held(sibling) == sibling_held, "sibling holder identity changed"
        row = registered(sibling_irc)
        assert row and row["id"] == sibling_socket["id"] and len(upstream(sibling_irc)) == sibling_attempts
        assert paused(networks()[sibling], False)

    wait("initial provisioning writers to acknowledge", lambda: redis("SCARD", WRITERS) == "0", processes)
    seed_writers(HISTORICAL_COUNT)
    if args.predecessor_engine:
        assert holder("--status")["attached"] == 2
        engine_process.terminate()
        assert engine_process.wait(timeout=25) == 0, "predecessor must detach through graceful SIGTERM"
        del processes["engine"]
        wait("both original sockets detached from predecessor", lambda: holder("--status")["detached"] == 2,
             processes)
        assert held(target) == target_held and held(sibling) == sibling_held
        assert registered(target_irc)["id"] == target_socket["id"]
        initial_pongs = tuple(registered(s)["pongs"] for s in (target_irc, sibling_irc))
        start("engine-successor", args.engine)
        wait("original sockets reattached and both still answering upstream", lambda: holder("--status")["attached"] == 2
             and all(registered(s) and registered(s)["pongs"] > n
                     for s, n in zip((target_irc, sibling_irc), initial_pongs)), processes)
        assert held(target) == target_held and held(sibling) == sibling_held
        assert registered(target_irc)["id"] == target_socket["id"] and len(upstream(target_irc)) == target_attempts
        preserved()
        print("PASS: SIGTERM engine handoff retained both physical socket identities and the full writer ledger", flush=True)
    admin_pause = f"/api/admin/servers/host/{HOST}/disconnect/{target}"
    if args.capacity:
        path = "/api/networks/default-fiber"
        assert writer_acknowledged() and not upstream(default_irc)
        assert redis("SET", "irc:config:fiberEnabled", "1") == "OK"
        assert redis("EXISTS", EXCLUSION) == "0"
        assert set(networks(fresh=True)) == {target, sibling}

        extra = seed_writers(args.capacity[0])
        assignment_rows = redis("HGETALL", ASSIGNMENTS).splitlines()
        assignments = dict(zip(assignment_rows[::2], assignment_rows[1::2], strict=True))
        assert set(assignments) == {target, sibling}
        assert request("POST", path, status=503)["code"] == "network_write_unavailable"
        assert set(networks(fresh=True)) == {target, sibling} and not upstream(default_irc)
        assert held(target) == target_held and held(sibling) == sibling_held
        after = redis("HGETALL", ASSIGNMENTS).splitlines()
        assert dict(zip(after[::2], after[1::2], strict=True)) == assignments
        assert writer_acknowledged()
        # Only undo this fixture's extra pressure, not the 256 incident records.
        assert redis("SREM", WRITERS, *sorted(extra)) == str(len(extra))
        assert redis("DEL", *[HB_PREFIX + token for token in sorted(extra)]) == str(len(extra))
        retained.difference_update(extra)
        assert len(retained) == HISTORICAL_COUNT and writer_acknowledged()
        print(f"PASS: a fresh default POST at {args.capacity[0]} was refused before creating a row or IRC socket", flush=True)

        reply = request("POST", path)
        default_id = reply["id"]
        assert default_id not in original and reply["host"] == "localhost", reply
        wait("new default network registered and returning PONG on a held socket",
             lambda: held(default_id) and registered(default_irc)
             and networks()[default_id]["connected"], processes)
        default_held, default_socket = held(default_id), registered(default_irc)
        assert default_socket["nick"] == reply["nick"]
        assert holder("--status")["attached"] == 3
        new_row = networks(fresh=True)[default_id]

        def preserved_default():
            rows = networks(fresh=True)
            assert set(rows) == {target, sibling, default_id}, "network rows changed unexpectedly"
            assert all(rows[default_id][field] == new_row[field] for field in settings)
            assert held(default_id) == default_held, "default holder socket changed"
            row = registered(default_irc)
            assert row and row["id"] == default_socket["id"] and len(upstream(default_irc)) == 1
            assert paused(rows[default_id], False)

        def preserved_target():
            assert held(target) == target_held and paused(networks()[target], False)
            row = registered(target_irc)
            assert row and row["id"] == target_socket["id"] and len(upstream(target_irc)) == target_attempts

        wait("default provisioning writers acknowledged", writer_acknowledged, processes)
        assert request("POST", path)["id"] == default_id
        wait("idempotent retry writers acknowledged", writer_acknowledged, processes)
        preserved()
        preserved_target()
        preserved_default()
        print("PASS: authenticated default POST at 256 writers registered a third holder socket with PONG; retry reused it", flush=True)

        seed_writers(args.capacity[0])
        assert request("POST", path, status=503)["code"] == "network_write_unavailable"
        preserved_target()
        preserved_default()

    blocked = request("PUT", f"/api/networks/{target}", {"name": "not-admitted"}, status=503)
    assert blocked["code"] == "network_write_unavailable"
    assert redis("SET", EXCLUSION, "fixture-only-maintenance", "NX") == "OK"
    fenced = request("POST", admin_pause, {}, status=503)
    assert fenced["code"] == "network_maintenance" and held(target) == target_held
    if args.capacity:
        assert request("POST", path, status=503)["code"] == "network_maintenance"
    assert redis("DEL", EXCLUSION) == "1"
    preserved()
    if args.capacity:
        preserved_target()
        preserved_default()
    print("PASS: full standard ledger blocks settings writes and active maintenance blocks disconnect", flush=True)

    if args.expect_baseline_refusal:
        reply = request("POST", admin_pause, {}, status=503)
        assert reply["code"] == "network_write_unavailable" and paused(networks()[target], False)
        assert held(target) == target_held and registered(target_irc)["id"] == target_socket["id"]
        preserved()
        print("PASS: baseline gateway reproduces the reported failure at 256 writers", flush=True)
        return

    reply = request("POST", admin_pause, {})
    assert reply.get("networkId") == target and reply.get("engineHealthy") is True, reply
    wait("target disabled and holder/upstream closure", lambda: held(target) is None
         and all(not row["open"] for row in upstream(target_irc)) and paused(networks()[target], True), processes)
    wait("engine to acknowledge the pause and release only its token", writer_acknowledged, processes)
    preserved()
    before_pongs = registered(sibling_irc)["pongs"]
    for _ in range(6):
        time.sleep(2)
        assert held(target) is None and len(upstream(target_irc)) == target_attempts
        assert paused(networks()[target], True)
        preserved()
    assert registered(sibling_irc)["pongs"] > before_pongs
    print("PASS: admin pause physically closed only the target; 12s with no redial and sibling PONGs", flush=True)

    request("POST", f"/api/networks/{target}/reconnect", {}, status=(200, 202))
    wait("explicit owner reconnect and a new physical registration",
         lambda: paused(networks()[target], False) and registered(target_irc)
         and registered(target_irc)["id"] != target_socket["id"] and held(target) not in (None, target_held), processes)
    wait("engine to acknowledge the reconnect", writer_acknowledged, processes)
    assert len(upstream(target_irc)) == target_attempts + 1
    preserved()
    request("POST", f"/api/networks/{target}/disconnect", {"reason": "fixture pause"})
    wait("owner pause physically closes its own replacement socket", lambda: held(target) is None
         and all(not row["open"] for row in upstream(target_irc)) and paused(networks()[target], True), processes)
    wait("engine to acknowledge the owner pause", writer_acknowledged, processes)
    preserved()
    print(f"PASS: owner reconnect and pause worked with all {len(retained)} seeded writers unchanged", flush=True)

    if args.capacity:
        preserved_default()
        assert registered(default_irc)["pongs"] > default_socket["pongs"]
        seed_writers(sum(args.capacity))
        unaffected = (sibling_irc, default_irc)
        before_pongs = [registered(server)["pongs"] for server in unaffected]
        refused = request("POST", f"/api/networks/{target}/reconnect", {}, status=503)
        assert refused["code"] == "network_write_unavailable"
        wait("unaffected sockets continue to answer after reserve refusal", lambda: all(
            (row := registered(server)) and row["pongs"] > before
            for server, before in zip(unaffected, before_pongs)), processes)
        assert held(target) is None and len(upstream(target_irc)) == target_attempts + 1
        assert paused(networks()[target], True)
        preserved()
        preserved_default()
        print(f"PASS: explicit lifecycle used reserve at {args.capacity[0]}, but refused at {sum(args.capacity)}; "
              "all seeded records and unaffected sockets survived", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    if not __debug__:
        parser.error("the fixture requires runtime assertions; remove Python's optimized mode")
    for name in ("gateway", "engine", "holder", "mongod", "redis-server", "redis-cli"):
        parser.add_argument(f"--{name}", type=lambda value: str(Path(value).resolve(strict=True)), required=True)
    parser.add_argument("--predecessor-engine", type=lambda value: str(Path(value).resolve(strict=True)),
                        help="start with this engine, then hand off live sockets to --engine at saturation")
    parser.add_argument("--scratch", type=lambda value: Path(value).resolve(strict=True), required=True,
                        help="existing local scratch directory for private fixture logs and data")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--expect-baseline-refusal", action="store_true")
    mode.add_argument("--capacity", type=int, nargs=2, metavar=("STANDARD", "RESERVE"),
                      help="verify default-network provisioning at 256, then the supplied capacity boundaries (512 16)")
    args = parser.parse_args()
    if args.capacity and (args.capacity[0] <= HISTORICAL_COUNT or args.capacity[1] < 1):
        parser.error("--capacity requires a standard limit above 256 and a positive reserve")
    case_dir = Path(tempfile.mkdtemp(prefix="writers-", dir=args.scratch))
    print(f"Private fixture logs: {case_dir}", flush=True)
    with contextlib.ExitStack() as stack:
        run(args, case_dir, stack)


if __name__ == "__main__":
    sys.exit(main())
