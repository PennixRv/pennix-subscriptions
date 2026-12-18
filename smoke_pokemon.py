"""Exercise all three generated profiles in stock Mihomo, using only loopback peers."""

import base64
import hashlib
import http.client
import json
import os
import socket
import socketserver
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest.mock import patch
from urllib.request import Request, urlopen

import publisher
from node_probe import explicit_paths
from qualification import Observation

HEALTH = "http://probe.invalid/health"
BUSINESS = "fixture-business.invalid"
WS_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
ACCEPT = base64.b64encode(hashlib.sha1((WS_KEY + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())


class Peer(socketserver.StreamRequestHandler):
    def headers(self):
        request = self.rfile.readline().split()
        while self.rfile.readline().strip():
            pass
        return request

    def frame(self, message):
        payload = f"{self.server.label}:{message}".encode()
        self.wfile.write(bytes([0x81, len(payload)]) + payload)

    def handle(self):
        try:
            row = self.headers()
            if not row:
                return
            if not self.server.entry:
                self.wfile.write(b"HTTP/1.1 503 Fixture\r\nContent-Length: 0\r\n\r\n")
                return
            if row[0] == b"CONNECT":
                self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                row = self.headers()
            if not row:
                return
            path = row[1]
            if path.endswith(b"/health"):
                time.sleep(self.server.delay)
                self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                self.server.last_probe = time.monotonic()
                return
            self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                             b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + ACCEPT + b"\r\n\r\n")
            self.frame("tool_args")
            if path.endswith(b"/active"):
                for _ in range(60):
                    time.sleep(30)
                    self.frame("activity")
            elif path.endswith(b"/idle"):
                time.sleep(1800)
            elif path.endswith(b"/held"):
                self.server.held_started.set()
                if not self.server.held_release.wait(600):
                    return
            if self.server.business:
                self.frame("complete")
        except (BrokenPipeError, ConnectionResetError):
            pass


class Loopback(socketserver.ThreadingTCPServer):
    daemon_threads = True


def port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_until(read, check, timeout, label):
    deadline = time.monotonic() + timeout
    value = None
    while time.monotonic() < deadline:
        try:
            value = read()
            if check(value):
                return value
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(.2)
    raise AssertionError((label, value, timeout))


def ws(mixed, path="short", deadline_seconds=4):
    started = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", mixed), timeout=deadline_seconds) as conn, conn.makefile("rb") as f:
            def headers(code):
                line = f.readline()
                while f.readline().strip():
                    pass
                return b" " + code + b" " in line

            conn.sendall(f"CONNECT {BUSINESS}:80 HTTP/1.1\r\nHost: {BUSINESS}:80\r\n\r\n".encode())
            if not headers(b"200"):
                return (), 0
            conn.sendall(f"GET /{path} HTTP/1.1\r\nHost: {BUSINESS}\r\nUpgrade: websocket\r\n"
                         f"Connection: Upgrade\r\nSec-WebSocket-Key: {WS_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                         .encode())
            if not headers(b"101"):
                return (), 0
            frames = []
            while head := f.read(2):
                assert len(head) == 2 and head[0] == 0x81
                frames.append(f.read(head[1]).decode())
                if len(frames) == 1:
                    dial = time.monotonic()
                if frames[-1].endswith(":complete"):
                    assert time.monotonic() - started <= deadline_seconds, (path, frames[-1])
                    return tuple(frames), dial
            return tuple(frames), dial if frames else 0
    except (OSError, http.client.HTTPException):
        return (), 0


def complete(mixed, label):
    frames, dial = ws(mixed)
    return dial if frames and frames[0] == label + ":tool_args" and frames[-1] == label + ":complete" else 0


def run(kind, long_stream):
    old = os.getenv("CHECK_BASELINE") == "1"
    display = {"P7": "Pokemon|SG|7", "P8": "Pokemon|SG|8", "P27": "Pokemon|SG|27",
               "P28": "Pokemon|SG|28", "P29": "Pokemon|SG|29",
               **{f"D{i}": f"D|US|{i}" for i in (33, 46, 49, 60, 52, 51, 30, 31, 45, 57, 58, 59)},
               "L87": "L|US|87", "L69": "L|US|69"}
    rates = publisher.pokemon_rates({"7": display["P7"], "8": display["P8"], "27 [3x]": display["P27"],
                                    "28 [3x]": display["P28"], "29 [8x]": display["P29"]})
    with ExitStack() as cleanup:
        peers = {}
        for label in display:
            peer = cleanup.enter_context(Loopback(("127.0.0.1", 0), Peer))
            peer.label, peer.delay, peer.entry, peer.business = label, .04, True, True
            peer.last_probe = 0
            peer.held_started, peer.held_release = Event(), Event()
            Thread(target=peer.serve_forever, daemon=True).start()
            cleanup.callback(peer.shutdown)
            peers[label] = peer
        nodes = [{"name": display[label], "type": "http", "server": "127.0.0.1",
                  "port": peer.server_address[1]} for label, peer in peers.items()]
        now = publisher.epoch_ms()
        records = []
        paths = explicit_paths(nodes)
        for name, (_, identity) in paths.items():
            region = "SG" if name.startswith("Pokemon|") else "US"
            records.extend([Observation(identity, "health", now, now, "success"),
                            Observation(identity, "exit", now, now, "success", region, "8.8.8.8"),
                            Observation(identity, "openai", now, now, "success", region)])
        bundle = {"rule-providers": {}, "rules": [f"DOMAIN,{BUSINESS},{publisher.CHATGPT}",
                  *(f"DOMAIN,unused-{i}.invalid,{name}" for i, name in enumerate(
                     [*publisher.AI_SERVICE, publisher.TELEGRAM_GROUP])),
                  f"MATCH,{publisher.DEFAULT}"]}
        state = {"round": now, "outage": False, "speed": {}, "records": list(map(asdict, records)),
                 "ipv4_verified": {item.identity: now for item in records}, "client_health_controls": [HEALTH],
                 "health_endpoints": {identity: {"states": {"a": "success", "b": "success"},
                                                 "client_ready": [HEALTH]}
                                      for _, identity in paths.values()}}
        dasho = f"{publisher.CHATGPT} · Dasho"
        raw, wire = publisher.guarded_pair(bundle, nodes, state, "home.test", "https://geo.invalid", now,
                                           full_names=True, rates=rates, preferred_order={
                                               publisher.POKEMON_ORDER_KEY: [paths[display[f"P{i}"]][1]
                                                                             for i in (27, 28, 29, 7, 8)],
                                               dasho: [paths[name][1] for name in display.values()
                                                       if name.startswith("D|")],
                                           })[kind]
        config = publisher.guarded_at(raw, wire, now)
        groups = {g["name"]: g for g in config["proxy-groups"]}
        interval = groups[publisher.CHATGPT]["interval"]
        sg_interval = groups[publisher.CHATGPT_SG]["interval"]
        assert interval == sg_interval
        if test_timeout := os.getenv("CLIENT_TEST_TIMEOUT_MS"):
            for group in groups.values():
                if "interval" in group:
                    group["timeout"] = int(test_timeout)
        if old:
            sg = groups[publisher.CHATGPT_SG]["proxies"]
            sg[:] = [*sg[2:], *sg[:2]]
            groups[dasho].update(type="url-test", tolerance=50)
        a, b = ("P27", "P28") if old else ("P7", "P8")
        assert groups[publisher.CHATGPT_SG]["proxies"][0].endswith("|" + a[1:])
        assert groups[dasho]["proxies"][0].endswith("|33")
        peers["D33"].delay = .008
        peers["L87"].delay = .008
        peers["D46"].delay = .015
        for label in (*[name for name in display if name.startswith("D") and name not in ("D33", "D46")], "L69"):
            peers[label].delay = .140
        dasho_steady = os.getenv("CHECK_DASHO_STEADY") == "1"
        if dasho_steady:
            for label in display:
                if label.startswith("P"):
                    peers[label].entry = False
        # Only local listeners are substituted; the emitted groups and cadence are unchanged.
        mixed, control = port(), port()
        config.update({"mixed-port": mixed, "external-controller": f"127.0.0.1:{control}",
                       "dns": {"enable": False}, "log-level": os.getenv("CORE_LOG_LEVEL", "silent")})
        root = Path(cleanup.enter_context(TemporaryDirectory()))
        payload = root / "config.json"
        payload.write_text(json.dumps(config, ensure_ascii=False))
        core = subprocess.Popen([os.getenv("MIHOMO", "/usr/local/bin/mihomo"), "-d", str(root), "-f", str(payload)])
        def stop():
            core.terminate()
            core.wait(timeout=8)
        cleanup.callback(stop)

        def runtime():
            with urlopen(f"http://127.0.0.1:{control}/proxies", timeout=3) as result:
                return json.load(result)["proxies"]

        def alive(name):
            return runtime().get(name, {}).get("extra", {}).get(HEALTH, {}).get("alive")

        def attach_listener():
            # FlClash's standalone wrapper leaves listener setup to the host.
            request = Request(f"http://127.0.0.1:{control}/configs", method="PATCH",
                              data=json.dumps({"mixed-port": mixed, "bind-address": "127.0.0.1",
                                               "lan-allowed-ips": ["127.0.0.1/32"]}).encode(),
                              headers={"Content-Type": "application/json"})
            with urlopen(request, timeout=3) as result:
                return result.status == 204

        wait_until(attach_listener, bool, 10, "loopback listener")
        # Parent and source intervals are production values. Each stock core
        # allows ten concurrent leaf tests; the destination is already healthy.
        delta = 1
        timeout = int(os.getenv("CLIENT_TEST_TIMEOUT_MS", "5000")) / 1000
        limit = 2 * interval + 4 * timeout + delta + 4
        if dasho_steady:
            wait_until(lambda: complete(mixed, "D33"), bool, 20, "initial Dasho")
            observed = []
            for delay in (.025, .140):
                sample = peers["D46"].last_probe
                peers["D33"].delay, peers["D46"].delay = delay, .005
                wait_until(lambda: peers["D46"].last_probe, lambda i: i > sample, interval + timeout,
                           "faster Dasho backup was probed")
                frames, _ = ws(mixed)
                assert frames and frames[-1].endswith(":complete")
                observed.append(frames[-1].split(":", 1)[0])
            assert old or observed == ["D33", "D33"], (kind, observed)
            print(json.dumps({"target": kind, "baseline": old, "case": "healthy-dasho", "routed": observed}))
            return
        wait_until(lambda: complete(mixed, a), bool, 20, "initial Pokemon")
        if long_stream:
            with ThreadPoolExecutor(2) as executor:
                streams = [executor.submit(ws, mixed, path, 1830) for path in ("active", "idle")]
                for delay in (.025, .14):
                    peers[a].delay, peers[b].delay = delay, .005
                    time.sleep(interval + 3)
                    assert complete(mixed, a), "healthy primary was displaced"
                for stream in streams:
                    frames, _ = stream.result()
                    assert frames and frames[-1] == f"{a}:complete" and all(f.startswith(a + ":") for f in frames)
            print(json.dumps({"target": kind, "primary": a, "activity_and_idle_seconds": 1800}), flush=True)
            if os.getenv("CHECK_ONLY_LONG") == "1":
                return

        def takeover(label, when, case, failed_leaf=None, parent=None):
            failures = 0
            sent = 0
            leaf_unhealthy, parent_switched = None, None
            next_request = when
            while time.monotonic() < when + limit:
                snapshot = runtime()
                if failed_leaf and leaf_unhealthy is None and (
                        snapshot.get(failed_leaf, {}).get("extra", {}).get(HEALTH, {}).get("alive") is False):
                    leaf_unhealthy = round(time.monotonic() - when, 2)
                if parent and parent_switched is None and snapshot[publisher.CHATGPT]["now"] == parent:
                    parent_switched = round(time.monotonic() - when, 2)
                frames, dial = ws(mixed)
                sent += 1
                ended = time.monotonic()
                if frames and frames[-1] == f"{label}:complete":
                    assert ended <= when + limit, (kind, case, label, limit)
                    break
                failures += not frames or not frames[-1].endswith(":complete")
                next_request += delta
                time.sleep(max(0, next_request - time.monotonic()))
            else:
                raise AssertionError((kind, case, label, limit, failures, frames))
            for _ in range(3):
                assert complete(mixed, label), (kind, label, "incomplete new stream")
            print(json.dumps({"target": kind, "baseline": old, "case": case, "expected": label, "interval": interval,
                              "limit": limit, "dial": round(dial - when, 2), "end": round(ended - when, 2),
                              "sent": sent, "failed_new_requests": failures,
                              "leaf_unhealthy_seen": leaf_unhealthy, "parent_switch_seen": parent_switched},
                             ensure_ascii=False), flush=True)

        def inject(trigger, labels, *, entry=False):
            previous = peers[trigger].last_probe
            wait_until(lambda: peers[trigger].last_probe, lambda stamp: stamp > previous,
                       interval + timeout * 2, f"next probe {trigger}")
            when = time.monotonic()
            assert when - peers[trigger].last_probe < 1, "missed worst-case phase"
            for label in labels:
                peers[label].entry = entry
            return when

        peers[a].business = False
        first_leaf = groups[publisher.CHATGPT_SG]["proxies"][0]
        wait_until(lambda: alive(first_leaf), bool, 20, "initial health")
        assert all(ws(mixed)[0] == (f"{a}:tool_args",) for _ in range(3))
        takeover(b, inject(a, [a]), "pokemon-within", first_leaf)
        with ThreadPoolExecutor(1) as executor:
            held = executor.submit(ws, mixed, "held", limit * 2)
            try:
                assert peers[b].held_started.wait(5), (kind, "held stream never reached backup")
                peers[a].business = True
                peers[a].entry = True
                takeover(a, time.monotonic(), "brief-recovery")
                takeover(b, inject(a, [a]), "pokemon-refailure", first_leaf)
            finally:
                peers[b].held_release.set()
            assert held.result()[0] == (f"{b}:tool_args", f"{b}:complete")
        takeover("D33", inject(b, [label for label in peers if label.startswith("P")]),
                 "pokemon-to-dasho", groups[publisher.CHATGPT_SG]["proxies"][1], dasho)
        takeover("D46", inject("D33", ["D33"]), "dasho-within", groups[dasho]["proxies"][0])
        takeover("L87", inject("D46", [label for label in peers if label.startswith("D")]),
                 "dasho-to-liangxin", groups[dasho]["proxies"][1], f"{publisher.CHATGPT} · Liangxin")


if __name__ == "__main__":
    with (patch.multiple(publisher, ROOT_DNS={name: {} for name in publisher.DOWNLOAD_PROFILES},
                         CLIENT_HEALTH_URL=HEALTH),
          ThreadPoolExecutor(len(publisher.DOWNLOAD_PROFILES)) as executor):
        selected = os.getenv("CHECK_TARGET")
        futures = [executor.submit(run, kind, os.getenv("CHECK_LONG_STREAM") == "1")
                   for kind in publisher.DOWNLOAD_PROFILES if not selected or selected == kind]
        for future in futures:
            future.result()
