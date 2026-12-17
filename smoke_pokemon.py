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
from threading import Thread
from unittest.mock import patch
from urllib.request import urlopen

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
    display = {"A": "Pokemon|SG|1", "B": "Pokemon|SG|2", "D": "D|US|1", "L": "L|US|1"}
    with ExitStack() as cleanup:
        peers = {}
        for label in display:
            peer = cleanup.enter_context(Loopback(("127.0.0.1", 0), Peer))
            peer.label, peer.delay, peer.entry, peer.business = label, .04, True, True
            Thread(target=peer.serve_forever, daemon=True).start()
            cleanup.callback(peer.shutdown)
            peers[label] = peer
        nodes = [{"name": display[label], "type": "http", "server": "127.0.0.1",
                  "port": peer.server_address[1]} for label, peer in peers.items()]
        now = publisher.epoch_ms()
        records = []
        for name, (_, identity) in explicit_paths(nodes).items():
            region = "SG" if name.startswith("Pokemon|") else "US"
            records.extend([Observation(identity, "health", now, now, "success"),
                            Observation(identity, "exit", now, now, "success", region, "8.8.8.8"),
                            Observation(identity, "openai", now, now, "success", region)])
        bundle = {"rule-providers": {}, "rules": [f"DOMAIN,{BUSINESS},{publisher.CHATGPT}",
                  *(f"DOMAIN,unused-{i}.invalid,{name}" for i, name in enumerate(
                     [*publisher.AI_SERVICE, publisher.TELEGRAM_GROUP])),
                  f"MATCH,{publisher.DEFAULT}"]}
        state = {"round": now, "outage": False, "speed": {}, "records": list(map(asdict, records)),
                 "ipv4_verified": {item.identity: now for item in records}}
        raw, wire = publisher.guarded_pair(bundle, nodes, state, "home.test", "https://geo.invalid", now,
                                           full_names=True)[kind]
        config = publisher.guarded_at(raw, wire, now)
        groups = {g["name"]: g for g in config["proxy-groups"]}
        interval = groups[publisher.CHATGPT]["interval"]
        sg_interval = groups[publisher.CHATGPT_SG]["interval"]
        assert interval == sg_interval
        # Only local listeners are substituted; the emitted groups and cadence are unchanged.
        mixed, control = port(), port()
        config.update({"mixed-port": mixed, "external-controller": f"127.0.0.1:{control}",
                       "dns": {"enable": False}, "log-level": "silent"})
        root = Path(cleanup.enter_context(TemporaryDirectory()))
        payload = root / "config.json"
        payload.write_text(json.dumps(config, ensure_ascii=False))
        core = subprocess.Popen([os.getenv("MIHOMO", "/usr/local/bin/mihomo"), "-d", str(root), "-f", str(payload)])
        def stop():
            core.terminate()
            core.wait(timeout=8)
        cleanup.callback(stop)

        def alive(name):
            with urlopen(f"http://127.0.0.1:{control}/proxies", timeout=3) as result:
                return json.load(result)["proxies"].get(name, {}).get("extra", {}).get(HEALTH, {}).get("alive")

        limit = 2 * interval + 12
        wait_until(lambda: complete(mixed, "A"), bool, 20, "initial A")
        if long_stream:
            with ThreadPoolExecutor(2) as executor:
                streams = [executor.submit(ws, mixed, path, 1830) for path in ("active", "idle")]
                for delay in (.025, .14):
                    peers["A"].delay, peers["B"].delay = delay, .005
                    time.sleep(interval + 3)
                    assert complete(mixed, "A"), "healthy primary was displaced"
                for stream in streams:
                    frames, _ = stream.result()
                    assert frames and frames[-1] == "A:complete" and all(f.startswith("A:") for f in frames)

        def takeover(label):
            when = time.monotonic()
            dial = wait_until(lambda: complete(mixed, label), bool, limit, label)
            for _ in range(3):
                assert complete(mixed, label), (kind, label, "incomplete new stream")
            return round(dial - when, 2)

        peers["A"].business = False
        wait_until(lambda: alive(display["A"]), bool, 20, "initial health")
        assert all(ws(mixed)[0] == ("A:tool_args",) for _ in range(3))
        peers["A"].entry = False
        first = takeover("B")
        peers["A"].entry = peers["A"].business = True
        comeback = takeover("A")
        peers["A"].entry = False
        second = takeover("B")
        peers["B"].entry = False
        cross = takeover("D")
        peers["D"].entry = False
        last = takeover("L")
        print(json.dumps({"target": kind, "interval": interval, "long_stream": long_stream,
                          "first_sg": first, "brief_recovery": comeback, "second_sg": second,
                          "dasho": cross, "liangxin": last}), flush=True)


if __name__ == "__main__":
    with (patch.multiple(publisher, ROOT_DNS={name: {} for name in publisher.DOWNLOAD_PROFILES},
                         CLIENT_HEALTH_URL=HEALTH),
          ThreadPoolExecutor(len(publisher.DOWNLOAD_PROFILES)) as executor):
        futures = [executor.submit(run, kind, os.getenv("CHECK_LONG_STREAM") == "1")
                   for kind in publisher.DOWNLOAD_PROFILES]
        for future in futures:
            future.result()
