import base64
import http.client
import json
import socket
import subprocess
import sys
from contextlib import ExitStack, contextmanager, suppress
from os import dup
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread, Timer
from time import monotonic, sleep
from urllib.parse import urlsplit

MAX_SOURCE_BYTES = 10 * 1024 * 1024


def resolve(host, port, family, deadline):
    """Bound system resolution without leaving an uncancellable resolver thread."""
    with suppress(socket.gaierror):
        result = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM, 0, socket.AI_NUMERICHOST)
        if monotonic() >= deadline:
            raise TimeoutError("Address resolution deadline")
        return result
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("Address resolution deadline")
    try:
        result = subprocess.run(
            [sys.executable, "-c", """import json, socket, sys
host, port, family = json.load(sys.stdin)
try:
    print(json.dumps([None, socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)]))
except socket.gaierror as error:
    print(json.dumps([error.errno, []]))
"""],
            input=json.dumps([host, port, family]), text=True, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=remaining,
        )
    except subprocess.TimeoutExpired:
        raise TimeoutError("Address resolution deadline") from None
    except subprocess.CalledProcessError:
        raise OSError("Address resolution worker failed") from None
    errno, addresses = json.loads(result.stdout)
    if monotonic() >= deadline:
        raise TimeoutError("Address resolution deadline")
    if errno is not None:
        raise socket.gaierror(errno, "Address resolution failed")
    return addresses


@contextmanager
def interrupt_at(transport, deadline, expired, *, stop_requested=None, cancelled=None):
    fired = Event()
    stopped = Event()
    done = Event()

    def interrupt():
        fired.set()
        with suppress(OSError):
            transport.shutdown(socket.SHUT_RDWR)

    remaining = deadline - monotonic()
    if remaining <= 0:
        raise expired()
    def watch():
        while not done.wait(min(0.1, max(0, deadline - monotonic()))):
            if stop_requested():
                stopped.set()
                interrupt()
                return
            if monotonic() >= deadline:
                interrupt()
                return

    timer = Thread(target=watch) if stop_requested else Timer(remaining, interrupt)
    timer.daemon = True
    timer.start()
    try:
        try:
            yield
        except (OSError, http.client.HTTPException) as exc:
            if stopped.is_set():
                raise cancelled() from exc
            if fired.is_set():
                raise expired() from exc
            raise
    finally:
        done.set()
        if not stop_requested:
            timer.cancel()
        timer.join()
    if stopped.is_set() or (stop_requested and stop_requested()):
        raise cancelled()
    if fired.is_set() or monotonic() >= deadline:
        raise expired()


def bound_connection(connection, stack, deadline, expired=TimeoutError, *, stop_requested=None, cancelled=None):
    """Start the socket deadline before CONNECT and TLS, keeping the hostname for TLS."""
    def connect(address, timeout, source_address):
        if stop_requested and stop_requested():
            raise cancelled()
        try:
            addresses = resolve(*address, socket.AF_UNSPEC, deadline)
        except TimeoutError as exc:
            raise expired() from exc
        last = OSError("No usable address")
        for family, kind, protocol, _, target in addresses:
            if stop_requested and stop_requested():
                raise cancelled()
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise expired() from last
            transport = socket.socket(family, kind, protocol)
            try:
                transport.settimeout(min(remaining, timeout))
                if source_address:
                    transport.bind(source_address)
                transport.connect(tuple(target))
                if stop_requested and stop_requested():
                    transport.close()
                    raise cancelled()
            except OSError as exc:
                transport.close()
                last = exc
                continue
            try:
                duplicate = stack.enter_context(socket.socket(fileno=dup(transport.fileno())))
                stack.enter_context(interrupt_at(duplicate, deadline, expired,
                                                stop_requested=stop_requested, cancelled=cancelled))
            except BaseException:
                transport.close()
                raise
            return transport
        if isinstance(last, TimeoutError) or monotonic() >= deadline:
            raise expired() from last
        raise last

    connection._create_connection = connect
    return connection


def owns_listener(pid, port):
    """Do not attribute another process's loopback listener to this proxy."""
    proc = Path("/proc") / str(pid)
    address = f"0100007F:{port:04X}"
    try:
        listeners = {f"socket:[{fields[9]}]" for line in (proc / "net/tcp").read_text().splitlines()[1:]
                     if (fields := line.split())[1] == address and fields[3] == "0A"}
        for fd in (proc / "fd").iterdir():
            try:
                if str(fd.readlink()) in listeners:
                    return True
            except FileNotFoundError:
                continue
    except FileNotFoundError:
        pass
    return False


@contextmanager
def source_tunnel(link):
    if (urlsplit(link).scheme not in {"vless", "vmess", "ss", "trojan", "hysteria2", "hy2", "tuic"}
            or any(char.isspace() for char in link)):
        raise ValueError("Unsupported explicit source proxy")
    with core_tunnel({
        "proxy-providers": {"source": {"type": "file", "path": "./proxy.txt"}},
        "proxy-groups": [{"name": "source-only", "type": "select",
                          "use": ["source"], "empty-fallback": "REJECT"}],
        "rules": ["MATCH,source-only"],
    }, provider_link=link) as port:
        yield port


@contextmanager
def core_tunnel(config, provider_link=None):
    with TemporaryDirectory(prefix="mihomo-path-") as temporary:
        root = Path(temporary)
        if provider_link is not None:
            (root / "proxy.txt").write_bytes(base64.b64encode(provider_link.encode()))
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        path = root / "core.json"
        path.write_text(json.dumps({
            "mixed-port": port, "bind-address": "127.0.0.1", "allow-lan": False,
            "mode": "rule", "log-level": "silent", **config,
        }, ensure_ascii=False))
        with subprocess.Popen(["mihomo-source", "-d", temporary, "-f", path],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as core:
            try:
                deadline = monotonic() + 5
                while core.poll() is None and monotonic() < deadline:
                    if owns_listener(core.pid, port):
                        break
                    sleep(0.1)
                else:
                    raise RuntimeError("Source proxy did not start")
                yield port
            finally:
                if core.poll() is None:
                    core.terminate()
                try:
                    core.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    core.kill()
                    core.wait()


def download_source(url, user_agent, custom_headers, port=None, *, stop_requested=None, cancelled=None):
    if stop_requested and stop_requested():
        raise cancelled()
    target = urlsplit(url)
    if target.scheme != "https" or not target.hostname or target.username is not None or target.fragment:
        raise ValueError("Expected an HTTPS source URL without userinfo or fragment")
    path = (target.path or "/") + (f"?{target.query}" if target.query else "")
    connection = (http.client.HTTPSConnection("127.0.0.1", port, timeout=20) if port is not None
                  else http.client.HTTPSConnection(target.hostname, target.port, timeout=20))
    with ExitStack() as stack:
        stack.callback(connection.close)
        bound_connection(connection, stack, monotonic() + 20,
                         stop_requested=stop_requested, cancelled=cancelled)
        if port is not None:
            connection.set_tunnel(target.hostname, target.port or 443)
        connection.connect()
        if stop_requested and stop_requested():
            raise cancelled()
        connection.putrequest("GET", path, skip_host=True)
        connection.putheader("Host", target.netloc)
        connection.putheader("User-Agent", (user_agent or "").strip() or "clash.meta")
        for header in json.loads(custom_headers or "[]"):
            key, value = header["key"], header["value"]
            if not key or key.lower() == "user-agent":
                continue
            if key.lower() in {"host", "proxy-authorization", "connection", "transfer-encoding", "content-length"}:
                raise ValueError("Unsupported custom source transport header")
            connection.putheader(key, value)
        connection.endheaders()
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError("Unexpected source status")
            data = response.read(MAX_SOURCE_BYTES + 1)
            if len(data) > MAX_SOURCE_BYTES:
                raise ValueError("Source payload exceeded limit")
            return data
