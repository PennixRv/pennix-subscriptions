"""Private file exchange with the fixed, network-disabled Mihomo worker."""

import hashlib
import fcntl
import json
import os
import re
import shutil
import subprocess
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import uuid4

from node_probe import check_stop

GEO = {"geosite": "GeoSite.dat", "geoip": "GeoIP.dat", "mmdb": "Country.mmdb", "asn": "ASN.mmdb"}
WORKER = ".worker"
CORE = "/usr/local/bin/mihomo"
WAIT = 65
OWNER = ".publisher-owner"
OWNER_MARK = b"pennix-validation-run-v1\n"


@contextmanager
def validation_run(spool):
    with TemporaryDirectory(dir=spool, prefix="run-") as temporary:
        with (Path(temporary) / OWNER).open("xb") as owner:
            fcntl.flock(owner, fcntl.LOCK_EX)
            owner.write(OWNER_MARK)
            owner.flush()
            yield temporary


def abandoned(directory):
    marker = directory / OWNER
    if directory.is_symlink() or marker.is_symlink():
        return False
    try:
        with marker.open("rb") as owner:
            if owner.read(len(OWNER_MARK) + 1) != OWNER_MARK:
                return False
            fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
    except (FileNotFoundError, PermissionError, BlockingIOError):
        return False


def cleanup_runs(spool):
    for directory in spool.glob("run-*"):
        if re.fullmatch(r"run-[a-z0-9_]{8}", directory.name) and directory.is_dir() and abandoned(directory):
            # Only validation_run creates this marker; its released lock cannot acquire a new owner.
            try:
                shutil.rmtree(directory)
            except FileNotFoundError:
                pass  # The publisher's normal context cleanup can finish concurrently.


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def emit(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value))
    temporary.replace(path)


def inputs(directory, profile):
    files = [profile, *GEO.values()]
    if any((directory / name).is_symlink() for name in files):
        raise RuntimeError("Validation inputs cannot be symbolic links")
    return {name: digest(directory / name) for name in files}


def live_worker(spool):
    try:
        worker = json.loads((spool / WORKER).read_bytes())
        if 0 <= monotonic() - worker["seen"] < 4:
            return worker["id"]
    except (FileNotFoundError, KeyError, TypeError, ValueError):
        pass
    return None


def check_core(directory, target, phase, raw, *, stop_requested=None):
    spool = directory.parent
    deadline = monotonic() + WAIT
    check_stop(stop_requested)
    while (worker := live_worker(spool)) is None:
        check_stop(stop_requested)
        if monotonic() >= deadline:
            raise RuntimeError("Offline validator is not ready")
        sleep(0.2)
    name = f"check-{uuid4().hex}"
    profile = f"{name}.yaml"
    (directory / profile).write_bytes(raw)
    job = {"target": target, "phase": phase, "worker": worker, "run": directory.name, "deadline": deadline,
           "profile": profile, "inputs": inputs(directory, profile)}
    request = directory / f"{name}.request"
    emit(request, job)
    result = directory / f"{name}.result"
    try:
        while monotonic() < deadline:
            check_stop(stop_requested)
            if live_worker(spool) != worker:
                raise RuntimeError("Offline validator stopped or restarted")
            if result.is_file():
                record = json.loads(result.read_bytes())
                if record != {"job": job, "passed": True} or inputs(directory, profile) != job["inputs"]:
                    raise RuntimeError("Offline Mihomo validation failed or result did not match inputs")
                return
            sleep(0.2)
        raise RuntimeError("Offline validator did not finish before deadline")
    finally:
        request.unlink(missing_ok=True)


def process(path, worker, beat):
    result = path.with_suffix(".result")
    if result.is_file() or path.is_symlink() or path.parent.is_symlink():
        return
    job = json.loads(path.read_bytes())
    profile = path.with_suffix(".yaml").name
    if (job["worker"] != worker or job["run"] != path.parent.name or job["profile"] != profile
            or not re.fullmatch(r"check-[0-9a-f]{32}", path.stem)):
        return
    passed = False
    deadline = min(job.get("deadline", monotonic() + WAIT - 5), monotonic() + WAIT - 5)
    if deadline > monotonic() and job["inputs"] == inputs(path.parent, profile):
        with subprocess.Popen([CORE, "-t", "-d", str(path.parent), "-f", str(path.parent / profile)],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            try:
                while True:
                    beat()
                    if monotonic() >= deadline or not path.is_file() or abandoned(path.parent):
                        break
                    try:
                        output = proc.communicate(timeout=min(0.5, max(0, deadline - monotonic())))[0]
                        passed = proc.returncode == 0 and b"invalid configuration" not in output.lower()
                        break
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.communicate()
        passed = passed and job["inputs"] == inputs(path.parent, profile)
    if path.is_file():
        emit(result, {"job": job, "passed": passed})


def main():
    os.umask(0o077)
    spool = Path("/validation")
    worker = uuid4().hex

    def beat():
        emit(spool / WORKER, {"id": worker, "seen": monotonic()})

    while True:
        beat()
        cleanup_runs(spool)
        for path in sorted(spool.glob("run-*/check-*.request")):
            try:
                process(path, worker, beat)
            except (FileNotFoundError, KeyError, TypeError, ValueError, RuntimeError):
                # The publisher can abandon and remove a private job at any time.
                continue
        sleep(0.2)


if __name__ == "__main__":
    main()
