import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from node_probe import ObservationCancelled
import validation


class ValidationTest(unittest.TestCase):
    def job(self, directory, *, deadline=None):
        name = "check-" + "a" * 32
        profile = name + ".yaml"
        for filename in (profile, *validation.GEO.values()):
            (directory / filename).write_bytes(b"synthetic")
        request = directory / (name + ".request")
        job = {"worker": "worker", "run": directory.name, "profile": profile,
               "inputs": validation.inputs(directory, profile),
               "deadline": monotonic() + 10 if deadline is None else deadline}
        validation.emit(request, job)
        return request, job

    def test_cancellation_during_worker_wait_or_result_wait_removes_the_request(self):
        for ready in (False, True):
            with self.subTest(ready=ready), TemporaryDirectory() as temporary:
                directory = Path(temporary) / "run-fixture"
                directory.mkdir()
                for filename in validation.GEO.values():
                    (directory / filename).write_bytes(b"synthetic")
                stopped = [False]
                def sleep(_):
                    stopped[0] = True
                with (patch.object(validation, "live_worker", return_value="worker" if ready else None),
                      patch.object(validation, "sleep", side_effect=sleep),
                      self.assertRaises(ObservationCancelled)):
                    validation.check_core(directory, "openclash", "preflight", b"synthetic",
                                          stop_requested=lambda: stopped[0])
                self.assertEqual(list(directory.glob("*.request")), [])

    def test_caller_deadline_is_included_in_the_exact_job(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for filename in validation.GEO.values():
                (directory / filename).write_bytes(b"synthetic")
            def serve(_):
                request, = directory.glob("*.request")
                job = json.loads(request.read_bytes())
                self.assertEqual(job["deadline"], 75)
                validation.emit(request.with_suffix(".result"), {"job": job, "passed": True})
            with (patch.object(validation, "live_worker", return_value="worker"),
                  patch.object(validation, "monotonic", return_value=10),
                  patch.object(validation, "sleep", side_effect=serve)):
                validation.check_core(directory, "openclash", "preflight", b"synthetic")
            self.assertEqual(list(directory.glob("*.request")), [])

    def test_expired_queued_request_never_starts_a_core(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            request, job = self.job(directory, deadline=monotonic() - 1)
            with patch.object(validation.subprocess, "Popen") as start:
                validation.process(request, "worker", lambda: None)
                start.assert_not_called()
            self.assertEqual(json.loads(request.with_suffix(".result").read_bytes()),
                             {"job": job, "passed": False})

    def test_running_core_is_killed_and_reaped_on_caller_exit_deadline_or_heartbeat_error(self):
        start = subprocess.Popen
        for fault in ("request_removed", "deadline", "heartbeat", "abandoned"):
            with self.subTest(fault=fault), TemporaryDirectory() as temporary:
                directory = Path(temporary)
                request, _ = self.job(directory, deadline=monotonic() + (0.02 if fault == "deadline" else 10))
                children = []
                def spawn(*args, **kwargs):
                    child = start([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
                    children.append(child)
                    return child
                def beat():
                    if fault == "heartbeat":
                        raise RuntimeError("fixture_heartbeat_failure")
                    if fault == "request_removed":
                        request.unlink(missing_ok=True)
                with (patch.object(validation.subprocess, "Popen", side_effect=spawn),
                      patch.object(validation, "abandoned", return_value=fault == "abandoned")):
                    if fault == "heartbeat":
                        with self.assertRaisesRegex(RuntimeError, "fixture_heartbeat_failure"):
                            validation.process(request, "worker", beat)
                    else:
                        validation.process(request, "worker", beat)
                self.assertEqual(len(children), 1)
                self.assertIsNotNone(children[0].poll())
                if fault == "request_removed":
                    self.assertFalse(request.with_suffix(".result").exists())
                elif fault != "heartbeat":
                    self.assertFalse(json.loads(request.with_suffix(".result").read_bytes())["passed"])

    def test_reaper_removes_only_a_proven_abandoned_owned_run(self):
        with TemporaryDirectory() as temporary:
            spool = Path(temporary)
            unknown = spool / "run-unknown1"
            unknown.mkdir()
            (unknown / "keep").write_text("user data")
            invalid = spool / "run-unknown2"
            invalid.mkdir()
            (invalid / validation.OWNER).write_bytes(b"unknown")
            linked = spool / "run-symlink1"
            linked.symlink_to(unknown, target_is_directory=True)
            with validation.validation_run(spool) as active:
                validation.cleanup_runs(spool)
                self.assertTrue(Path(active).is_dir())
                script = (
                    "import os,sys; from validation import validation_run\n"
                    "with validation_run(sys.argv[1]) as directory:\n"
                    " print(directory,flush=True)\n"
                    " os._exit(0)\n"
                )
                result = subprocess.run([sys.executable, "-c", script, str(spool)],
                                        cwd=Path(__file__).resolve().parent,
                                        capture_output=True, text=True, check=True, timeout=10)
                abandoned = Path(result.stdout.strip())
                self.assertTrue(abandoned.is_dir())
                validation.cleanup_runs(spool)
                self.assertFalse(abandoned.exists())
                self.assertTrue(Path(active).is_dir())
            self.assertTrue((unknown / "keep").is_file())
            self.assertTrue(invalid.is_dir())
            self.assertTrue(linked.is_symlink())

    def test_reaper_tolerates_normal_owner_cleanup_and_retains_unreadable_ownership(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary) / "run-12345678"
            directory.mkdir()
            (directory / validation.OWNER).write_bytes(validation.OWNER_MARK)
            with patch.object(validation.shutil, "rmtree", side_effect=FileNotFoundError):
                validation.cleanup_runs(directory.parent)
            with patch.object(Path, "open", side_effect=PermissionError):
                self.assertFalse(validation.abandoned(directory))


if __name__ == "__main__":
    unittest.main()
