import json
import subprocess
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import publisher
import schedule
import validation


class RuntimeTest(unittest.TestCase):
    def test_stop_interrupts_observation_but_not_an_entered_transaction(self):
        from threading import Event
        stop = Event()
        with TemporaryDirectory() as temporary, patch.object(publisher, "HOME", Path(temporary)):
            (publisher.HOME / "guarded-release.json").write_text("{}")
            def preview(*args, **kwargs):
                stop.set()
                return {"outage": False}
            with patch.object(publisher, "preview", side_effect=preview), \
                    patch.object(publisher, "run_guarded") as commit:
                with self.assertRaises(publisher.ObservationCancelled):
                    schedule.publish_cycle(None, "key", True, stop_requested=stop.is_set)
                commit.assert_not_called()
            stop.clear()
            with patch.object(publisher, "preview", return_value={"outage": False}), \
                    patch.object(publisher, "run_guarded", side_effect=lambda *a, **kw: stop.set()) as commit:
                self.assertTrue(schedule.publish_cycle(None, "key", True, stop_requested=stop.is_set))
                commit.assert_called_once()
            now = datetime(2026, 12, 22, 12, 5, tzinfo=schedule.ZONE)
            def interrupted():
                raise publisher.ObservationCancelled()
            schedule.attempt(now.isoformat(), publisher.HOME, interrupted, guarded=True, now=now)
            self.assertEqual(json.loads((publisher.HOME / ".guarded-scheduled-slot.json").read_bytes())["status"],
                             "interrupted")

    def test_guarded_main_enables_only_shadow_info(self):
        script = """
from unittest.mock import patch
import schedule

def attempt(*args, **kwargs):
    schedule.publisher.SHADOW_LOGGER.info("fixture shadow status")
    schedule.publisher.LOGGER.info("unrelated publisher info")
    stop.set()

stop = schedule.Event()
with (patch.dict(schedule.os.environ, {"PUBLISH_SCHEDULE_ENABLED": "1", "PUBLISH_SCHEDULE_MODE": "guarded"}),
      patch.object(schedule, "Event", return_value=stop),
      patch.object(schedule.publisher, "load_configuration"), patch.object(schedule, "attempt", attempt)):
    schedule.main()
"""
        result = subprocess.run([sys.executable, "-c", script], capture_output=True,
                                text=True, timeout=10, check=True)
        self.assertIn("fixture shadow status", result.stderr)
        self.assertNotIn("unrelated publisher info", result.stderr)

    def test_readback_failure_records_context_without_private_exception_text(self):
        private_url = "https://fixture.test/c/?token=do-not-log-this"
        errors = (
            URLError(TimeoutError(110, private_url)),
            HTTPError(private_url, 503, private_url, None, None),
            RuntimeError(private_url),
        )
        for error in errors:
            if isinstance(error, HTTPError):
                self.addCleanup(error.close)
            with self.subTest(error=type(error).__name__):
                with self.assertLogs(publisher.LOGGER, level="ERROR") as logs:
                    with self.assertRaises(type(error)) as caught:
                        with publisher.readback_stage("formal-subscription", "openclash"):
                            raise error
                self.assertIs(caught.exception, error)
                output = "\n".join(logs.output)
                self.assertIn("phase=formal-subscription target=openclash", output)
                self.assertIn(f"error={type(error).__name__}", output)
                self.assertNotIn(private_url, output)
                self.assertNotIn("token=", output)
                if isinstance(error, URLError) and not isinstance(error, HTTPError):
                    self.assertIn("reason=TimeoutError errno=110", output)
                if isinstance(error, HTTPError):
                    self.assertIn("status=503", output)

    def test_readback_success_does_not_log_an_error(self):
        with self.assertNoLogs(publisher.LOGGER, level="ERROR"):
            with publisher.readback_stage("formal-subscription", "openclash"):
                pass

    def test_geo_readback_error_identifies_the_actual_file(self):
        with TemporaryDirectory() as temporary:
            staging = Path(temporary)
            for name in validation.GEO.values():
                (staging / name).write_bytes(b"fixture")
            failure = URLError(TimeoutError(110, "private-url"))
            with patch.object(publisher.MANAGEMENT_HTTP, "open", side_effect=failure) as request:
                with self.assertLogs(publisher.LOGGER, level="ERROR") as logs:
                    with self.assertRaises(URLError) as caught:
                        publisher.verify_public_geo("https://fixture.test", staging)
            self.assertIs(caught.exception, failure)
            self.assertEqual(request.call_count, 1)
            self.assertIn("phase=formal-geodata target=GeoSite.dat", "\n".join(logs.output))

    def test_example_is_valid_and_duplicate_sources_are_rejected(self):
        with TemporaryDirectory() as temporary, patch.multiple(
            publisher, API=publisher.API, INVENTORY_CIDR=publisher.INVENTORY_CIDR,
            PREFIX=publisher.PREFIX, ROOT_DNS=publisher.ROOT_DNS, PC_TUN_MTU=publisher.PC_TUN_MTU,
            SOURCES=publisher.SOURCES,
        ):
            example = Path(__file__).with_name("publisher.example.json")
            self.assertEqual(publisher.load_configuration(example).domain, "home.example.org")
            path = Path(temporary) / "config.json"
            config = json.loads(example.read_bytes())
            config["sources"]["L"] = config["sources"]["D"]
            path.write_text(json.dumps(config))
            with self.assertRaisesRegex(ValueError, "Invalid D/L source mapping"):
                publisher.load_configuration(path)

    def test_due_slot_wraps_at_midnight_and_never_replays_an_older_slot(self):
        self.assertEqual(schedule.due_slot(datetime(2026, 1, 1, 16, 4, tzinfo=UTC)).isoformat(),
                         "2026-01-01T23:35:00+08:00")
        with TemporaryDirectory() as temporary:
            home = Path(temporary)
            calls = []
            schedule.attempt("2026-01-02T00:05", home, lambda: calls.append("first"))
            schedule.attempt("2026-01-02T00:05", home, lambda: calls.append("again"))
            (home / "pending-release.json").write_text("{}")
            schedule.attempt("2026-01-02T00:35", home, lambda: calls.append("blocked"))
            self.assertEqual(calls, ["first"])
            self.assertEqual(json.loads((home / ".scheduled-slot.json").read_bytes())["status"], "verified")

    def test_guarded_schedule_requires_a_verified_release_and_never_falls_back(self):
        self.assertEqual(schedule.due_slot(datetime(2026, 1, 1, 16, 4, tzinfo=UTC), guarded=True).isoformat(),
                         "2026-01-01T18:05:00+08:00")
        self.assertEqual(schedule.due_slot(datetime(2026, 1, 1, 16, 5, tzinfo=UTC), guarded=True).isoformat(),
                         "2026-01-02T00:05:00+08:00")
        with TemporaryDirectory() as temporary, patch.object(publisher, "HOME", Path(temporary)), \
                patch.object(publisher, "preview", return_value={"outage": False}) as preview, \
                patch.object(publisher, "run_guarded") as guarded, \
                patch.object(publisher, "run") as legacy:
            with self.assertRaisesRegex(RuntimeError, "verified native publication mode"):
                schedule.publish_cycle("settings", "key", True)
            preview.assert_not_called()
            (publisher.HOME / "guarded-release.json").write_text("{}")
            with self.assertRaisesRegex(RuntimeError, "verified native publication mode"):
                schedule.publish_cycle("settings", "key", False)
            self.assertTrue(schedule.publish_cycle("settings", "key", True))
            preview.assert_called_once_with("settings")
            guarded.assert_called_once_with("settings", "key", expected_candidate={"outage": False})
            legacy.assert_not_called()
            preview.return_value = {"outage": False, "degraded_sources": ["source-a"]}
            self.assertFalse(schedule.publish_cycle("settings", "key", True))
            preview.return_value = {"outage": False, "pokemon_present": False}
            self.assertEqual(schedule.publish_cycle("settings", "key", True), "verified_two_sources")
            slot = schedule.due_slot(datetime(2026, 1, 1, 22, 7, tzinfo=UTC), guarded=True)
            self.assertEqual(schedule.publish_cycle("settings", "key", True, slot=slot), "verified_two_sources")
            preview.assert_called_with("settings", native_after=slot.replace(minute=0), scheduled_slot=slot)

    def test_degraded_slot_retries_without_overriding_pending_native_write(self):
        start = datetime(2026, 1, 2, 0, 5, tzinfo=schedule.ZONE)
        with TemporaryDirectory() as temporary:
            home, visits = Path(temporary), []

            def run(minute, result):
                schedule.attempt(start.isoformat(), home, lambda: visits.append(minute) or result,
                                 guarded=True, now=start + timedelta(minutes=minute))

            run(0, False)
            run(29, False)
            pending = home / "pending-release.json"
            pending.touch()
            run(30, True)
            pending.unlink()
            run(31, True)
            run(61, True)
            self.assertEqual(visits, [0, 31])

    def test_verified_two_sources_is_terminal_for_its_slot_and_records_round(self):
        start = datetime(2026, 1, 2, 0, 5, tzinfo=schedule.ZONE)
        with TemporaryDirectory() as temporary:
            home = Path(temporary)
            (home / "guarded-release.json").write_text('{"round":123,"pokemon_present":false}')
            with patch("schedule.publisher.run_guarded"):
                schedule.attempt(start.isoformat(), home, lambda: "verified_two_sources", guarded=True, now=start)
            with patch("schedule.publisher.run_guarded") as publish:
                schedule.attempt(start.isoformat(), home, publish, guarded=True,
                                 now=start + timedelta(hours=1))
                publish.assert_not_called()
            record = json.loads((home / ".guarded-scheduled-slot.json").read_bytes())
            self.assertEqual((record["status"], record["round"]), ("verified_two_sources", 123))

    def test_waiting_for_native_census_retries_earlier_than_a_real_publication_failure(self):
        start = datetime(2026, 1, 2, 0, 5, tzinfo=schedule.ZONE)
        with TemporaryDirectory() as temporary:
            home = Path(temporary)
            def waiting():
                raise publisher.NativeUnlockPending("still running")
            schedule.attempt(start.isoformat(), home, waiting, guarded=True, now=start)
            self.assertEqual(json.loads((home / ".guarded-scheduled-slot.json").read_bytes())["status"],
                             "waiting_native")
            schedule.attempt(start.isoformat(), home, lambda: True, guarded=True,
                             now=start + timedelta(minutes=5))
            self.assertEqual(json.loads((home / ".guarded-scheduled-slot.json").read_bytes())["status"],
                             "verified")

    def test_long_failures_cool_down_from_the_actual_end(self):
        start = datetime(2026, 1, 2, 0, 5, tzinfo=schedule.ZONE)
        finished = start + timedelta(minutes=40)
        for error, delay in ((publisher.NativeUnlockPending("still running"), 5), (RuntimeError("failed"), 30)):
            with self.subTest(delay=delay), TemporaryDirectory() as temporary:
                home = Path(temporary)

                def fails():
                    raise error

                schedule.attempt(start.isoformat(), home, fails, guarded=True, now=start, clock=lambda: finished)
                marker = home / ".guarded-scheduled-slot.json"
                self.assertEqual(json.loads(marker.read_bytes())["retry_after"],
                                 (finished + timedelta(minutes=delay)).isoformat())

    def test_stability_wait_releases_lock_and_retries_only_at_finished_round_deadline(self):
        start = datetime(2026, 1, 2, 0, 5, tzinfo=schedule.ZONE)
        with TemporaryDirectory() as temporary:
            home = Path(temporary)
            def waiting():
                raise publisher.StabilityPending(int((start + timedelta(minutes=7)).timestamp() * 1000))
            schedule.attempt(start.isoformat(), home, waiting, guarded=True, now=start)
            marker = json.loads((home / ".guarded-scheduled-slot.json").read_bytes())
            self.assertEqual(marker["status"], "waiting_stability")
            with patch("schedule.fcntl.flock", wraps=schedule.fcntl.flock) as lock:
                schedule.attempt(start.isoformat(), home, lambda: self.fail("early round"),
                                 guarded=True, now=start + timedelta(minutes=6))
                lock.assert_called_once()
            schedule.attempt(start.isoformat(), home, lambda: True, guarded=True,
                             now=start + timedelta(minutes=7))
            self.assertEqual(json.loads((home / ".guarded-scheduled-slot.json").read_bytes())["status"], "verified")

    def test_changed_bytes_and_new_worker_cannot_reuse_result(self):
        for change in ("configuration", "geo", "worker"):
            with self.subTest(change=change), TemporaryDirectory() as temporary:
                directory = Path(temporary) / "run-fixture"
                directory.mkdir()
                for geo in validation.GEO.values():
                    (directory / geo).write_bytes(b"fixture")
                seen = ["worker"]

                def serve(_, directory=directory, change=change, seen=seen):
                    request, = directory.glob("*.request")
                    job = json.loads(request.read_bytes())
                    validation.emit(request.with_suffix(".result"), {"job": job, "passed": True})
                    if change == "worker":
                        seen[0] = "replacement"
                    else:
                        f = job["profile"] if change == "configuration" else "GeoIP.dat"
                        (directory / f).write_text("changed")

                with (
                    patch.multiple(validation, sleep=serve, live_worker=lambda _, seen=seen: seen[0]),
                    self.assertRaisesRegex(RuntimeError, "stopped or restarted|did not match"),
                ):
                    validation.check_core(directory, "openclash", "preflight", b"fixture")

    def test_confirmed_cleanup_is_not_a_failed_or_repeatable_slot(self):
        now = datetime(2026, 12, 30, 6, 5, tzinfo=schedule.ZONE)
        with TemporaryDirectory() as temporary:
            home = Path(temporary)
            def confirmed():
                raise publisher.ConfirmedCleanupPending({"round": 42, "batch": "fixture"})
            schedule.attempt(now.isoformat(), home, confirmed, guarded=True, now=now)
            record = json.loads((home / ".guarded-scheduled-slot.json").read_bytes())
            self.assertEqual(record["status"], "confirmed_cleanup_pending")
            self.assertEqual((record["round"], record["batch"]), (42, "fixture"))
            schedule.attempt(now.isoformat(), home, lambda: self.fail("confirmed slot replay"),
                             guarded=True, now=now + timedelta(hours=1))
            (home / "pending-release.json").write_text("{}")
            later = now + timedelta(hours=6)
            schedule.attempt(later.isoformat(), home, lambda: self.fail("unsettled pending"),
                             guarded=True, now=later)


if __name__ == "__main__":
    unittest.main()
