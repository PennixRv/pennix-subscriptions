import hashlib
import io
import os
import socket
import subprocess
import sys
import unittest
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
from unittest.mock import patch

import source_fetch
from node_probe import (
    DOWNLOAD_BLOCK,
    ExitProbe,
    Throughput,
    collect_round,
    epoch_ms,
    domain_entry,
    exit_probe,
    explicit_paths,
    health_probe,
    ipv4_probe_paths,
    measure_download,
    retry_client_checks,
    sample_speed,
    speed_band,
    speed_evidence,
    supplement_chatgpt,
    validate_settings,
    verified_ipv4_proxies,
)
from qualification import HOUR, Observation
from source_fetch import owns_listener

NODE = {"name": "main", "server": "192.0.2.1", "port": 443, "type": "ss",
        "client-fingerprint": "chrome"}


class Download(io.BytesIO):
    status = 200

    def __init__(self, contents):
        super().__init__(contents)
        self.length = len(contents)

    def getheader(self, name, default=None):
        return default


class ProbeTest(unittest.TestCase):
    def test_stop_after_dns_or_connect_does_not_start_http(self):
        from threading import Event
        from unittest.mock import Mock
        from node_probe import ObservationCancelled
        address = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))
        for boundary in ("dns", "connect"):
            stopped = Event()
            transport = Mock()
            def resolve(*args):
                if boundary == "dns":
                    stopped.set()
                return [address]
            if boundary == "connect":
                transport.connect.side_effect = lambda *args: stopped.set()
            with (self.subTest(boundary=boundary), ExitStack() as stack,
                  patch.object(source_fetch, "resolve", side_effect=resolve),
                  patch.object(source_fetch.socket, "socket", return_value=transport)):
                connection = source_fetch.bound_connection(
                    SimpleNamespace(), stack, monotonic() + 5,
                    stop_requested=stopped.is_set, cancelled=ObservationCancelled)
                with self.assertRaises(ObservationCancelled):
                    connection._create_connection(("fixture.test", 443), 5, None)
                if boundary == "dns":
                    transport.connect.assert_not_called()
                else:
                    transport.close.assert_called_once()

    def test_elapsed_deadline_rejects_late_success_even_before_timer_callback(self):
        timer = SimpleNamespace(start=lambda: None, cancel=lambda: None, join=lambda: None)
        with patch.object(source_fetch, "Timer", return_value=timer), \
                patch.object(source_fetch, "monotonic", side_effect=[1, 4]):
            with self.assertRaises(TimeoutError):
                with source_fetch.interrupt_at(SimpleNamespace(), 3, TimeoutError):
                    pass

    def test_stop_after_first_dns_result_does_not_start_second_query(self):
        import node_probe
        stopped = False

        def resolve(*args):
            nonlocal stopped
            stopped = True
            return False

        with patch.object(node_probe, "address_available", side_effect=resolve) as query:
            with self.assertRaises(node_probe.ObservationCancelled):
                domain_entry("fixture.test", stop_requested=lambda: stopped)
        query.assert_called_once()

    def test_main_success_wins_over_backup_and_backup_error_does_not_erase_main_history(self):
        paths = {"A": ([NODE], "a")}
        settings = {"url": "https://main.test", "count": 1, "size": 1024, "budget": 3072,
                    "timeout": 5, "sha256": "a" * 64, "minimum_seconds": 1,
                    "backups": [{"url": "https://backup.test", "sha256": "b" * 64}]}
        good = Throughput(1024, 2, True)
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", side_effect=[good, good]),
              patch("node_probe.epoch_ms", return_value=2 * HOUR)):
            state = {}
            sample_speed(paths, {"a"}, settings, state)
            self.assertEqual(state["a"]["target"], 0)
        for reason in ("wrong_payload", "transport_failure", "measurement_bytes_too_small"):
            state = {"a": {"target": 0, "valid_at": HOUR, "valid_rate": 512, "band": 9}}
            with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
                  patch("node_probe.measure_download", side_effect=[
                      Throughput(0, 0, False, "response_timeout"), Throughput(0, 0, False, reason)]),
                  patch("node_probe.epoch_ms", return_value=2 * HOUR)):
                sample_speed(paths, {"a"}, settings, state)
            self.assertEqual((state["a"]["target"], state["a"]["valid_at"]), (0, HOUR))
            self.assertIsNotNone(speed_evidence(state["a"], 2 * HOUR))

    def test_stop_after_first_reflector_does_not_start_the_second(self):
        from threading import Event
        from node_probe import ObservationCancelled
        stop = Event()
        reply = Download(b"ip=8.8.8.8\nloc=SG\n")
        def request(*args, **kwargs):
            stop.set()
            return nullcontext(reply)
        with patch("node_probe.response", side_effect=request) as response:
            with self.assertRaises(ObservationCancelled):
                exit_probe({"trace": "trace", "json": "json"}, None, 6, stop_requested=stop.is_set)
            response.assert_called_once()

    def test_cancelled_observation_starts_no_dns_or_network_work(self):
        from node_probe import ObservationCancelled, collect_node
        with patch("node_probe.domain_entry") as dns, patch("node_probe.core_tunnel") as core:
            with self.assertRaises(ObservationCancelled):
                collect_round([NODE], {}, {}, stop_requested=lambda: True)
            with self.assertRaises(ObservationCancelled):
                collect_node("main", [NODE], "id", {"_stop_requested": lambda: True}, 1)
            dns.assert_not_called()
            core.assert_not_called()

    def test_chatgpt_supplement_budgets_twenty_four_attempts_without_admitting_backup_only(self):
        controls = ["https://ordinary1.test/", "https://ordinary2.test/"]
        common, backup = "https://common.test/", "https://backup.test/"
        settings = {"health": controls, "chatgpt": {"common": common, "backup": backup},
                    "timeout": 6, "concurrency": 8}
        paths = {f"{s}{i}": ([NODE], f"{s}{i}") for s in ("D", "L", "Pokemon") for i in range(4)}
        ready = {s: [f"{s}{i}" for i in range(4)] for s in ("D", "L", "Pokemon")}
        for after_failed in (False, True):
            rows = {i: {"states": dict.fromkeys(controls, "success"), "client_ready": [],
                        "client_checks": {common: ("http_403", None)}} for i in paths}
            observations = []
            for i in paths:
                country = "US" if i.startswith("D") else "SG"
                observations.extend([Observation(i, "health", 10, 10, "success"),
                                     Observation(i, "exit", 10, 10, "success", country,
                                                 exit_checks=dict.fromkeys(("trace", "json"), country))])
            calls = []

            def request(url, port, timeout, *, method):
                calls.append((url, port, method))
                reply = Download(b"")
                reply.status = (403 if (port == "D0" and url == common
                                        or after_failed and port is None and len(calls) >= 21) else 204)
                return nullcontext(reply)

            with (patch("node_probe.core_tunnel", side_effect=lambda cfg: nullcontext(cfg["rules"][0][6:])),
                  patch("node_probe.response", side_effect=request)):
                supplement_chatgpt(paths, settings, rows, observations, ready, 60)
            if not after_failed:
                self.assertEqual(len(calls), 24)
                self.assertEqual({port for _, port, _ in calls if port is not None},
                                 {"D0", "L0", "Pokemon0", "D1", "L1", "Pokemon1", "D2", "L2"})
                self.assertEqual(rows["L0"]["client_ready"], [common])
                self.assertEqual(rows["D0"]["chatgpt_backup"][0], "success")
            else:
                self.assertTrue(all(not value["client_ready"] for value in rows.values()))
            self.assertFalse(rows["D0"]["client_ready"])

    def test_address_resolution_timeout_waits_for_worker_exit(self):
        with TemporaryDirectory() as temporary:
            worker = Path(temporary) / "resolver"
            pid = worker.with_suffix(".pid")
            worker.write_text(f"#!/bin/sh\necho $$ > '{pid}'\nexec sleep 10\n")
            worker.chmod(0o700)
            started = monotonic()
            with (patch.object(source_fetch, "sys", SimpleNamespace(executable=str(worker))),
                  self.assertRaises(TimeoutError)):
                source_fetch.resolve("fixture.test", 443, socket.AF_UNSPEC, started + 0.3)
            self.assertLess(monotonic() - started, 1)
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)

    def test_exit_reflectors_distinguish_country_consensus_from_ip_consensus(self):
        targets = {"trace": "https://trace.test", "json": "https://geo.test"}
        trace = b"ip=8.8.8.8\nloc=US\ncolo=SIN\n"
        for geo, expected in (
            (b'{"ip":"8.8.8.8","country_code":"US","success":true}', ("success", "US", "8.8.8.8")),
            (b'{"ip":"8.8.8.8","country_code":"SG","success":true}', ("failed", None, None)),
            (b'{"ip":"2606:4700::1","country_code":"US","success":true}', ("success", "US", None)),
            (b'{"ip":"8.8.8.8","country_code":"US","success":false}', ("unknown", "US", None)),
        ):
            with (self.subTest(geo=geo),
                  patch("node_probe.response", side_effect=[Download(trace), Download(geo)]) as request):
                result = exit_probe(targets, 3000, 4)
                self.assertEqual((result.result, result.country, result.ip), expected)
                self.assertEqual([call.args[1] for call in request.call_args_list], [3000, 3000])
        with patch("node_probe.response", return_value=Download(b"ip=192.0.2.5\nloc=US\n")):
            self.assertIsNone(exit_probe(targets, 3000, 4).country)

    def test_exit_checks_second_source_after_first_rate_limit(self):
        limited = Download(b"rate limited")
        limited.status = 429
        geo = Download(b'{"ip":"8.8.8.8","country_code":"US","success":true}')
        with patch("node_probe.response", side_effect=[limited, geo]) as request:
            result = exit_probe({"trace": "trace", "json": "geo"}, 3000, 4)
        self.assertEqual(result.checks, {"trace": "http_429", "json": "US"})
        self.assertEqual((result.country, result.ip, request.call_count), ("US", None, 2))

    def test_loopback_probe_listener_belongs_to_expected_process(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            self.assertFalse(owns_listener(os.getpid(), port))
            listener.listen()
            self.assertTrue(owns_listener(os.getpid(), port))
            code = ("from source_fetch import owns_listener; import os;"
                    f"assert not owns_listener(os.getpid(), {port})")
            subprocess.run([sys.executable, "-c", code], check=True, timeout=5)

    def test_exact_path_graph_detects_changed_fingerprint_and_dialer(self):
        child = NODE | {"name": "child", "dialer-proxy": "main"}
        paths = explicit_paths([NODE, child])
        self.assertEqual(paths["child"][0], [NODE, child])
        changed = explicit_paths([NODE | {"client-fingerprint": "firefox"}, child])
        self.assertNotEqual(paths["child"][1], changed["child"][1])
        self.assertEqual(explicit_paths([child]), {})
        self.assertEqual(explicit_paths([NODE | {"dialer-proxy": "child"}, child]), {})

    def test_dns_requires_confirmed_absence_of_ipv4_and_positive_ipv6(self):
        ipv4, ipv6 = socket.AF_INET, socket.AF_INET6
        for answers, expected in (
            ({ipv4: [object()]}, "ipv4_candidate"),
            ({ipv4: socket.gaierror(socket.EAI_NONAME, "no address"), ipv6: [object()]}, "ipv6_only_dns"),
            ({ipv4: socket.gaierror(socket.EAI_AGAIN, "temporary failure"), ipv6: [object()]}, "unconfirmed_dns"),
            ({ipv4: socket.gaierror(socket.EAI_NONAME, "no address"), ipv6: []}, "unconfirmed_dns"),
        ):
            def resolve(host, port, family, deadline, answers=answers):
                value = answers[family]
                if isinstance(value, Exception):
                    raise value
                return value

            with self.subTest(expected=expected), patch("node_probe.resolve", side_effect=resolve):
                self.assertEqual(domain_entry("dns.test"), expected)
        with patch("node_probe.address_available", side_effect=[False, True, True]):
            self.assertEqual(domain_entry("dns.test"), "unconfirmed_dns")

    def test_ipv4_probe_pins_only_first_hop_and_excludes_hard_ipv6_entries(self):
        front = NODE | {"server": "dual.test", "ip-version": "ipv6-prefer"}
        child = NODE | {"name": "child", "server": "2001:db8::2", "dialer-proxy": "main"}
        nodes = [front, child, NODE | {"name": "literal", "server": "[2001:db8::1]"},
                 NODE | {"name": "config", "server": "dual.test", "ip-version": "ipv6"},
                 NODE | {"name": "dns", "server": "v6.test"},
                 NODE | {"name": "unconfirmed", "server": "temporary.test"},
                 NODE | {"name": "mapped", "server": "::ffff:192.0.2.2"}]
        states = {"dual.test": "ipv4_candidate", "v6.test": "ipv6_only_dns",
                  "temporary.test": "unconfirmed_dns"}
        paths = explicit_paths(nodes)
        with patch("node_probe.domain_entry", side_effect=lambda host, _: states[host]) as resolve:
            eligible, counts = ipv4_probe_paths(paths, 2)
        self.assertEqual(set(eligible), {"main", "child", "unconfirmed", "mapped"})
        self.assertEqual(counts["ipv6_only_dns"], 1)
        self.assertEqual(resolve.call_count, 3)
        self.assertEqual(eligible["child"], ([front | {"ip-version": "ipv4"}, child], paths["child"][1]))
        self.assertEqual(front["ip-version"], "ipv6-prefer")

    def test_ipv6_only_transition_revokes_even_old_ipv4_proof_during_outage(self):
        blocked = NODE | {"name": "newly-v6", "server": "only6.test"}
        maybe = NODE | {"name": "temporary", "server": "transient.test"}
        old = NODE | {"name": "before-policy"}
        proxies = [blocked, maybe, old]
        paths = explicit_paths(proxies)
        now = 24 * HOUR
        previous = {"ipv4_verified": {paths[n][1]: now - HOUR for n in ("newly-v6", "temporary")},
                    "records": [{"identity": ident, "metric": "health", "observed_at": now - HOUR}
                                for _, ident in paths.values()]}
        dns = {"only6.test": "ipv6_only_dns", "transient.test": "unconfirmed_dns"}
        with (patch("node_probe.domain_entry", side_effect=lambda host, _: dns[host]),
              patch("node_probe.epoch_ms", return_value=now),
              patch("node_probe.controlled_targets", return_value=[]),
              patch("node_probe.collect_node") as collect):
            record = collect_round(proxies, {"health": ["a", "b"], "concurrency": 1, "timeout": 3}, previous)
        self.assertTrue(record["outage"])
        collect.assert_not_called()
        self.assertEqual(verified_ipv4_proxies(proxies, record["ipv4_verified"], now), [maybe])
        self.assertEqual(verified_ipv4_proxies(proxies, record["ipv4_verified"], now + 12 * HOUR), [])

    def test_formal_speed_needs_expected_bytes_and_window(self):
        payload = b"example chunk" * 128
        digest = hashlib.sha256(payload).hexdigest()

        @contextmanager
        def fake(url, port, timeout, tls, headers):
            self.assertEqual(port, 3000)
            self.assertEqual(headers, {})
            yield Download(payload)

        with patch("node_probe.response", fake), patch("node_probe.monotonic", side_effect=[1, 3]):
            self.assertEqual(measure_download("https://fixture.test", 3000, 4, len(payload), digest, 1),
                             Throughput(len(payload), 2, True))
        with patch("node_probe.response", fake), patch("node_probe.monotonic", side_effect=[1, 3]):
            self.assertFalse(measure_download("https://fixture.test", 3000, 4, len(payload), "a" * 64, 1).valid)
        with patch("node_probe.response", fake), patch("node_probe.monotonic", side_effect=[1, 1.5]):
            self.assertFalse(measure_download("https://fixture.test", 3000, 4, len(payload), digest, 1).valid)

    def test_health_rate_limit_is_not_a_node_failure(self):
        with patch("node_probe.small_probe", return_value=(429, 0.5)):
            self.assertEqual(health_probe(["https://health.test"], 3000, 3),
                             ("unknown", None, {"https://health.test": "unknown"}))

    def test_health_confirms_transport_failure_on_both_targets_before_exclusion(self):
        p, b = targets = ["https://primary.test", "https://backup.test"]
        for retry, result in (
            ([TimeoutError(), (204, 0.2), (204, 0.3), (204, 0.4)],
             ("success", (b, 0.3), {p: "failed", b: "success"})),
            ([TimeoutError(), (429, 0.2)], ("unknown", None, {p: "failed", b: "unknown"})),
            ([TimeoutError(), TimeoutError()], ("failed", None, dict.fromkeys(targets, "failed"))),
        ):
            with self.subTest(result=result[0]), patch(
                "node_probe.small_probe", side_effect=[TimeoutError(), TimeoutError(), *retry],
            ) as probe:
                self.assertEqual(health_probe(targets, 3000, 3), result)
                self.assertEqual([call.args[0] for call in probe.call_args_list[:4]], [p, b, p, b])
                self.assertEqual(probe.call_count, 2 + len(retry))
        with patch("node_probe.small_probe", side_effect=TimeoutError) as probe:
            self.assertEqual(health_probe([p], 3000, 3), ("failed", None, {p: "failed"}))
            probe.assert_called_once_with(p, 3000, 3)

    def test_latency_uses_primary_median_and_records_backup_separately(self):
        targets = ["https://primary.test", "https://backup.test"]
        with patch("node_probe.small_probe", side_effect=[(204, 0.9), (204, 0.01), (204, 0.2), (204, 0.3)]) as run:
            self.assertEqual(health_probe(targets, 3000, 3),
                             ("success", (targets[0], 0.3), dict.fromkeys(targets, "success")))
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             [targets[0], targets[1], targets[0], targets[0]])
        with patch("node_probe.small_probe", side_effect=[TimeoutError(), (204, 0.01), (204, 0.2), (204, 0.3)]):
            self.assertEqual(health_probe(targets, 3000, 3),
                             ("success", (targets[1], 0.2), {targets[0]: "failed", targets[1]: "success"}))

    def test_range_download_requires_the_pinned_total_size(self):
        payload = b"example"
        digest = hashlib.sha256(payload).hexdigest()

        class RangeDownload(Download):
            status = 206

            def getheader(self, name, default=None):
                return "bytes 0-6/40" if name == "Content-Range" else default

        @contextmanager
        def fake(url, port, timeout, tls, headers):
            self.assertEqual(headers, {"Range": "bytes=0-6"})
            yield RangeDownload(payload)

        with patch("node_probe.response", fake), patch("node_probe.monotonic", side_effect=[1, 3]):
            self.assertTrue(measure_download("https://fixture.test", 3000, 4, 7, digest, 1, file_size=40).valid)
            self.assertEqual(measure_download("https://fixture.test", 3000, 4, 7, digest, 1, file_size=41).reason,
                             "unexpected_response")

    def test_timed_download_ignores_data_read_after_deadline(self):
        sample = b"X" * DOWNLOAD_BLOCK
        digest = hashlib.sha256(sample).hexdigest()
        with (patch("node_probe.response", return_value=nullcontext(Download(sample * 3))),
              patch("node_probe.monotonic", side_effect=[10, 10.9, 11.1])):
            result = measure_download("https://fixture.test", 3000, 4, 3 * DOWNLOAD_BLOCK,
                                      window_seconds=1, minimum_bytes=DOWNLOAD_BLOCK, block_sha256=[digest] * 3)
        self.assertEqual(result, Throughput(DOWNLOAD_BLOCK, 1, True, "window_completed"))

    def test_round_with_failed_control_retains_success_but_not_false_node_failure(self):
        expected = lambda name, path, identity, settings, started: (
            [Observation(identity, "health", started, started, "success")], ("a", 0.1),
            {"a": "success", "b": "failed"}, {"a": ("success", 0.1)},
        )
        with (patch("node_probe.controlled_targets", side_effect=[["a", "b"], ["a"]]),
              patch("node_probe.client_health_passes", side_effect=[True, True, False]),
              patch("node_probe.collect_node", side_effect=expected)):
            result = collect_round([NODE], {"concurrency": 1, "health": ["a", "b"], "timeout": 3}, {})
        self.assertTrue(result["outage"])
        self.assertEqual(result["records"][0]["result"], "success")
        self.assertEqual(result["health_controls"], ["a"])
        self.assertEqual(result["client_health_controls"], [])
        self.assertEqual(next(iter(result["health_endpoints"].values())),
                         {"observed_at": result["round"], "states": {"a": "success", "b": "unknown"},
                          "client_checks": {"a": ("success", 0.1)}, "client_ready": ["a"]})
        self.assertEqual(verified_ipv4_proxies([NODE], result["ipv4_verified"], result["census_completed"]), [NODE])

    def test_health_only_warmup_keeps_head_checks_without_exit_or_throughput(self):
        def collect(name, path, identity, settings, started):
            self.assertNotIn("exit", settings)
            self.assertNotIn("speed", settings)
            self.assertEqual(settings["client_health"], ["a", "b"])
            return ([Observation(identity, "health", started, started, "success")],
                    ("a", 0.1), {"a": "success", "b": "success"},
                    {"a": ("success", 0.1), "b": ("success", 0.1)})
        settings = {"concurrency": 1, "health": ["a", "b"], "timeout": 3,
                    "exit": {"trace": "fixture"}, "speed": {"size": 65536}}
        with (patch("node_probe.controlled_targets", return_value=["a", "b"]),
              patch("node_probe.client_health_passes", return_value=True),
              patch("node_probe.collect_node", side_effect=collect),
              patch("node_probe.sample_speed") as speed):
            record = collect_round([NODE], settings, {}, health_only=True)
        self.assertFalse(record["outage"])
        speed.assert_not_called()
        self.assertIn("exit", settings)
        self.assertIn("speed", settings)

    def test_fixed_client_target_is_measured_when_direct_head_is_unavailable(self):
        node = NODE | {"server": "192.0.2.10"}
        target = "https://fixed.test/check"
        settings = {"health": ["a", "b"], "concurrency": 1, "timeout": 3}
        for answer in (("success", 0.1), ("http_403", None)):
            with (
                self.subTest(answer=answer),
                patch("node_probe.controlled_targets", return_value=settings["health"]),
                patch("node_probe.client_health_passes", side_effect=lambda url, *_: url != target),
                patch("node_probe.core_tunnel", return_value=nullcontext(8111)),
                patch("node_probe.health_probe", return_value=("success", ("a", 0.1),
                                                               {"a": "success", "b": "success"})),
                patch("node_probe.client_health", return_value=answer) as probe,
            ):
                result = collect_round([node], settings, {}, client_target=target)
                probe.assert_any_call(target, 8111, 3)
                self.assertEqual(result["client_head_control"], {"before": False, "after": False})
                row = next(iter(result["health_endpoints"].values()))
                self.assertEqual(row["client_checks"][target], answer)
                self.assertEqual(target in row["client_ready"], answer[0] == "success")

    def test_dasho_retry_keeps_controls_and_does_not_overturn_explicit_failure(self):
        target = "a"
        settings = {"health": ["a", "b"], "timeout": 5, "concurrency": 2, "exit": {}}
        paths = {name: ([NODE], name) for name in ("recover", "not_204", "country_conflict")}
        endpoints = {name: {"states": {"a": "success", "b": "success"}, "client_ready": [],
                            "client_checks": {"a": (result, None)}}
                     for name, result in (("recover", "timeout"), ("not_204", "http_403"),
                                          ("country_conflict", "timeout"))}
        records = [Observation(name, "exit", 10, 11, result, country)
                   for name, result, country in (("recover", "unknown", "US"),
                                                  ("not_204", "success", "US"),
                                                  ("country_conflict", "failed", None))]
        with (patch("node_probe.sleep") as wait,
              patch("node_probe.controlled_targets", return_value=settings["health"]),
              patch("node_probe.client_health_passes", return_value=True),
              patch("node_probe.client_health", return_value=("success", .02)) as head,
              patch("node_probe.core_tunnel", return_value=nullcontext(42)),
              patch("node_probe.exit_probe", return_value=ExitProbe("success", "US", None, {}))):
            retry_client_checks(paths, settings, 10, endpoints, records, target, set(paths))
        wait.assert_called_once_with(12)
        head.assert_called_once_with("a", 42, 5)
        self.assertEqual(endpoints["recover"]["client_ready"], ["a"])
        self.assertEqual(endpoints["recover"]["first_exit"]["observed_at"], 11)
        self.assertEqual([(r.identity, r.result) for r in records[3:]], [("recover", "success")])

    def test_liangxin_retries_transient_head_and_exit_without_overturning_explicit_negatives(self):
        settings = {"health": ["a", "b"], "timeout": 5, "concurrency": 1, "exit": {}}
        cases = (("rate_limited", "success", "unknown", "SG", "http_429"),
                 ("both_transient", "timeout", "unknown", "SG", "http_429"),
                 ("head_timeout", "timeout", "success", "SG", "SG"),
                 ("wrong_country", "timeout", "unknown", "US", "http_429"),
                 ("head_forbidden", "http_403", "unknown", "SG", "http_429"))
        paths = {k: ([NODE], k) for k, *_ in cases}
        endpoints = {k: {"client_checks": {"a": (head, .02 if head == "success" else None)},
                         "client_ready": ["a"] if head == "success" else []}
                     for k, head, *_ in cases}
        records = [Observation(k, "exit", 10, 11, result, country,
                               exit_checks={"trace": country, "json": reflected})
                   for k, _, result, country, reflected in cases]
        with (patch("node_probe.sleep"),
              patch("node_probe.controlled_targets", return_value=settings["health"]),
              patch("node_probe.client_health_passes", return_value=True),
              patch("node_probe.core_tunnel", return_value=nullcontext(42)),
              patch("node_probe.client_health", return_value=("success", .03)) as head,
              patch("node_probe.exit_probe", return_value=ExitProbe("success", "SG", None, {
                  "trace": "SG", "json": "SG"})) as exit_probe):
            retry_client_checks(paths, settings, 10, endpoints, records, "a", set(), set(paths))
        self.assertEqual(head.call_count, 2)
        self.assertEqual(exit_probe.call_count, 2)
        self.assertEqual([(r.identity, r.result) for r in records[len(cases):]],
                         [("rate_limited", "success"), ("both_transient", "success")])
        self.assertEqual({k for k, row in endpoints.items() if "client_retry" in row},
                         {"both_transient", "head_timeout"})

    def test_download_attempts_with_invalid_results_still_rotate(self):
        paths = {"A": ([NODE], "a"), "B": ([NODE], "b")}
        settings = {"url": "https://speed.test", "count": 2, "size": 1024, "budget": 1024,
                    "timeout": 5, "sha256": "a" * 64, "minimum_seconds": 1}
        state = {}
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", return_value=Throughput(0, 0, False)) as measure,
              patch("node_probe.epoch_ms", side_effect=[100, 200])):
            sample_speed(paths, {"a", "b"}, settings, state)
            self.assertEqual(set(state), {"a"})
            sample_speed(paths, {"a", "b"}, settings, state)
        self.assertEqual(measure.call_count, 2)
        self.assertEqual(set(state), {"a", "b"})
        self.assertFalse(any(row["valid"] for row in state.values()))

    def test_backup_download_uses_spare_budget_after_primary_coverage(self):
        paths = {"A": ([NODE], "a"), "B": ([NODE], "b")}
        settings = {"url": "https://main.test", "count": 2, "size": 1024, "budget": 3072,
                    "timeout": 5, "sha256": "a" * 64, "minimum_seconds": 1,
                    "backups": [{"url": "https://backup.test", "sha256": "b" * 64}]}
        good = Throughput(1024, 2, True)
        broken = Throughput(0, 0, False, "transport_failure")
        state = {}
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", side_effect=[broken, good, good]) as measure):
            sample_speed(paths, {"a", "b"}, settings, state)
        self.assertEqual([c.args[0] for c in measure.call_args_list],
                         ["https://main.test", "https://main.test", "https://backup.test"])
        self.assertEqual([state[key]["target"] for key in ("a", "b")], [1, 0])
        self.assertEqual(state["a"]["attempts"], ["transport_failure", ""])

    def test_capped_speed_retests_same_window_without_spending_backup_reserve(self):
        size = 2 * DOWNLOAD_BLOCK
        narrow = ["a" * 64] * 2
        wide = ["a" * 64] * 4
        paths = {"A": ([NODE], "a"), "B": ([NODE], "b")}
        settings = {"url": "https://main.test", "count": 2, "size": size, "budget": size * 5,
                    "timeout": 5, "window_seconds": 2, "minimum_bytes": DOWNLOAD_BLOCK,
                    "block_sha256": narrow, "retest_block_sha256": wide,
                    "backups": [{"url": "https://backup.test", "block_sha256": narrow}]}
        good = Throughput(DOWNLOAD_BLOCK, 2, True)
        cap = Throughput(size, 1, False, "byte_cap_reached")
        bigger_cap = Throughput(2 * size, 1.8, False, "byte_cap_reached")
        state = {}
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", side_effect=[cap, good, bigger_cap, good]) as measure):
            sample_speed(paths, {"a", "b"}, settings, state)
        self.assertEqual([c.args[3] for c in measure.call_args_list], [size, size, 2 * size, size])
        self.assertEqual([c.kwargs["window_seconds"] for c in measure.call_args_list], [2] * 4)
        self.assertEqual(state["a"]["lower_rate"], size)
        self.assertFalse(state["a"]["valid"])
        self.assertEqual(state["b"]["target"], 0)

    def test_one_speed_spike_does_not_raise_existing_band(self):
        paths = {"A": ([NODE], "a")}
        settings = {"url": "https://speed.test", "count": 1, "size": 1024, "budget": 1024,
                    "timeout": 5, "sha256": "a" * 64, "minimum_seconds": 1}
        slow = Throughput(1024, 4, True)
        fast = Throughput(1024, 1, True)
        failure = Throughput(0, 0, False, "response_timeout")
        state = {}
        with (patch("node_probe.core_tunnel", return_value=nullcontext(100)),
              patch("node_probe.measure_download", side_effect=[slow, failure, fast, fast, slow])):
            for expected in (9, 9, 9, 11, 9):
                sample_speed(paths, {"a"}, settings, state)
                self.assertEqual(state["a"]["band"], expected)
        self.assertEqual(state["a"]["valid_rate"], 256)

    def test_speed_response_failure_preserves_original_expiry_but_bad_payload_does_not(self):
        sample = {"observed_at": 47 * HOUR, "valid": False, "duration": 0,
                  "target": 1, "reason": "response_timeout", "valid_at": HOUR, "valid_rate": 500, "band": 9}
        self.assertEqual(speed_evidence(sample, 48 * HOUR), (1, 9, 500, HOUR))
        self.assertIsNone(speed_evidence(sample, 49 * HOUR))
        self.assertIsNone(speed_evidence(sample | {"reason": "wrong_payload"}, 48 * HOUR))
        self.assertIsNone(speed_evidence(sample | {"transient_streak": 2}, 48 * HOUR))
        valid = sample | {"valid": True, "duration": 2, "payload_bytes": 50, "band": 5}
        self.assertEqual(speed_evidence(valid, 48 * HOUR), (1, 5, 25, 47 * HOUR))

    def test_single_primary_uses_only_head_and_json_without_controls(self):
        primary = "https://primary.test/generate_204"
        geo = "https://geo.test/"
        settings = validate_settings({"primary": primary, "exit": {"json": geo},
                                      "timeout": 6, "concurrency": 1}, regional=True)
        identity = explicit_paths([NODE])["main"][1]
        for status in (204, 403, 429, "transport", "retry_head", "retry_exit"):
            calls = []
            def request(url, port, timeout, *, method="GET"):
                calls.append((url, port, method))
                if status == "transport":
                    raise OSError("unavailable")
                reply = Download(b'{"ip":"8.8.8.8","country_code":"SG","success":true}')
                reply.status = status if url == primary and isinstance(status, int) else 204 if url == primary else 200
                if status == "retry_head" and len(calls) == 1:
                    reply.status = 429
                if status == "retry_exit" and len(calls) == 2:
                    reply.status = 429
                return nullcontext(reply)
            prior = epoch_ms() - 1000
            with (patch("node_probe.core_tunnel", return_value=nullcontext(8111)),
                  patch("node_probe.epoch_ms", return_value=prior + 1000),
                  patch("node_probe.response", side_effect=request)):
                row = collect_round([NODE], settings, {"ipv4_verified": {identity: prior}},
                                    chatgpt_retry=({"SG": [identity]}, 2**53))
            expected = [(primary, 8111, "HEAD")]
            success = status in (204, "retry_head", "retry_exit")
            if status in (429, "retry_head"):
                expected.append((primary, 8111, "HEAD"))
            if success:
                expected.append((geo, 8111, "GET"))
                self.assertEqual(row["records"][-1]["exit_checks"], {"json": "SG"})
            if status == "retry_exit":
                expected.append((geo, 8111, "GET"))
                self.assertEqual(row["health_endpoints"][identity]["first_exit"]["exit_checks"],
                                 {"json": "http_429"})
                self.assertEqual(len(row["records"]), 2)
            if status == "transport":
                self.assertTrue(row["outage"])
                self.assertEqual(row["ipv4_verified"][identity], prior)
            self.assertEqual(calls, expected)
            self.assertEqual(row["records"][0]["result"], "success" if success else "unknown")
            self.assertEqual(row["health_controls"], [])
            self.assertEqual(row["primary"]["samples"][identity][0],
                             {204: "success", "retry_exit": "success", "transport": "transport_error",
                              "retry_head": "http_429"}.get(status, f"http_{status}"))
            self.assertEqual(set(row["primary"]["retries"]), {identity} if status == "retry_head" else set())

    def test_probe_configuration_demands_independent_health_hosts(self):
        with self.assertRaisesRegex(ValueError, "independent"):
            validate_settings({"health": ["https://fixture.test/a", "https://fixture.test/b"],
                               "timeout": 3, "concurrency": 2})

    def test_timed_configuration_pins_every_block_of_each_source(self):
        speed = {"url": "https://speed.test", "count": 2, "size": 4 * DOWNLOAD_BLOCK,
                 "budget": 8 * DOWNLOAD_BLOCK, "timeout": 5, "window_seconds": 2,
                 "minimum_bytes": DOWNLOAD_BLOCK, "block_sha256": ["a" * 64] * 4}
        settings = {"health": ["https://first.test", "https://second.test"], "timeout": 3, "concurrency": 2}
        self.assertEqual(validate_settings(settings | {"speed": speed})["speed"], speed)
        with self.assertRaisesRegex(ValueError, "sample contract"):
            validate_settings(settings | {"speed": speed | {
                "backups": [{"url": "https://backup.test", "block_sha256": ["b" * 64] * 3}],
            }})

    def test_download_band_is_stable_near_threshold(self):
        self.assertEqual(speed_band(1000), 10)
        self.assertEqual(speed_band(1040, 10), 10)
        self.assertEqual(speed_band(1300, 10), 11)
        self.assertEqual(speed_band(1000, 11), 11)
