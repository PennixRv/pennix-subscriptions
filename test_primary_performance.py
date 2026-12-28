import json
import unittest
from contextlib import contextmanager, nullcontext
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import node_probe as probe
import publisher as p
import stability_shadow as shadow
from test_publish_home import NODE, explicit_paths, guarded_pair, rule_bundle
from qualification import HOUR, Observation
from dataclasses import asdict
from datetime import UTC, datetime, timedelta


class PerformanceTest(unittest.TestCase):
    def setUp(self):
        self.groups = ["Pokemon", "Liangxin", "Dasho"]
        self.ids = ["a" * 64, "b" * 64, "c" * 64]
        self.pools = {name: [(name, identity, None)]
                      for name, identity in zip(self.groups, self.ids, strict=True)}
        self.routes = dict.fromkeys(self.groups, (None, None))
        self.history = [dict.fromkeys(self.ids, "pass") for _ in range(3)]

    def rank(self, timings, history=None, **options):
        return shadow.suggested_order(history or self.history, self.pools, self.groups,
                                      "Pokemon", self.routes, performance=timings, fallback="Dasho", **options)

    def test_environment_defaults_overrides_and_invalid_values(self):
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(p.promotion_environment(), {"percent": 10, "min_ms": 40, "slots": 3})
            with patch.dict("os.environ", {"CHATGPT_PROMOTION_MIN_PERCENT": "12.5",
                                         "CHATGPT_PROMOTION_MIN_MS": "0",
                                         "CHATGPT_PROMOTION_SLOTS": "12"}):
                self.assertEqual(p.promotion_environment(), {"percent": 12.5, "min_ms": 0, "slots": 12})
            for key, values in (
                ("CHATGPT_PROMOTION_MIN_PERCENT", ("", "0", "-1", "100", "nan", "inf", "bad")),
                ("CHATGPT_PROMOTION_MIN_MS", ("", "-1", "nan", "inf", "bad")),
                ("CHATGPT_PROMOTION_SLOTS", ("", "0", "-1", "13", "3.0", "nan")),
            ):
                for value in values:
                    with self.subTest(key=key, value=value), patch.dict("os.environ", {key: value}):
                        with self.assertRaisesRegex(ValueError, "CHATGPT_PROMOTION"):
                            p.promotion_environment()

    def test_configured_slots_control_overlap_health_continuity_and_diagnostics(self):
        for count in (1, 2, 3, 12):
            history = [dict.fromkeys(self.ids, "pass") for _ in range(count)]
            timings = [dict(zip(self.ids, (400.3, 350.6, 100), strict=True)) for _ in history]
            windows = [i * shadow.SLOT_LENGTH for i in range(count)]
            policy = {"percent": 10, "min_ms": 40, "slots": count}
            with self.subTest(count=count):
                result = self.rank(timings, history, promotion=policy, windows=windows)
                self.assertEqual(result["suggested_groups"], ["Liangxin", "Pokemon", "Dasho"])
                self.assertEqual(len(result["performance_comparisons"][0]["milliseconds"]), count)
                self.assertEqual(result["promotion"], policy)
                history[-1][self.ids[1]] = "unknown"
                self.assertEqual(self.rank(timings, history, promotion=policy, windows=windows)[
                    "suggested_groups"], self.groups)
                history[-1][self.ids[1]] = "pass"
                if count > 1:
                    windows[-1] += shadow.SLOT_LENGTH
                    self.assertEqual(self.rank(timings, history, promotion=policy, windows=windows)[
                        "suggested_groups"], self.groups)
                    short = self.rank(timings[:-1], history[:-1], promotion=policy)
                    self.assertEqual(short["status"], "insufficient_slots")

    def test_absolute_and_relative_boundaries_and_legacy_values(self):
        for percent, minimum, challenger, promoted in (
                (10, 40, 360, True), (10, 40, 360.001, False),
                (15, 0, 340, True), (15, 0, 340.001, False),
                (10, 50, 350.6, False), (20, 50, 350.6, False),
                (10, 40, 350.6, True)):
            timings = [dict(zip(self.ids, (400, challenger, 100), strict=True))] * 3
            policy = {"percent": percent, "min_ms": minimum, "slots": 3}
            with self.subTest(policy=policy, challenger=challenger):
                result = self.rank(timings, promotion=policy)
                self.assertEqual(result["suggested_groups"][0], "Liangxin" if promoted else "Pokemon")

    def test_frozen_promotion_policy_rejects_invalid_storage_values(self):
        for settings in (
                {}, shadow.PROMOTION_DEFAULTS | {"extra": 1},
                shadow.PROMOTION_DEFAULTS | {"percent": True},
                shadow.PROMOTION_DEFAULTS | {"min_ms": float("nan")},
                shadow.PROMOTION_DEFAULTS | {"slots": 3.0},
                shadow.PROMOTION_DEFAULTS | {"slots": 13},
                shadow.PROMOTION_DEFAULTS | {"slots": True}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                shadow.validate_promotion(settings)

    def test_both_preferred_sources_can_promote_but_faster_dasho_cannot_cross_tier(self):
        for leader in self.ids:
            timings = [{identity: 200 if identity == leader else 600 for identity in self.ids}] * 3
            result = self.rank(timings)
            expected = self.groups[self.ids.index(leader)] if leader != self.ids[2] else "Pokemon"
            self.assertEqual(result["suggested_groups"], [expected, *(
                group for group in self.groups[:2] if group != expected), "Dasho"])
        self.assertTrue(self.rank([{self.ids[0]: 600, self.ids[1]: 200, self.ids[2]: 50}] * 3)[
            "performance_comparisons"])

    def test_jitter_missing_reverse_or_reliability_disadvantage_cannot_promote(self):
        timings = [{self.ids[0]: 600, self.ids[1]: 200, self.ids[2]: 900} for _ in range(3)]
        for fault in ("one_fast", "missing", "reverse", "uncontrolled", "prior_failure"):
            samples, history = deepcopy(timings), deepcopy(self.history)
            if fault == "one_fast":
                samples[0][self.ids[1]] = samples[1][self.ids[1]] = 610
            elif fault == "missing":
                del samples[1][self.ids[1]]
            elif fault == "reverse":
                samples[1][self.ids[1]] = 800
            elif fault == "uncontrolled":
                history[1][self.ids[1]] = "unknown"
            else:
                history.insert(0, dict.fromkeys(self.ids, "pass") | {self.ids[1]: "fail"})
                samples.insert(0, {})
            with self.subTest(fault=fault):
                self.assertEqual(self.rank(samples, history)["suggested_groups"], self.groups)

    def test_recovered_source_exits_tail_after_three_valid_windows(self):
        context = {"groups": self.groups, "active": ["Pokemon", "Dasho"], "at": 5,
                   "source_policy": shadow.SOURCE_POLICY, "fallback": "Dasho",
                   "baseline_round": 1, "probe_policy": "h" + "a" * 64,
                   "history_stamp": "health", "performance_stamp": "performance",
                   "windows": [i * shadow.SLOT_LENGTH for i in range(3)],
                   "history": self.history,
                   "performance": [dict(zip(self.ids, (600, 200, 1000), strict=True))] * 3}
        inputs = {"pools": {group: [(identity, identity, None)]
                            for group, identity in zip(self.groups, self.ids, strict=True)},
                  "routes": dict.fromkeys(self.ids, (None, None)), "observations": "new"}
        self.assertEqual(shadow.formal_decision(context, inputs, "Pokemon")["active"],
                         ["Liangxin", "Pokemon", "Dasho"])
        context["windows"][0] -= shadow.SLOT_LENGTH
        self.assertEqual(shadow.formal_decision(context, inputs, "Pokemon")["active"],
                         ["Pokemon", "Liangxin", "Dasho"])
        context["windows"][0] += shadow.SLOT_LENGTH
        context["performance"][1] = {}
        self.assertEqual(shadow.formal_decision(context, inputs, "Pokemon")["active"],
                         ["Pokemon", "Liangxin", "Dasho"])

    def test_state_keeps_first_samples_separate_and_deduplicates_windows(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / shadow.PERFORMANCE_FILENAME
            start, policy, url = 1_000_000, "h" + "d" * 64, "https://primary.test/"
            rounds = [{"round": start + i * 300_000, "finished": start + i * 300_000 + 20,
                       "outage": False, "primary": {"url": url, "method": "HEAD", "timeout": 5,
                       "controlled": True, "samples": {self.ids[0]: ("success", value),
                                                      self.ids[1]: ("timeout", None)}}}
                      for i, value in enumerate((.3, .5, .4))]
            self.assertEqual(shadow.record_performance(path, start, rounds, policy, url), "recorded")
            saved = path.read_bytes()
            self.assertEqual(shadow.read_performance(path)[0]["milliseconds"], {self.ids[0]: 400})
            rounds[0]["primary"]["samples"][self.ids[0]] = ("success", 5.5)
            with self.assertRaisesRegex(ValueError, "incomparable_round_group"):
                shadow.record_performance(path, start, rounds, policy, url)
            self.assertEqual(path.read_bytes(), saved)
            for contents in ('{"version":2,"slots":[]}', '{"version":1,"version":1,"slots":[]}',
                             '{"version":1,"slots":[{"slot_ms":1}]}'):
                path.write_text(contents)
                with self.assertRaises(ValueError):
                    shadow.read_performance(path)

    def test_primary_policy_binds_candidate_to_performance_history(self):
        with TemporaryDirectory() as temporary, patch.object(p, "HOME", Path(temporary)):
            probes = {"health": ["a", "b"], "timeout": 6, "primary": "https://primary.test/"}
            context = p.ranking_context({}, probes, 2)
            path = p.HOME / shadow.PERFORMANCE_FILENAME
            path.write_text(json.dumps({"version": 1, "slots": [
                {"slot_ms": 1, "probe_policy": context["probe_policy"], "milliseconds": {}}]}))
            self.assertNotEqual(p.ranking_context({}, probes, 2)["performance_stamp"],
                                context["performance_stamp"])
            self.assertNotEqual(context["probe_policy"], p.chatgpt_shadow_policy(
                {key: value for key, value in probes.items() if key != "primary"}))
            changed = p.ranking_context({}, probes, 2, promotion={
                "percent": 5, "min_ms": 20, "slots": 2})
            original = p.ranking_context({}, probes, 2)
            self.assertEqual(changed["probe_policy"], original["probe_policy"])
            self.assertEqual(changed["windows"], original["windows"])
            self.assertEqual(changed["performance"], original["performance"])
            self.assertEqual(changed["performance_stamp"], original["performance_stamp"])
            self.assertNotEqual(changed["promotion"], original["promotion"])


class PrimaryProbeTest(unittest.TestCase):
    def test_cleanup_failure_does_not_erase_the_first_head_attempt_count(self):
        settings = {"health": ["https://a.test/", "https://b.test/"], "timeout": 6,
                    "primary": "https://primary.test/", "concurrency": 1}

        @contextmanager
        def tunnel(config):
            yield 8111
            raise OSError("synthetic cleanup failure")

        with (patch.object(probe, "controlled_targets", return_value=settings["health"]),
              patch.object(probe, "client_health_passes", return_value=True),
              patch.object(probe, "core_tunnel", side_effect=tunnel),
              patch.object(probe, "health_probe", return_value=(
                  "success", (settings["health"][0], .2), dict.fromkeys(settings["health"], "success"))),
              patch.object(probe, "client_health", return_value=("success", .1))):
            record = probe.collect_round([NODE], settings, {})
        self.assertEqual(record["primary"]["path_requests"], 1)
        self.assertEqual(record["primary"]["returned_path_checks"], 0)
        self.assertEqual(record["primary"]["unique_paths"], 1)
        self.assertTrue(all(sample == ["unknown", None] for sample in record["primary"]["samples"].values()))

    def test_duplicate_native_alias_diagnostics_follow_the_selected_observation(self):
        now = datetime.now(UTC)
        stamp = now - timedelta(minutes=2)
        node = NODE | {"name": "Pokemon|SG|1"}
        base = {"source": "pokemon", "unlock_check_at": stamp.isoformat(),
                "latency_check_at": stamp.isoformat(), "delay_time": 474,
                "delay_status": "success", "landing_ip": "192.0.2.1",
                "unlock_summary": json.dumps({"providers": [
                    {"provider": "openai", "status": "available", "region": "SG"}]})}
        variants = {
            "slow": base | {"delay_time": 1471},
            "later": base | {"delay_time": 476, "unlock_check_at": (
                stamp + timedelta(seconds=1)).isoformat(),
                "latency_check_at": (stamp + timedelta(seconds=1)).isoformat()},
            "conflict": base | {"delay_time": 475},
        }
        with patch.object(p, "POKEMON", {"source": "pokemon"}):
            for kind, other in variants.items():
                for reverse in (False, True):
                    rows = {"valid": base, kind: other}
                    if reverse:
                        rows = dict(reversed(list(rows.items())))
                    diagnostics = {}
                    result = p.native_ai_observations(
                        [node], dict.fromkeys(rows, node["name"]), rows, now,
                        batch={"pokemon": ("batch", now - timedelta(minutes=3), now - timedelta(minutes=1))},
                        prospective=True, path_diagnostics=diagnostics)
                    with self.subTest(kind=kind, reverse=reverse):
                        self.assertEqual(len(result), 1)
                        if kind == "conflict":
                            self.assertEqual(result[0].result, "failed")
                            self.assertEqual(diagnostics[node["name"]]["reason"], "native_conflicting_results")
                        else:
                            self.assertEqual(result[0].result, "success")
                            self.assertEqual(diagnostics[node["name"]]["reason"], "native_openai_qualified")
                            self.assertEqual(diagnostics[node["name"]]["latency_ms"],
                                             476 if kind == "later" else 474)

    def test_native_threshold_rejection_remains_explainable_without_endpoint_data(self):
        now = datetime.now(UTC)
        stamp = (now - timedelta(minutes=2)).isoformat()
        diagnostics = {}
        node = NODE | {"name": "Pokemon|SG|1"}
        with patch.object(p, "POKEMON", {"source": "pokemon"}):
            self.assertEqual(p.native_ai_observations(
                [node], {"original": node["name"]}, {"original": {
                    "source": "pokemon", "unlock_check_at": stamp, "latency_check_at": stamp,
                    "delay_time": 500, "delay_status": "success", "landing_ip": "192.0.2.1",
                    "unlock_summary": json.dumps({"providers": [
                        {"provider": "openai", "status": "available", "region": "SG"}]})}},
                now, batch={"pokemon": ("batch", now - timedelta(minutes=3), now - timedelta(minutes=1))},
                prospective=True, path_diagnostics=diagnostics), [])
        self.assertEqual(diagnostics[node["name"]]["reason"], "native_latency_or_path_binding_rejected")
        self.assertNotIn("192.0.2.1", json.dumps(diagnostics))

    def test_first_sample_survives_supplement_and_round_trips_as_json(self):
        settings = {"health": ["https://a.test/", "https://b.test/"], "timeout": 6,
                    "primary": "https://primary.test/", "concurrency": 1}
        identity = explicit_paths([NODE])[NODE["name"]][1]
        def supplement(paths, settings, endpoints, *args):
            endpoints[identity]["client_checks"]["https://primary.test/"] = ("success", .1)
        with (patch.object(probe, "controlled_targets", return_value=settings["health"]),
              patch.object(probe, "client_health_passes", return_value=True),
              patch.object(probe, "core_tunnel", return_value=nullcontext(8111)),
              patch.object(probe, "health_probe", return_value=(
                  "success", (settings["health"][0], .2), dict.fromkeys(settings["health"], "success"))),
              patch.object(probe, "client_health", return_value=("timeout", None)) as head,
              patch.object(probe, "supplement_chatgpt", side_effect=supplement)):
            record = probe.collect_round([NODE], settings, {}, chatgpt_retry=([], probe.epoch_ms() + 60_000))
        self.assertEqual(record["primary"]["samples"][identity], ["timeout", None])
        self.assertEqual(record["health_endpoints"][identity]["client_checks"][settings["primary"]],
                         ("success", .1))
        self.assertEqual(record["primary"], json.loads(json.dumps(record["primary"])))
        self.assertEqual(record["primary"]["path_requests"], 1)
        head.assert_any_call(settings["primary"], 8111, 5)

    def test_http_success_after_deadline_is_not_success(self):
        for elapsed, expected in ((4.9, "success"), (5, "timeout"), (5.5, "timeout")):
            with patch.object(probe, "response", return_value=nullcontext(SimpleNamespace(status=204))), \
                    patch.object(probe, "monotonic", side_effect=(0, elapsed)):
                self.assertEqual(probe.client_health("https://primary.test/", 1, 5)[0], expected)

    def test_primary_controls_and_common_cannot_be_conflated(self):
        base = {"primary": "https://primary.test/", "health": ["https://a.test/", "https://b.test/"],
                "timeout": 6, "concurrency": 1,
                "exit": {"trace": "https://trace.test/", "json": "https://geo.test/"},
                "chatgpt": {"primary": "https://primary.test/", "common": "https://primary.test/",
                            "backup": "https://backup.test/"}}
        self.assertEqual(probe.validate_settings(base), base)
        for changes in ({"primary": "https://a.test/"}, {"timeout": 4},
                        {"primary": "https://different.test/"}):
            with self.assertRaises(ValueError):
                probe.validate_settings(base | changes)

    def test_all_three_profiles_change_only_health_fields(self):
        now = 6 * HOUR
        nodes = [NODE | {"name": "D|US|1"}]
        identity = explicit_paths(nodes)["D|US|1"][1]
        state = {"outage": False, "records": [asdict(Observation(identity, "health", now, now, "success"))],
                 "speed": {}, "latencies": {}}
        with patch.object(p, "ROOT_DNS", {name: {} for name in (*p.ROOTS, p.PHONE)}):
            old = guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now)
            new = guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now,
                               primary_health_url="https://primary.test/")
        for kind in old:
            previous = p.guarded_at(*old[kind], now)
            actual = p.guarded_at(*new[kind], now)
            self.assertEqual(previous["rules"], actual["rules"])
            self.assertEqual(previous["proxies"], actual["proxies"])
            for before, after in zip(previous["proxy-groups"], actual["proxy-groups"], strict=True):
                if before["type"] in ("fallback", "url-test"):
                    self.assertEqual(after["url"], "https://primary.test/")
                    self.assertEqual(after["timeout"], 5000)
                    self.assertEqual({k: v for k, v in before.items() if k not in ("url", "timeout")},
                                     {k: v for k, v in after.items() if k not in ("url", "timeout")})
                else:
                    self.assertEqual(before, after)
