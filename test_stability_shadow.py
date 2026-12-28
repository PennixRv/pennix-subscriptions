import json
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import stability_shadow as shadow


class ShadowStateTest(unittest.TestCase):
    def setUp(self):
        temporary = self.enterContext(TemporaryDirectory())
        self.path = Path(temporary) / shadow.FILENAME
        self.slot = datetime(2026, 12, 21, 0, 5, tzinfo=UTC)
        self.policy, self.other = "h" + "a" * 64, "h" + "b" * 64
        self.ids = ["1" * 64, "2" * 64, "3" * 64, "4" * 64]

    def record(self, offset=0, policy=None, controlled=True, late=False):
        slot = self.slot + timedelta(hours=6 * offset)
        start = int(slot.timestamp() * 1000)
        p, f, u, _ = self.ids
        rounds = [{"round": start + i * 300_000,
                   "finished": start + (shadow.SLOT_LENGTH + 1 if late and i == 2 else i * 300_000),
                   "outage": i == 1 and not controlled, "health_urls": ["a", "b"], "health_controls": ["a", "b"],
                   "records": [{"identity": p, "result": "success"},
                               {"identity": f, "result": "failed" if i == 1 else "success"},
                               {"identity": u, "result": "unknown" if i == 1 else "failed"}]}
                  for i in range(3)]
        return shadow.record_slot(self.path, slot, rounds, self.ids, policy or self.policy, ["a", "b"])

    def test_control_missing_identity_retention_and_same_slot_restart(self):
        _, status, history = self.record()
        self.assertEqual(status, "recorded")
        self.assertEqual(history, [dict(zip(self.ids, ("pass", "fail", "unknown", "unknown"), strict=True))])
        saved = self.path.read_bytes()
        self.assertEqual(self.record()[1:], ("already_recorded", history))
        with self.assertRaisesRegex(ValueError, "incomparable_round_group"):
            self.record(controlled=False)
        self.assertEqual(self.path.read_bytes(), saved)
        with self.assertRaisesRegex(ValueError, "incomparable_policy"):
            self.record(policy=self.other)
        _, _, other = self.record(1, policy=self.other, controlled=False)
        self.assertEqual(other, [dict.fromkeys(self.ids, "unknown")])
        with self.assertRaisesRegex(ValueError, "incomparable_slot"):
            self.record(2, late=True)
        for offset in range(2, 15):
            self.record(offset)
        self.assertEqual(len(shadow.read_slots(self.path)), 12)
        self.assertEqual(len(self.record(45)[-1]), 1)

    def test_invalid_or_overflow_state_remains_intact(self):
        for contents in (b'{"version":2,"slots":[]}', b'{"version":2,"version":1,"slots":[]}',
                         b'{', b' ' * (shadow.MAX_BYTES + 1),
                         b'[' * 1500):
            with self.subTest(contents=contents[:24]):
                self.path.write_bytes(contents)
                with self.assertRaises(ValueError):
                    self.record()
                self.assertEqual(self.path.read_bytes(), contents)
        self.path.unlink()
        with patch.object(shadow, "MAX_BYTES", 120), self.assertRaisesRegex(ValueError, "state_limit"):
            self.record()
        self.assertFalse(self.path.exists())

    def test_manual_receipt_requires_confirmation_and_does_not_enter_natural_history(self):
        self.record()
        natural = self.path.read_bytes()
        manual = self.path.with_name(shadow.MANUAL_FILENAME)
        rounds = [{"round": i, "outage": False, "health_urls": ["a", "b"],
                   "health_controls": ["a", "b"],
                   "records": [{"identity": self.ids[0], "result": "success"}]} for i in (1, 2, 3)]
        confirm = {"round": 3, "batch": "rules"}
        args = (3, "rules", rounds, self.ids, self.policy, ["a", "b"])
        with self.assertRaisesRegex(ValueError, "manual_confirmation_mismatch"):
            shadow.record_manual(manual, confirm | {"round": 2}, *args)
        self.assertFalse(manual.exists())
        self.assertEqual(shadow.record_manual(manual, confirm, *args), "recorded")
        self.assertEqual(shadow.record_manual(manual, confirm, *args), "already_recorded")
        receipt = json.loads(manual.read_bytes())
        self.assertEqual(receipt["results"][self.ids[0]], "pass")
        with self.assertRaisesRegex(ValueError, "manual_confirmation_conflict"):
            shadow.record_manual(manual, confirm, *args[:-2], self.other, args[-1])
        self.assertEqual(json.loads(manual.read_bytes()), receipt)
        self.assertEqual(self.path.read_bytes(), natural)


class ShadowOrderTest(unittest.TestCase):
    def report(self, series, *, pools=None):
        pools = pools or {"Pokemon": [("P:1", "p", 1)], "Liangxin": [("L:1", "l", None)],
                          "Dasho": [("D:1", "d", None)]}
        paths = {label: (identity, "private-exit" if label == "P:1" else None)
                 for members in pools.values() for label, identity, _ in members}
        history = [dict(zip(series, row, strict=True)) for row in zip(*series.values(), strict=True)]
        report = shadow.suggested_order(history, pools, list(pools), "Pokemon", paths)
        self.assertNotIn("private-exit", json.dumps(report))
        return report

    def test_each_source_can_lead_on_shared_slots_and_unknown_is_not_failure(self):
        for best, name in zip("pld", ("Pokemon", "Liangxin", "Dasho"), strict=True):
            with self.subTest(best=best):
                series = {identity: ["pass", "pass" if identity == best else "fail",
                                    "pass" if identity == best else "fail", "unknown", "pass", "pass"]
                          for identity in "pld"}
                report = self.report(series)
                self.assertEqual(report["suggested_groups"][0], name)
                self.assertEqual(report["formal_groups"], ["Pokemon", "Liangxin", "Dasho"])
                self.assertTrue(all(row["unknown"] == 1 for row in report["counts"].values()))
                self.assertIn(["different", "unknown"], report["backup_entry_exit"].values())
        report = self.report({"p": ["pass"] + ["unknown"] * 5, "l": ["pass"] * 6, "d": ["unknown"] * 6})
        self.assertEqual(report["status"], "insufficient_overlap")
        self.assertEqual(report["formal_groups"], report["suggested_groups"])

    def test_cycle_retains_baseline(self):
        series = {"p": ["pass", "pass", "unknown", "unknown", "fail", "fail", "pass"],
                  "l": ["fail", "fail", "pass", "pass", "unknown", "unknown", "pass"],
                  "d": ["unknown", "unknown", "fail", "fail", "pass", "pass", "pass"]}
        report = self.report(series)
        self.assertEqual(report["suggested_groups"], report["formal_groups"])
        self.assertEqual(report["comparisons"][0]["reason"], "cycle")
        self.assertTrue(all(row[-3:] == [3, 2, 0] for row in report["comparisons"][0]["pairs"]))

    def test_retained_order_explains_conflict_and_pair_coverage(self):
        report = self.report({"p": ["pass", "pass", "fail", "pass", "pass", "pass"],
                              "l": ["fail", "fail", "pass", "pass", "pass", "pass"],
                              "d": ["unknown"] * 6})
        self.assertEqual(report["suggested_groups"], report["formal_groups"])
        self.assertEqual(report["group_comparisons"], [
            {"reason": "reverse_conflict", "pairs": [["P:1", "L:1", 6, 2, 1]]},
            {"reason": "insufficient_overlap", "pairs": [["P:1", "D:1", 0, 0, 0]]},
            {"reason": "insufficient_overlap", "pairs": [["L:1", "D:1", 0, 0, 0]]},
        ])
        tied = self.report(dict.fromkeys(("p", "l", "d"), ["pass", "fail"] * 3))
        self.assertEqual(tied["suggested_groups"], tied["formal_groups"])
        self.assertTrue(all(row["pairs"][0][-3:] == [6, 0, 0] for row in tied["group_comparisons"]))

    def test_dense_order_and_pair_budget_do_not_truncate_members(self):
        members = [(f"P:{i}", str(i), 1) for i in range(80)]
        pools = {"Pokemon": members, "Liangxin": [], "Dasho": []}
        series = {identity: ["fail"] * 2 + ["pass"] * 4 if index < 40 else ["pass"] * 6
                  for index, (_, identity, _) in enumerate(members)}
        report = self.report(series, pools=pools)
        self.assertEqual(report["suggested_members"]["Pokemon"],
                         [label for label, _, _ in members[40:] + members[:40]])
        self.assertEqual(sum(len(row["pairs"]) for row in report["comparisons"]), shadow.MAX_DETAILS)
        self.assertEqual(report["comparison_details_omitted"], 40 * 40 - shadow.MAX_DETAILS)
        with patch.object(shadow, "MAX_PAIRS", 3_159):
            report = self.report(series, pools=pools)
        self.assertEqual(report["status"], "comparison_budget_exceeded")
        self.assertEqual(report["planned_pairs"], 3_160)
        self.assertEqual(report["formal_group_sizes"]["Pokemon"], 80)
        self.assertNotIn("suggested_members", report)
        self.assertEqual(len(pools["Pokemon"]), 80)

    def test_pokemon_multiplier_boundary_and_formal_first_members(self):
        pools = {"Pokemon": [("P:1", "a", 1), ("P:2", "b", 1), ("P:3", "c", 2)],
                 "Liangxin": [("L:1", "l", None)], "Dasho": []}
        series = {"a": ["fail", "fail", "pass"] * 2, "b": ["pass"] * 6,
                  "c": ["pass"] * 6, "l": ["pass"] * 6}
        report = self.report(series, pools=pools)
        self.assertEqual(report["suggested_members"]["Pokemon"], ["P:2", "P:1", "P:3"])
        self.assertEqual(report["suggested_groups"], ["Pokemon", "Liangxin"])
        self.assertEqual(report["formal_groups"], list(pools))
        self.assertEqual(report["group_comparisons"][0]["pairs"], [["P:2", "L:1", 6, 0, 0]])
        self.assertIn("P:2/L:1", report["backup_entry_exit"])
        self.assertNotIn("P:1/L:1", report["backup_entry_exit"])
        self.assertTrue(any(pair[:2] == ["P:2", "P:1"] for d in report["comparisons"] for pair in d["pairs"]))

    def test_diversity_uses_fourth_backup_without_crossing_unknown_or_tier(self):
        pools = {"Pokemon": [("p", "p", 1), ("b", "b", 1), ("c", "c", 1), ("d", "d", 1)],
                 "Liangxin": [], "Dasho": []}
        routes = dict.fromkeys("pbc", ("entry", "exit")) | {"d": ("other", "other")}
        history = [dict.fromkeys("pbcd", "pass") for _ in range(6)]
        result = shadow.suggested_order(history, pools, list(pools), "Pokemon", routes)
        self.assertEqual(result["suggested_members"]["Pokemon"], ["p", "d", "b", "c"])
        for row in history:
            row["c"] = "unknown"
        result = shadow.suggested_order(history, pools, list(pools), "Pokemon", routes)
        self.assertEqual(result["suggested_members"]["Pokemon"], ["p", "b", "c", "d"])
        for row in history:
            row["c"] = "pass"
        pools["Pokemon"][-1] = ("d", "d", 2)
        result = shadow.suggested_order(history, pools, list(pools), "Pokemon", routes)
        self.assertEqual(result["suggested_members"]["Pokemon"], ["p", "b", "c", "d"])


class FormalDecisionTest(unittest.TestCase):
    def inputs(self):
        groups = ["Pokemon", "Liangxin", "Dasho"]
        context = {"groups": groups, "active": groups[1:], "at": 1, "baseline_round": 0,
                   "probe_policy": "policy", "history_stamp": "history", "history": [], "windows": []}
        inputs = {"pools": {name: [[name, name, None]] for name in groups},
                  "routes": dict.fromkeys(groups, (None, None)), "observations": "observations"}
        return context, inputs

    def test_restored_source_cannot_reclaim_dormant_first_position(self):
        context, inputs = self.inputs()
        result = shadow.formal_decision(context, inputs, "Pokemon")
        self.assertEqual(result["active"], ["Liangxin", "Dasho", "Pokemon"])
        self.assertEqual(result["order"], result["active"])
        inputs["pools"]["Pokemon"] = []
        result = shadow.formal_decision(context, inputs, "Pokemon")
        self.assertEqual(result["order"], ["Pokemon", "Liangxin", "Dasho"])
        self.assertEqual(result["active"], ["Liangxin", "Dasho"])

    def test_all_six_orders_follow_pairwise_evidence_not_source_names(self):
        from itertools import permutations
        context, inputs = self.inputs()
        context["active"] = context["groups"]
        for expected in permutations(context["groups"]):
            context["history"] = [{name: "fail" if i < 2 * rank else "pass"
                                   for rank, name in enumerate(expected)} for i in range(6)]
            result = shadow.formal_decision(context, inputs, "Pokemon")
            self.assertEqual(result["active"], list(expected))
            self.assertEqual(result["members"], {name: [name] for name in context["groups"]})
        context["retained"] = True
        self.assertEqual(shadow.formal_decision(context, inputs, "Pokemon")["active"], context["groups"])

    def test_manual_slot_boundary_is_the_automatic_slot(self):
        stamp = int(datetime(2026, 12, 22, 4, 4, tzinfo=UTC).timestamp() * 1000)
        self.assertEqual(shadow.observation_slot(stamp).isoformat(), "2026-12-22T06:05:00+08:00")
        self.assertEqual(shadow.observation_slot(stamp + 60_000).isoformat(), "2026-12-22T12:05:00+08:00")
