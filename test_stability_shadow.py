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
        self.assertEqual(self.record(controlled=False)[1:], ("already_recorded", history))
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

    def test_pokemon_multiplier_is_a_boundary_but_uses_suggested_head(self):
        pools = {"Pokemon": [("P:1", "a", 1), ("P:2", "b", 1), ("P:3", "c", 2)],
                 "Liangxin": [("L:1", "l", None)], "Dasho": []}
        series = {"a": ["fail", "fail", "pass"] * 2, "b": ["pass", "pass", "pass"] * 2,
                  "c": ["pass", "pass", "pass"] * 2, "l": ["pass", "pass", "fail"] * 2}
        # b dominates a and l; c cannot leave its own multiplier tier.
        report = self.report(series, pools=pools)
        self.assertEqual(report["suggested_members"]["Pokemon"], ["P:2", "P:1", "P:3"])
        self.assertEqual(report["suggested_groups"], ["Pokemon", "Liangxin"])
        self.assertEqual(report["formal_groups"], list(pools))
        self.assertTrue(any(pair[:2] == ["P:2", "P:1"] for d in report["comparisons"] for pair in d["pairs"]))
