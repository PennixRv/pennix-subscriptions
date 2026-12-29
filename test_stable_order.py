from copy import deepcopy
import unittest

import stable_order as s


class StableOrderTest(unittest.TestCase):
    def setUp(self):
        self.at = s.slot(100 * 24 * s.HOUR)
        self.paths = {n: ([{"name": n}], n) for n in ("A", "B", "C")}
        self.pools = {"SG": {"A": 1, "B": 1}, "US": {"C": 1}}
        self.rounds = [{"round": self.at + i * 300_001, "primary": {
            "samples": {"A": ["success", .5], "B": ["success", .2], "C": ["success", .1]},
            "observed_at": {n: self.at + i * 300_001 for n in self.paths}}} for i in range(3)]

    def decide(self, baseline=None, **kwargs):
        return s.decide(self.pools, self.paths, self.rounds, baseline, at=self.at + s.HOUR,
                        batch="current", scheduled=True, policy="single", **kwargs)

    def test_initial_medians_then_confirmed_order_and_tail_additions(self):
        first = self.decide()
        self.assertEqual(first["members"], {"SG": ["B", "A"], "US": ["C"]})
        self.rounds[0]["primary"]["samples"]["B"] = ["timeout", None]
        self.assertEqual(self.decide()["members"]["SG"], ["A", "B"])
        self.assertEqual(self.decide(first)["members"]["SG"], ["B", "A"])
        first["members"]["SG"] = ["A"]
        self.assertEqual(self.decide(first)["members"]["SG"], ["A", "B"])
        with self.assertRaises(ValueError):
            self.decide({})

    def test_initial_integer_milliseconds_and_retry_do_not_overwrite_first(self):
        self.rounds[2]["primary"]["samples"]["B"] = ["http_429", None]
        self.rounds[2]["primary"]["retries"] = {"B": ["success", .001]}
        self.assertEqual(self.decide()["members"]["SG"], ["A", "B"])
        result = self.decide()
        self.assertEqual(result["history"][-1]["samples"]["B"]["status"], "http_429")

    def events(self, a=400, b=360):
        result = []
        for i in range(8):
            at = self.at - (8 - i) * s.SLOT
            result.append({"round": at, "batch": str(i), "routes": {"A": "SG", "B": "SG"},
                           "samples": {key: {"at": at, "status": "success", "ms": value}
                                       for key, value in (("A", a), ("B", b))}})
        return result

    def test_common_window_dual_latency_gate_shadow_only(self):
        sequence, common = s.promote(["A", "B"], self.events(), "SG", self.at)
        self.assertEqual(sequence, ["B", "A"])
        self.assertEqual(common, 8)
        for a, b in ((500, 460), (300, 270)):
            self.assertEqual(s.promote(["A", "B"], self.events(a, b), "SG", self.at)[0], ["A", "B"])
        events = self.events()
        events.pop(-2)
        self.assertEqual(s.promote(["A", "B"], events, "SG", self.at)[0], ["A", "B"])

    def test_rolling_eviction_alone_does_not_promote(self):
        events = self.events()
        events[0]["samples"]["A"]["status"] = "timeout"
        events[1]["samples"]["B"]["status"] = "timeout"
        events[2]["samples"]["B"]["status"] = "timeout"
        self.assertEqual(s.promote(["A", "B"], events, "SG", self.at)[0], ["A", "B"])
        events[-1]["samples"]["A"]["status"] = "timeout"
        self.assertEqual(s.promote(["A", "B"], events, "SG", self.at)[0], ["A", "B"])

    def test_manual_batches_and_missing_timestamps_cannot_vote(self):
        self.rounds[0]["primary"].pop("observed_at")
        result = self.decide()
        self.assertEqual(len(result["history"]), 2)
        result = s.decide(self.pools, self.paths, self.rounds, None, at=self.at,
                          batch="manual", scheduled=False, policy="single")
        self.assertEqual(result["history"], [])

    def test_same_hour_requires_control_and_preserves_first_failure(self):
        events = self.events()[-1:]
        changed = deepcopy(events[0])
        changed["round"] += 300_001
        changed["samples"]["A"]["status"] = "timeout"
        self.assertEqual(s.hours(events + [changed], "SG")[events[0]["round"]]["A"]["status"], "failed")
        for value in changed["samples"].values():
            value["status"] = "http_429"
        self.assertTrue(all(value is None for row in s.hours([changed], "SG").values() for value in row.values()))

    def test_region_advice_uses_published_choices_and_is_symmetric(self):
        events = self.events()
        for index, event in enumerate(events):
            event["published"] = {"SG": ["A"], "US": ["B"]}
            event["samples"]["A"]["status"] = "timeout" if index >= 6 else "success"
        self.assertEqual(s.regional_advice(events, self.at)["regions"], ["US", "SG"])
        self.assertEqual(s.regional_advice(events, self.at, ("US", "SG"))["regions"], ["US", "SG"])
        for event in events:
            event["samples"]["A"], event["samples"]["B"] = event["samples"]["B"], event["samples"]["A"]
        self.assertEqual(s.regional_advice(events, self.at, ("US", "SG"))["regions"], ["SG", "US"])
        for event in events:
            event["published"] = None
        self.assertEqual(s.regional_advice(events, self.at)["common_hours"], 0)


if __name__ == "__main__":
    unittest.main()
