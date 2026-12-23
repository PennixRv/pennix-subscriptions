import unittest
from itertools import permutations
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import publisher as p
import stability_shadow as shadow


class SourcePriorityTest(unittest.TestCase):
    def setUp(self):
        self.groups = ["Pokemon", "Liangxin", "Dasho"]
        self.context = {
            "groups": self.groups, "active": self.groups, "at": 10, "baseline_round": 1,
            "probe_policy": "policy", "history_stamp": "history", "history": [], "windows": [],
            "source_policy": shadow.SOURCE_POLICY, "fallback": "Dasho",
        }
        self.inputs = {"pools": {name: [[name, name, None]] for name in self.groups},
                       "routes": dict.fromkeys(self.groups, (None, None)), "observations": "observations"}

    def test_every_old_order_migrates_even_when_dasho_is_faster_and_more_reliable(self):
        for order in permutations(self.groups):
            for retained in (False, True):
                context = self.context | {"groups": list(order), "active": list(order), "retained": retained,
                    "history": [{"Pokemon": "fail" if i < 2 else "pass",
                                 "Liangxin": "fail" if i < 2 else "pass", "Dasho": "pass"}
                                for i in range(6)],
                    "performance": [{"Pokemon": 500, "Liangxin": 500, "Dasho": 50}] * 6,
                    "performance_stamp": "performance",
                    "windows": [i * shadow.SLOT_LENGTH for i in range(6)]}
                with self.subTest(order=order, retained=retained):
                    result = shadow.formal_decision(context, self.inputs, "Pokemon")
                    expected = [name for name in order if name != "Dasho"] + ["Dasho"]
                    self.assertEqual(result["active"], expected)
                    self.assertEqual(result["order"], expected)
                    self.assertEqual(result["source_policy"], shadow.SOURCE_POLICY)

    def test_returning_preferred_sources_precede_only_surviving_dasho_without_history(self):
        for present in ((), ("Pokemon",), ("Liangxin",), ("Pokemon", "Liangxin")):
            context = self.context | {"groups": ["Dasho", "Pokemon", "Liangxin"], "active": ["Dasho"]}
            inputs = self.inputs | {"pools": {
                name: self.inputs["pools"][name] if name in (*present, "Dasho") else [] for name in self.groups}}
            with self.subTest(present=present):
                result = shadow.formal_decision(context, inputs, "Pokemon")
                self.assertEqual(result["active"], [*present, "Dasho"])
                self.assertEqual(result["order"][-1], "Dasho")

    def test_budget_exit_cannot_restore_old_cross_tier_order(self):
        context = self.context | {"groups": ["Dasho", "Liangxin", "Pokemon"],
                                  "active": ["Dasho", "Liangxin", "Pokemon"],
                                  "history": [dict.fromkeys(self.groups, "pass")] * 3,
                                  "performance": [dict.fromkeys(self.groups, 100)] * 3,
                                  "performance_stamp": "performance"}
        for setting in ("MAX_PATHS", "MAX_PAIRS"):
            with self.subTest(setting=setting), patch.object(shadow, setting, 0):
                result = shadow.formal_decision(context, self.inputs, "Pokemon")
                self.assertEqual(result["reason"], "comparison_budget_exceeded")
                self.assertEqual(result["active"], ["Liangxin", "Pokemon", "Dasho"])
                self.assertEqual(result["order"], result["active"])

    def test_unknown_confirmed_source_policy_is_rejected_but_old_memory_migrates(self):
        with TemporaryDirectory() as temporary, patch.object(p, "HOME", Path(temporary)):
            groups = [p.CHATGPT_DASHO, *p.CHATGPT_PRIORITY]
            old = {"round": 1, "chatgpt_ranking": {
                "version": shadow.RANKING_VERSION, "order": groups, "active": groups,
                "members": dict.fromkeys(groups, [])}}
            probes = {"health": ["a", "b"], "timeout": 6}
            context = p.ranking_context(old, probes, 10)
            self.assertEqual(context["fallback"], p.CHATGPT_DASHO)
            for version in (None, True, 2):
                with self.subTest(version=version), self.assertRaises(RuntimeError):
                    p.ranking_context(old | {"chatgpt_ranking": old["chatgpt_ranking"] | {
                        "source_policy": version, "fallback": p.CHATGPT_DASHO}}, probes, 10)
