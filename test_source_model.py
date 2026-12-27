import json
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from decimal import Decimal

import publisher as p
from node_probe import explicit_paths
from qualification import HOUR, Observation


class SourceModelTest(unittest.TestCase):
    def setUp(self):
        fields = ("SOURCE_MODEL", "SOURCES", "POKEMON", "SOURCE_LABELS", "CHATGPT_SG", "CHATGPT_LIANGXIN",
                  "CHATGPT_DASHO", "CHATGPT_PRIORITY", "CHATGPT_SOURCE_ORDER", "API", "PREFIX",
                  "ROOT_DNS", "PC_TUN_MTU", "INVENTORY_CIDR")
        self.enterContext(patch.multiple(p, **{key: deepcopy(getattr(p, key)) for key in fields}))
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.config = json.loads(Path("publisher.example.json").read_bytes())
        self.config.update(version=2, policy_mode="compatibility", guard_downloads=True,
                           roles={"primary": "first", "secondary": "second", "dedicated": "special"})
        self.config["sources"] = [
            {"id": identity, "name": label, "source": native, "job": job, "enabled": True,
             "required": required, "purposes": purposes}
            for identity, label, native, job, required, purposes in (
                ("first", "First", "source-a", self.config["native_unlock_job"], True, ["ordinary"]),
                ("second", "Second", "source-b", self.config["native_unlock_job"], True, ["ordinary"]),
                ("special", "Special", "source-c", "Separate census", False, ["chatgpt"]),
                ("extra", "Other", "source-d", self.config["native_unlock_job"], False, ["ordinary"]),
            )
        ]

    def load(self):
        path = self.directory / "config.json"
        path.write_text(json.dumps(self.config))
        return p.load_configuration(path)

    def test_add_remove_and_replace_sources_reach_fetch_bindings_and_rendering(self):
        self.load()
        self.assertEqual(p.SOURCES, ("source-a", "source-b", "source-d"))
        calls = []

        class Native:
            def execute(self, query, params):
                calls.append(params[0])
                return self

            def fetchall(self):
                return [(len(calls),)]

        with patch.object(p, "read_native", side_effect=lambda phase, read: read(Native())):
            self.assertEqual(p.enabled_airports(inventory=True), [1, 2, 3, 4])
        self.assertEqual(calls, ["source-a", "source-b", "source-d", "source-c"])
        now = 20 * HOUR
        nodes = [{"name": f"{prefix}|US|1", "type": "ss", "server": f"192.0.2.{index}", "port": 443,
                  "cipher": "aes-128-gcm", "password": "fixture"}
                 for index, prefix in enumerate(("D", "L", "extra"), 10)]
        paths = explicit_paths(nodes)
        records = [asdict(Observation(identity, metric, now, now, "success", "US",
                                     "8.8.8.8" if metric == "exit" else None,
                                     native_name=name if metric == "openai" else None))
                   for name, (_, identity) in paths.items() for metric in ("health", "exit", "openai")]
        observations = {"records": records, "speed": {}, "outage": False, "round": now,
                        "ipv4_verified": {identity: now for _, identity in paths.values()}}
        bundle = {"rule-providers": {}, "rules": ["DOMAIN,ai.test,ChatGPT",
                  f"DOMAIN,telegram.test,{p.TELEGRAM_GROUP}", f"MATCH,{p.DEFAULT}"]}
        for raw, wire in p.guarded_pair(bundle, nodes, observations, "home.test", "https://geo.test", now,
                                        full_names=True, rates={}).values():
            actual = p.guarded_at(raw, wire, now)
            groups = {group["name"]: group for group in actual["proxy-groups"]}
            self.assertIn("Other|US|1", {node["name"] for node in actual["proxies"]})
            self.assertIn(f"{p.DEFAULT} Other", groups[p.DEFAULT]["proxies"])
            self.assertEqual(groups[f"{p.DEFAULT} Other"]["proxies"], ["Other|US|1"])
            self.assertNotIn("ChatGPT Other", groups)
        before = p.source_model_stamp()
        self.config["sources"] = self.config["sources"][:-1]
        self.load()
        self.assertEqual(p.SOURCES, ("source-a", "source-b"))
        self.assertNotEqual(p.source_model_stamp(), before)
        before = p.source_model_stamp()
        prior = {"round": now, "source_model": before, "chatgpt_order": {"old": ["path"]},
                 "sources": {"source-a": {"positive": True}}}
        self.config["sources"][0].update(id="replacement", source="new-native-source")
        self.config["roles"]["primary"] = "replacement"
        self.load()
        self.assertEqual(p.SOURCES[0], "new-native-source")
        self.assertNotEqual(p.source_model_stamp(), before)
        self.assertEqual(p.applicable_release(prior), {"round": now})
        before = p.source_model_stamp()
        self.config["sources"][0]["name"] = "Renamed"
        self.load()
        self.assertEqual(p.source_model_stamp(), before)
        self.config["sources"] = self.config["sources"][:2]
        del self.config["roles"]["dedicated"]
        self.load()
        self.assertIsNone(p.POKEMON)
        pairs = p.guarded_pair(bundle, nodes[:2], observations, "home.test", "https://geo.test", now)
        self.assertTrue(all("ChatGPT Primary" in {group["name"] for group in wire[1]}
                            for _, wire in pairs.values()))

    def test_invalid_roles_cost_and_extra_dedicated_purpose_reject_at_load(self):
        original = deepcopy(self.config)
        mutations = (
            lambda c: c["roles"].update(dedicated="undeclared"),
            lambda c: c["sources"][-1].update(purposes=["chatgpt"]),
            lambda c: c["sources"][0].update(enabled=False),
            lambda c: c["sources"][0].update(cost_limit=2),
            lambda c: c["sources"][0].update(cost_limit=2, cost=3),
            lambda c: c.update(policy_mode="healthy-path"),
        )
        for mutate in mutations:
            self.config = deepcopy(original)
            mutate(self.config)
            with self.assertRaises(ValueError):
                self.load()

    def test_withdrawals_survive_removing_the_dedicated_role(self):
        self.load()
        with patch.object(p, "HOME", self.directory):
            p.change_withdrawals("init")
            identity = explicit_paths([{"name": "old", "type": "ss", "server": "192.0.2.1", "port": 443}])["old"][1]
            p.change_withdrawals("withdraw", identity, "synthetic")
            (self.directory / "guarded-release.json").write_text(json.dumps({
                "pokemon_integration": True, "chatgpt_withdrawals": 1}))
            self.config["sources"] = self.config["sources"][:2]
            del self.config["roles"]["dedicated"]
            self.load()
            self.assertTrue(p.uses_withdrawals())
            self.assertEqual(p.read_withdrawals()["paths"][identity]["state"], "withdrawn")
            (self.directory / p.WITHDRAWALS).unlink()
            with self.assertRaisesRegex(RuntimeError, "initialization is not recovery"):
                p.change_withdrawals("init")

    def test_displayed_dedicated_nodes_cannot_escape_their_pool(self):
        self.load()
        now = 20 * HOUR
        nodes = [{"name": prefix + "|SG|1", "type": "ss", "server": f"192.0.2.{index}",
                  "port": 443, "cipher": "aes-128-gcm", "password": "fixture"}
                 for index, prefix in enumerate(("D", "Pokemon"), 10)]
        paths = explicit_paths(nodes)
        records = [asdict(Observation(identity, metric, now, now, "success", "SG",
                                     "8.8.8.8" if metric == "exit" else None,
                                     native_name=name if metric == "openai" else None, latency_ms=250))
                   for name, (_, identity) in paths.items() for metric in ("health", "exit", "openai")]
        state = {"round": now, "outage": False, "records": records, "speed": {},
                 "ipv4_verified": {identity: now for _, identity in paths.values()}}
        bundle = {"rule-providers": {}, "rules": ["DOMAIN,ai.test,ChatGPT",
                  f"DOMAIN,telegram.test,{p.TELEGRAM_GROUP}", f"MATCH,{p.DEFAULT}"]}
        raw, wire = p.guarded_pair(bundle, nodes, state, "home.test", "https://geo.test", now,
                                  full_names=True, rates={nodes[1]["name"]: (Decimal(1), False)})["openclash"]
        actual = p.guarded_at(raw, wire, now)
        dedicated = next(node["name"] for node in actual["proxies"] if node["name"].startswith("Dedicated|"))
        altered = deepcopy(actual | {"proxies": wire[0], "proxy-groups": wire[1]})
        altered["proxy-groups"].append({"name": p.MANUAL, "type": "select", "proxies": [dedicated]})
        with self.assertRaisesRegex(ValueError, "exclusive"):
            p.guarded_template(altered, wire[2], wire[3], pokemon_policy=True)


if __name__ == "__main__":
    unittest.main()
