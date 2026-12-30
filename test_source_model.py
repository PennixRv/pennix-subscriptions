import json
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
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
        fields = ("REGIONAL", "SOURCE_MODEL", "SOURCES", "POKEMON", "SOURCE_LABELS", "CHATGPT_SG", "CHATGPT_LIANGXIN",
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

    def regional(self):
        self.config.update(version=3, policy_mode="regional")
        del self.config["roles"], self.config["native_unlock_job"]
        primary = self.config["probes"]["primary"]
        self.config["probes"]["chatgpt"] = {"primary": primary, "common": primary,
                                           "backup": "https://backup.example.org/generate_204"}
        self.config["sources"][2]["multiplier_limit"] = 5
        return self.load()

    def test_regional_source_identity_and_job_bindings(self):
        self.regional()
        self.assertTrue(p.REGIONAL)
        self.assertIsNone(p.POKEMON)
        self.assertEqual(p.SOURCE_LABELS, {"first": "First", "second": "Second", "special": "Special", "extra": "Other"})
        self.assertEqual(p.SOURCES, ("source-a", "source-b", "source-c", "source-d"))
        self.assertTrue(p.regional_source("first|SG|1")["chatgpt"])
        self.config["sources"][1].update(enabled=False)
        self.config["sources"][0].update(source="replacement", job="New census", chatgpt=False)
        self.load()
        self.assertEqual(p.SOURCES, ("replacement", "source-c", "source-d"))
        self.assertFalse(p.regional_source("first|SG|1")["chatgpt"])
        self.assertEqual(p.source_binding("replacement")["job"], "New census")
        self.config["sources"][2].pop("multiplier_limit")
        with self.assertRaises(ValueError):
            self.load()

    def test_regional_membership_and_expiry_across_profiles(self):
        self.regional()
        probes = self.config["probes"]
        del probes["health"], probes["chatgpt"], probes["exit"]["trace"]
        args = self.load()
        for extra in ({"health": ["https://other.test/"]}, {"chatgpt": {}},
                      {"exit": {"trace": "https://other.test/", **probes["exit"]}}):
            with patch.dict(probes, extra), self.assertRaises(ValueError):
                self.load()
        now = datetime(2026, 12, 28, tzinfo=UTC)
        stamp = int(now.timestamp() * 1000)
        measured = now - timedelta(minutes=1)
        receipt = ("census", measured - timedelta(seconds=1), measured + timedelta(seconds=1))
        rows = [
            ("first", "SG", 499, "plain"), ("second", "US", 1499, "reserve"),
            ("first", "SG", 500, "slow"), ("second", "US", 1500, "slower"),
            ("special", "SG", 100, "[5x]"), ("special", "SG", 200, "[1x]"),
            ("special", "SG", 100, "[5.01x]"), ("special", "US", 300, "[2x]"),
            ("extra", "JP", 100, "other"),
        ]
        aliases, members, nodes, exits, endpoints, records = {}, {}, [], {}, {}, []
        for number, (prefix, country, delay, label) in enumerate(rows, 1):
            name = f"{prefix}|{country}|{number}"
            node = {"name": name, "type": "ss", "server": f"192.0.2.{number}", "port": 443,
                    "cipher": "aes-128-gcm", "password": "fixture"}
            nodes.append(node)
            identity = explicit_paths([node])[name][1]
            aliases[label] = name
            members[label] = dict(source=p.regional_source(name)["source"], delay_status="success",
                                  delay_time=delay, landing_ip="8.8.8.8" if prefix == "special" else "8.8.4.4",
                                  unlock_check_at=measured.isoformat(), latency_check_at=measured.isoformat(),
                                  unlock_summary=json.dumps({"providers": [
                                      {"provider": "openai", "status": "available", "region": country}]}))
            exits[identity] = "8.8.8.8"
            endpoints[identity] = {"states": {args.probes["primary"]: "success"},
                                   "client_checks": {args.probes["primary"]: ("success", 0.2)}}
            records.extend([Observation(identity, "health", stamp, stamp, "success"),
                            Observation(identity, "exit", stamp, stamp, "success", country, exits[identity],
                                        {"json": country})])
        native = p.native_ai_observations(nodes, aliases, members, now, batch=dict.fromkeys(p.SOURCES, receipt),
                                         exits=exits)
        state = {"round": stamp, "outage": False, "records": list(map(asdict, records + native)), "speed": {},
                 "ipv4_verified": dict.fromkeys(exits, stamp), "health_endpoints": endpoints,
                 "health_urls": [args.probes["primary"]]}
        bundle = {"rule-providers": {}, "rules": ["DOMAIN,ai.test,ChatGPT",
                  f"DOMAIN,telegram.test,{p.TELEGRAM_GROUP}", f"MATCH,{p.DEFAULT}"]}
        rates = p.multiplier_rates(aliases)
        self.assertIsNone(rates[aliases["[5.01x]"]])
        self.assertIsNone(p.multiplier_rates({"plain": aliases["[5x]"], "[5x]": aliases["[5x]"]})[aliases["[5x]"]])
        self.assertEqual(p.multiplier_rates({"plain": aliases["[5x]"]})[aliases["[5x]"]], (Decimal(1), False))
        paths = explicit_paths(nodes)
        eligible, _ = p.regional_routes(paths, native, rates, set())
        self.assertNotIn(paths[aliases["[5.01x]"]][1], eligible)
        self.assertIn(paths[aliases["[5x]"]][1], eligible)
        self.assertIn(paths[aliases["[1x]"]][1], eligible)
        def render(**options):
            return p.guarded_pair(bundle, nodes, state, "home.test", "https://geo.test", stamp,
                                  primary_health_url=args.probes["primary"], rates=rates, **options)
        self.config["chatgpt_ordering"] = "stable-v1"
        self.load()
        rounds = [{"round": stamp - 900_000 + i * 300_001, "finished": stamp - 899_000 + i * 300_001,
                   "primary": {"samples": {key: ["success", .2] for key in exits}}} for i in range(3)]
        decision = {}
        for kind, (raw, wire) in render(regional_context={
                "rounds": rounds, "baseline": None, "at": stamp, "batch": "fixture",
                "scheduled": False, "policy": "test"}, regional_decision=decision).items():
            profile = p.guarded_at(raw, wire, stamp)
            groups = {g["name"]: g for g in profile["proxy-groups"]}
            self.assertNotIn("ChatGPT SG", groups)
            self.assertEqual(groups["ChatGPT"]["proxies"], [
                "First|SG|1", "Special|SG|5×|5", "Special|SG|1×|6", "Second|US|2", "Special|US|2×|8"])
            self.assertEqual(set(wire[3]["ChatGPT"]), set(groups["ChatGPT"]["proxies"]))
            self.assertEqual(groups["ChatGPT"]["interval"], 120 if kind == p.PHONE else 60)
            expired = p.guarded_at(raw, wire, stamp + 12 * HOUR)
            self.assertEqual(next(g for g in expired["proxy-groups"] if g["name"] == "ChatGPT")["proxies"],
                             ["REJECT"])
        for kind, (raw, wire) in render().items():
            profile = p.guarded_at(raw, wire, stamp)
            groups = {g["name"]: g for g in profile["proxy-groups"]}
            self.assertEqual(groups["ChatGPT"]["proxies"], ["ChatGPT SG", "ChatGPT US"])
            sg, us = groups["ChatGPT SG"], groups["ChatGPT US"]
            self.assertEqual(sg["proxies"], ["First|SG|1", "Special|SG|5×|5", "Special|SG|1×|6"])
            self.assertEqual(us["proxies"], ["Second|US|2", "Special|US|2×|8"])
            self.assertEqual(sg["interval"], 120 if kind == p.PHONE else 60)
            self.assertEqual(us["type"], "url-test")
            self.assertNotIn("Special|SG|5.01×|7", {n["name"] for n in profile["proxies"]})
            expired = p.guarded_at(raw, wire, stamp + 12 * HOUR - 60000)
            self.assertEqual(next(g for g in expired["proxy-groups"] if g["name"] == "ChatGPT")["proxies"],
                             ["REJECT"])
            self.assertGreater(p.ordinary_until(raw, wire), stamp + 12 * HOUR - 60000)
        for raw, wire in render(retain_chatgpt={}).values():
            groups = {g["name"]: g for g in p.guarded_at(raw, wire, stamp)["proxy-groups"]}
            self.assertEqual(groups["ChatGPT"]["proxies"], ["REJECT"])
        first = aliases["plain"]
        extra = aliases | {"second-alias": first}
        for summary, expected in (("{}", False), (members["plain"]["unlock_summary"], True)):
            result = p.native_ai_observations(nodes, extra, members | {
                "second-alias": members["plain"] | {"delay_time": 100, "unlock_summary": summary}},
                now, batch=dict.fromkeys(p.SOURCES, receipt), exits=exits)
            self.assertEqual(any(row.native_name == first for row in result), expected)
        path = explicit_paths(nodes)[first][1]
        endpoints[path]["client_checks"][args.probes["primary"]] = ("http_403", 0.1)
        for _, wire in render(retain_chatgpt={"ChatGPT SG": {path: stamp + HOUR}}).values():
            self.assertNotIn("First|SG|1", wire[3]["ChatGPT SG"])
        nodes[4].update({k: v for k, v in nodes[0].items() if k != "name"})
        state["records"] = list(map(asdict, records + p.native_ai_observations(
            nodes, aliases, members, now, batch=dict.fromkeys(p.SOURCES, receipt), exits=exits)))
        for raw, wire in render().values():
            self.assertFalse(any(n["name"].endswith(("|1", "|5")) for n in wire[0]))

        # Replace the first provider, retire one, add another and rename the dedicated source.
        sources = self.config["sources"]
        sources[0].update(id="north", name="North", source="new-source", job="new-census")
        sources[2].update(name="Reserve")
        sources[3]["enabled"] = False
        sources.append(sources[0] | {"id": "south", "name": "South", "source": "another-source"})
        self.load()
        nodes.pop()
        del members["other"], aliases["other"]
        nodes[0]["name"] = aliases["plain"] = "north|SG|1"
        nodes[2]["name"] = aliases["slow"] = "south|SG|3"
        members["plain"].update(source="new-source")
        members["slow"].update(source="another-source", delay_time=100)
        nodes[4]["server"] = "192.0.2.5"
        endpoints[path]["client_checks"][args.probes["primary"]] = ("success", 0.2)
        rates = p.multiplier_rates(aliases)
        state["records"] = list(map(asdict, records + p.native_ai_observations(
            nodes, aliases, members, now, batch=dict.fromkeys(p.SOURCES, receipt), exits=exits)))
        for raw, wire in render().values():
            groups = {g["name"]: g for g in p.guarded_at(raw, wire, stamp)["proxy-groups"]}
            self.assertEqual(set(groups["ChatGPT SG"]["proxies"]),
                             {"North|SG|1", "South|SG|3", "Reserve|SG|5×|5", "Reserve|SG|1×|6"})
            self.assertEqual(groups[p.DEFAULT]["proxies"],
                             [f"{p.DEFAULT} {label}" for label in ("North", "Second", "South")])
            self.assertFalse(any("Other" in name or "First" in name for name in groups))
            self.assertFalse(any(n.startswith("Reserve|") for g in groups.values()
                                 if g["name"] not in p.REGIONAL_POOLS.values() for n in g["proxies"]))

        # Five healthy SG paths from one ordinary source must not be reduced to a quota.
        for number in range(10, 14):
            name = f"north|SG|{number}"
            nodes.append(nodes[0] | {"name": name, "server": f"192.0.2.{number}"})
            identity = explicit_paths([nodes[-1]])[name][1]
            aliases[name], members[name] = name, members["plain"] | {"delay_time": 80}
            state["ipv4_verified"][identity] = stamp
            endpoints[identity] = deepcopy(endpoints[path])
            exits[identity] = exits[path]
            records.extend([Observation(identity, "health", stamp, stamp, "success"),
                            Observation(identity, "exit", stamp, stamp, "success", "SG", exits[identity],
                                        {"json": "SG"})])
        state["records"] = list(map(asdict, records + p.native_ai_observations(
            nodes, aliases, members, now, batch=dict.fromkeys(p.SOURCES, receipt), exits=exits)))
        for raw, wire in render().values():
            self.assertEqual(sum(n.startswith("North|") for n in wire[3]["ChatGPT SG"]), 5)
        for raw, wire in render(withdrawals={path: {"state": "withdrawn"}}).values():
            self.assertEqual(sum(n.startswith("North|") for n in wire[3]["ChatGPT SG"]), 4)
        for raw, wire in render().values():
            self.assertEqual(sum(n.startswith("North|") for n in wire[3]["ChatGPT SG"]), 5)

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

    def test_ordinary_only_compatibility_reads_committed_fields_without_changing_legacy_inputs(self):
        del self.config["roles"]["dedicated"]
        self.config["sources"] = [row for row in self.config["sources"] if row["id"] != "special"]
        self.load()
        self.assertIsNone(p.POKEMON)
        template = self.directory / "inventory.yaml"
        template.write_text("proxies: []\n")
        for model in (p.SOURCE_MODEL, None):
            with (self.subTest(list_model=model is not None),
                  patch.object(p, "SOURCE_MODEL", model), patch.object(p, "HOME", self.directory),
                  patch.object(p, "read_native", side_effect=lambda phase, read: read(object())),
                  patch.object(p, "inventory_rows", side_effect=RuntimeError("fixture_read_boundary")) as rows):
                with self.assertRaisesRegex(RuntimeError, "fixture_read_boundary"):
                    p.guarded_inputs("census", "test")
                self.assertEqual(rows.call_args.kwargs["committed_fields"], model is not None)
            with (patch.object(p, "SOURCE_MODEL", model),
                  patch.object(p, "read_subscription", return_value={"url": "/synthetic"}),
                  patch.object(p, "template_path", return_value=template),
                  patch.object(p, "snapshot", side_effect=RuntimeError("fixture_read_boundary")) as snapshot):
                with self.assertRaisesRegex(RuntimeError, "fixture_read_boundary"):
                    p.prepare_inventory(())
                self.assertEqual(snapshot.call_args.kwargs["committed_fields"], model is not None)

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
