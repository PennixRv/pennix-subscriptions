import json
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing, nullcontext
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import yaml

import publisher
import source_fetch
from node_probe import explicit_paths
from qualification import HOUR, STABILITY_GAP, Observation

HERE = Path(__file__).resolve().parent
NODE = {"name": "D|US|1", "type": "ss", "server": "192.0.2.10", "port": 443,
        "cipher": "aes-128-gcm", "password": "fixture"}
OTHER = NODE | {"name": "L|ZZ|1", "server": "192.0.2.11"}


def rule_bundle():
    return {
        "rule-providers": {"fixture": {"type": "inline", "behavior": "domain",
                                      "payload": ["+.local.test"]}},
        "rules": [f"DOMAIN,fixture-{i}.test,{group}" for i, group in enumerate(sorted(publisher.AI))]
        + [f"DOMAIN,telegram.test,{publisher.TELEGRAM_GROUP}", "RULE-SET,fixture,DIRECT",
           f"MATCH,{publisher.DEFAULT}"],
    }


def candidate(preferred=None, telegram=()):
    bundle = rule_bundle()
    bundle["rules"] = [f"DOMAIN,fixture-{i}.test,{name}" for i, name in enumerate(sorted(publisher.LEGACY_AI))] + [
        f"DOMAIN,telegram.test,{publisher.LEGACY_TELEGRAM}", "RULE-SET,fixture,DIRECT",
        f"MATCH,{publisher.LEGACY_DEFAULT}",
    ]
    return publisher.candidate(bundle, [NODE, OTHER], preferred or {}, telegram, "home.test", "https://geo.home.test")


def group(profile, name):
    return next(group for group in profile["proxy-groups"] if group["name"] == name)


def guarded_pair(bundle, nodes, state, *args, **kwargs):
    proof = {row["identity"]: row["observed_at"] for row in state["records"]
             if row["metric"] == "health" and row["result"] == "success"}
    return publisher.guarded_pair(bundle, nodes, {"ipv4_verified": proof, **state}, *args, **kwargs)


def js_render(config, now, script=None):
    return subprocess.check_output(
        ["node", "-e",
         """const fs = require("fs"), vm = require("vm");
const [script, input] = JSON.parse(fs.readFileSync(0, "utf8"));
const s = {Date:{now:() => Number(process.argv[2])}};
vm.runInNewContext(script, s);
process.stdout.write(s.subMod(input, "clash"));""",
         "fixture", str(now)],
        input=json.dumps([script or (HERE / "home-managed.js").read_text(),
                          publisher.dump_profile(config)]).encode(),
    )


class ProfileTest(unittest.TestCase):
    def test_equal_numeric_multiplier_texts_remain_one_ranking_tier(self):
        now = 20 * HOUR
        nodes = [NODE | {"name": f"Pokemon|SG|{i}", "port": 450 + i} for i in (1, 2)]
        ids = {name: pair[1] for name, pair in explicit_paths(nodes).items()}
        a, b = ids.values()
        records = [asdict(Observation(identity, metric, now, now, "success", "SG",
                                     "8.8.8.8" if metric == "exit" else None,
                                     native_name=name if metric == "openai" else None))
                   for name, identity in ids.items() for metric in ("health", "exit", "openai")]
        observed = {"outage": False, "round": now, "records": records, "speed": {}}
        pools = [*publisher.CHATGPT_PRIORITY, publisher.CHATGPT_DASHO]
        context = {"groups": pools, "active": pools, "at": now, "baseline_round": 1,
                   "probe_policy": "fixture", "history_stamp": "fixture", "windows": list(range(6)),
                   "history": [{a: "fail" if i < 2 else "pass", b: "pass"} for i in range(6)]}
        ranking = {}
        guarded_pair(rule_bundle(), nodes, observed | {"ranking_observations": observed}, "home.test",
                     "https://geo.home.test", now, full_names=True, priority={}, ranking=ranking,
                     ranking_context=context, rates=publisher.multiplier_rates(
                         {"first [1x]": nodes[0]["name"], "second [1.0x]": nodes[1]["name"]}))
        self.assertEqual(ranking["members"][publisher.CHATGPT_SG], [b, a])

    def test_pokemon_groups_use_stable_order_and_keep_withdrawal_across_new_snapshots(self):
        now = 20 * HOUR
        nodes = [NODE, OTHER, *(NODE | {"name": f"Pokemon|SG|{i}", "port": 450 + i}
                               for i in (1, 2, 3))]
        ids = {name: pair[1] for name, pair in explicit_paths(nodes).items()}
        a, b, c = (ids[f"Pokemon|SG|{i}"] for i in (1, 2, 3))
        state = {"outage": False, "round": now, "speed": {
            c: {"observed_at": now, "payload_bytes": 4_000_000, "duration": 1.0, "valid": True}},
                 "records": [asdict(Observation(identity, "health", now, now, "success"))
                             for identity in ids.values()]}
        for identity in (a, b, c):
            state["records"].append(asdict(Observation(identity, "exit", now, now, "success", "SG", "8.8.8.8")))
        for identity, country in ((a, "SG"), (b, "SG"), (ids[NODE["name"]], "US")):
            state["records"].append(asdict(Observation(identity, "openai", now, now, "success", country)))
        state["records"].append(asdict(Observation(ids[NODE["name"]], "exit", now, now, "success", "US", "8.8.8.8")))
        sg = publisher.CHATGPT_SG
        order_key = publisher.POKEMON_ORDER_KEY
        rates = publisher.multiplier_rates({"p1 [3x]": "Pokemon|SG|1", "p1 [3.0×]": "Pokemon|SG|1",
                                          "p2": "Pokemon|SG|2", "p3 [8x]": "Pokemon|SG|3"})
        state["client_health_controls"] = [publisher.CLIENT_HEALTH_URL]
        state["health_endpoints"] = {ids[NODE["name"]]: {"states": {"a": "success", "b": "success"},
                                                        "client_ready": [publisher.CLIENT_HEALTH_URL]}}
        def render(prior, policy):
            orders = {}
            for raw, wire in guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test",
                                          now, full_names=True, preferred_order=prior,
                                          withdrawals=policy, orders=orders, rates=rates).values():
                result = publisher.guarded_at(raw, wire, now)
                self.assertEqual(result, yaml.safe_load(js_render(raw, now, publisher.guarded_script(
                    {raw["x-home-snapshot"]: wire}))))
                self.assertEqual(group(result, sg)["type"], "fallback")
                self.assertEqual(group(result, "ChatGPT Dasho")["type"], "fallback")
                self.assertEqual(group(result, publisher.DEFAULT)["proxies"],
                                 [f"{publisher.DEFAULT} {v}" for v in ("Dasho", "Liangxin")])
                leaves = set(group(result, sg)["proxies"])
                names = {n["name"] for n in result["proxies"]}
                self.assertEqual(leaves, {n for n in names if n.startswith("Pokemon|")})
                self.assertNotIn(order_key, {g["name"] for g in result["proxy-groups"]})
                self.assertTrue(all(not leaves.intersection(g["proxies"])
                                    for g in result["proxy-groups"] if g["name"] != sg))
                # An indirect jump into the parent would bypass rule-mode exclusivity.
                malformed = {**result, "proxies": wire[0], "proxy-groups": deepcopy(wire[1])}
                normal = group(malformed, publisher.DEFAULT)
                normal["proxies"].append(publisher.CHATGPT)
                with self.assertRaisesRegex(ValueError, "exclusive"):
                    publisher.guarded_template(malformed, wire[2], wire[3], pokemon_policy=True)
                self.assertEqual(group(result, publisher.TELEGRAM_GROUP)["proxies"],
                                 [f"{publisher.DEFAULT} {source}" for source in ("Dasho", "Liangxin")])
                self.assertIn("Dasho|US|1", {n["name"] for n in result["proxies"]})
            return orders

        with TemporaryDirectory() as tmp, patch.object(publisher, "HOME", Path(tmp)):
            publisher.change_withdrawals("init")
            self.assertEqual(render({order_key: [a, b]}, publisher.read_withdrawals()["paths"])[order_key], [b, a])
            publisher.change_withdrawals("withdraw", a, "synthetic failure")
            for _ in range(2):
                self.assertEqual(render({order_key: [a, b]}, publisher.read_withdrawals()["paths"])[order_key], [b])
            policy = json.loads(subprocess.check_output([
                sys.executable, "-c",
                "import json,sys,publisher; from pathlib import Path; "
                "publisher.HOME=Path(sys.argv[1]); print(json.dumps(publisher.read_withdrawals()))",
                tmp,
            ], cwd=HERE))
            self.assertEqual(render({order_key: [a, b]}, policy["paths"])[order_key], [b])
            with patch.object(publisher, "POKEMON", {"source": "pokemon"}):
                with self.assertRaisesRegex(RuntimeError, "policy changed"):
                    publisher.verify_stability({"chatgpt_withdrawals": 0}, None)
            publisher.change_withdrawals("release", a, "synthetic recovery")
            self.assertEqual(render({order_key: [b]}, publisher.read_withdrawals()["paths"])[order_key], [b, a])

    def test_dasho_native_admission_relaxes_ip_only_for_chatgpt(self):
        now = datetime(2026, 12, 18, 2, tzinfo=UTC)
        measured = (now - timedelta(minutes=2)).isoformat()
        identity = explicit_paths([NODE])[NODE["name"]][1]
        receipt = {"dasho": ("receipt", now - timedelta(minutes=3), now - timedelta(minutes=1))}
        base = dict(source="dasho", unlock_check_at=measured, latency_check_at=measured,
                    delay_status="success", delay_time=1499, landing_ip="8.8.8.8",
                    unlock_summary=json.dumps({"providers": [
                        {"provider": provider, "status": "available", "region": "US"}
                        for provider in ("openai", "gemini", "claude")]}))
        with patch.object(publisher, "POKEMON", {"source": "pokemon"}):
            for delta, expected in (({}, ["openai"]), ({"delay_time": 1000}, ["openai"]),
                                    ({"delay_time": 1500}, []), ({"delay_time": True}, []),
                                    ({"delay_status": "unknown"}, []),
                                    ({"latency_check_at": now.isoformat()}, [])):
                result = publisher.native_ai_observations([NODE], {"d": NODE["name"]}, {"d": base | delta},
                                                         now, batch=receipt, exits={identity: "8.8.4.4"})
                self.assertEqual([item.metric for item in result], expected)
            for region in ("SG", "US"):
                row = base | {"unlock_summary": json.dumps({"providers": [
                    {"provider": "openai", "status": "available", "region": region}]})}
                denied = set()
                result = publisher.native_ai_observations(
                    [NODE], {"d": NODE["name"]}, {"d": row}, now, batch=receipt,
                    exits={identity: "8.8.4.4"}, chatgpt_denied=denied)
                self.assertEqual([item.result for item in result],
                                 ["success" if region == "US" else "failed"])
                self.assertEqual(NODE["name"] in denied, region != "US")

    def test_liangxin_native_openai_requires_same_window_but_not_same_ip(self):
        now = datetime(2026, 12, 20, 10, 55, tzinfo=UTC)
        measured = (now - timedelta(minutes=2)).isoformat()
        identity = explicit_paths([OTHER])[OTHER["name"]][1]
        receipt = {"liangxin": ("receipt", now - timedelta(minutes=3), now - timedelta(minutes=1))}
        base = dict(source="liangxin", latency_check_at=measured, unlock_check_at=measured,
                    delay_status="success", delay_time=499, landing_ip="8.8.8.8")
        for delay, stamp, status, region, expected in (
            (499, measured, "available", "SG", ["success"]),
            (500, measured, "available", "SG", []),
            (499, now.isoformat(), "available", "SG", []),
            (499, measured, "error", "SG", ["failed"]),
            (499, measured, "available", "US", ["failed"]),
        ):
            payload = {"providers": [{"provider": provider, "status": status, "region": region}
                                     for provider in ("openai", "gemini")]}
            row = base | dict(delay_time=delay, latency_check_at=stamp, unlock_summary=json.dumps(payload))
            verified = publisher.native_ai_observations([OTHER], {"l": OTHER["name"]}, {"l": row}, now,
                batch=receipt, exits={identity: "2001:4860:4860::8888"}, legacy_census=(True, True))
            self.assertEqual([(item.metric, item.result) for item in verified],
                             [("openai", result) for result in expected])

    def test_liangxin_priority_is_verified_and_us_stays_in_the_ordinary_pool(self):
        now, health = 20 * HOUR, publisher.CLIENT_HEALTH_URL
        priority_pools = publisher.CHATGPT_PRIORITY
        dasho = publisher.CHATGPT_DASHO
        us = OTHER | {"name": "L|US|2", "server": "192.0.2.12"}
        pokemon = NODE | {"name": "Pokemon|SG|1", "server": "pokemon.fixture.test"}
        nodes = [NODE, OTHER, us, pokemon]
        ids = {name: pair[1] for name, pair in explicit_paths(nodes).items()}
        records = []
        endpoints = {}
        for node, country, native_ms, head in ((NODE, "US", 320, .16), (OTHER, "SG", 150, .14),
                                                (us, "US", 220, .12), (pokemon, "SG", 200, .20)):
            name = node["name"]
            identity = ids[name]
            records.extend(asdict(item) for item in (
                Observation(identity, "health", now, now, "success"),
                Observation(identity, "openai", now, now, "success", country,
                            native_name=name, latency_ms=native_ms),
                Observation(identity, "exit", now, now, "success", country,
                            exit_checks={"trace": country, "json": country}),
            ))
            endpoints[identity] = {"states": {"a": "success", "b": "success"},
                                   "client_ready": [health], "client_checks": {health: ("success", head)}}
        state = {"outage": False, "round": now, "records": records, "speed": {},
                 "health_endpoints": endpoints, "client_health_controls": [health]}
        legacy_exit = {**state, "health_endpoints": {}}
        for raw, wire in guarded_pair(rule_bundle(), [us], legacy_exit,
                                      "home.test", "https://geo.home.test", now, full_names=True).values():
            old_pool = group(publisher.guarded_at(raw, wire, now), publisher.CHATGPT_LIANGXIN)
            self.assertEqual((old_pool["type"], old_pool["proxies"]), ("url-test", ["Liangxin|US|2"]))

        def render(previous, expected, *, withdrawn=(), flags=None, shadow=None):
            priority = {}
            options = dict(full_names=True, previous_priority=previous,
                           stable=flags if flags is not None else dict.fromkeys(ids.values(), now + HOUR),
                           rates={pokemon["name"]: (publisher.Decimal("1"), False)},
                           withdrawals={key: {"state": "withdrawn"} for key in withdrawn})
            profiles = guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test",
                                    now, priority=priority, **options)
            if shadow is not None:
                observed_priority = {}
                with self.assertLogs(publisher.LOGGER, "INFO") as captured:
                    observed = guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test",
                                            now, priority=observed_priority, shadow_sample=(now, shadow), **options)
                self.assertEqual(observed, profiles)
                self.assertEqual(observed_priority, priority)
                report = json.loads(next(line.split(" report=", 1)[1] for line in captured.output
                                         if " report=" in line))
                self.assertEqual(report["suggested_groups"], expected)
                self.assertEqual(report["formal_groups"], expected)
                self.assertEqual(report["backup_entry_exit"]["Pokemon:1/Dasho:1"], ["unknown", "unknown"])
                self.assertEqual(report["backup_entry_exit"]["Liangxin:1/Dasho:1"], ["different", "unknown"])
                self.assertFalse(any(identity in str(report) for identity in ids.values()))
                with (patch.object(publisher.stability_shadow, "suggested_order",
                                   side_effect=ValueError("private fixture reference")),
                      self.assertLogs(publisher.SHADOW_LOGGER, "WARNING") as errors):
                    self.assertEqual(guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test",
                                                 now, priority=observed_priority, shadow_sample=(now, shadow),
                                                 **options), profiles)
                self.assertIn("report_error", errors.output[0])
                self.assertNotIn("private fixture reference", errors.output[0])
                with (patch.object(publisher, "guarded_template", side_effect=ValueError("formal validation")),
                      self.assertRaisesRegex(ValueError, "formal validation")):
                    guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now,
                                 priority=observed_priority, shadow_sample=(now, shadow), **options)
            for raw, wire in profiles.values():
                result = publisher.guarded_at(raw, wire, now)
                self.assertEqual(group(result, publisher.CHATGPT)["proxies"], expected)
                self.assertEqual(group(result, publisher.CHATGPT_LIANGXIN)["type"], "fallback")
                self.assertTrue(any(name.endswith("|2") for name in
                                    group(result, f"{publisher.DEFAULT} Liangxin")["proxies"]))
                self.assertTrue(all("|SG|" in name or name == "REJECT" for name in
                                    group(result, publisher.CHATGPT_LIANGXIN)["proxies"]))
                self.assertEqual(yaml.safe_load(js_render(raw, now, publisher.guarded_script(
                    {raw["x-home-snapshot"]: wire}))), result)
            return priority

        history = [{identity: "pass" if name == NODE["name"] or i >= 2 else "fail"
                    for name, identity in ids.items()} for i in range(6)]
        liangxin_first = render({}, [*priority_pools[::-1], dasho], shadow=history)
        self.assertEqual(liangxin_first["reason"], "liangxin-leads-both")
        self.assertEqual(render(liangxin_first, [priority_pools[0], dasho],
                                withdrawn=(ids[OTHER["name"]],))["order"], list(priority_pools[::-1]))
        endpoints[ids[OTHER["name"]]]["client_checks"][health] = ("success", .18)
        self.assertEqual(render(liangxin_first, [*priority_pools[::-1], dasho])["reason"], "no-clear-lead")
        for row in records:
            if row["metric"] == "openai" and row["identity"] == ids[pokemon["name"]]:
                row["latency_ms"] = 90
        endpoints[ids[pokemon["name"]]]["client_checks"][health] = ("success", .12)
        self.assertEqual(render(liangxin_first, [*priority_pools, dasho])["reason"], "pokemon-leads-both")

        common = "https://connect.rom.miui.com/generate_204"
        dedicated = deepcopy(state)
        for row in dedicated["health_endpoints"].values():
            row["client_ready"].append(common)
            row["client_checks"][common] = ("success", .15)
        fixed = {}
        steady = dict.fromkeys(ids.values(), now + HOUR)
        common_options = dict(full_names=True, stable=steady, previous_priority=liangxin_first,
                              rates={pokemon["name"]: (publisher.Decimal("1"), False)})
        primary_body = guarded_pair(rule_bundle(), nodes, dedicated, "home.test", "https://geo.home.test",
                                    now, priority=fixed, chatgpt_health_url=common, **common_options)
        self.assertEqual(fixed["order"], list(priority_pools[::-1]))
        self.assertEqual(fixed["comparison"], {})
        for kind, (raw, wire) in primary_body.items():
            body = publisher.guarded_at(raw, wire, now)
            self.assertIs(body["unified-delay"], False)
            for pool in (publisher.CHATGPT, *publisher.CHATGPT_PRIORITY, publisher.CHATGPT_DASHO):
                settings = group(body, pool)
                self.assertEqual(settings["url"], common)
                self.assertEqual(settings["expected-status"], 204)
                self.assertEqual(settings["interval"], 120 if kind == "flclash-phone" else 60)
                self.assertEqual(settings["timeout"], 5000)
                self.assertIs(settings["lazy"], False)
                self.assertEqual(settings.get("max-failed-times"), 2 if pool == publisher.CHATGPT_DASHO else None)
            self.assertNotIn("timeout", group(body, publisher.DEFAULT))

        # Formal ranking, unlike the old shadow, controls all three actual projections.
        from itertools import permutations
        pool_ids = {publisher.CHATGPT_SG: ids[pokemon["name"]],
                    publisher.CHATGPT_LIANGXIN: ids[OTHER["name"]], dasho: ids[NODE["name"]]}
        for expected in permutations(pool_ids):
            history = [{pool_ids[pool]: "fail" if i < rank * 2 else "pass"
                        for rank, pool in enumerate(expected)} for i in range(6)]
            context = {"groups": list(pool_ids), "active": list(pool_ids), "history": history,
                       "at": now, "baseline_round": now - 1, "history_stamp": "fixture",
                       "probe_policy": "fixture", "windows": list(range(6))}
            decision, orders = {}, {}
            profiles = guarded_pair(rule_bundle(), nodes, dedicated | {"ranking_observations": dedicated},
                                    "home.test", "https://geo.home.test", now, priority={},
                                    chatgpt_health_url=common, ranking_context=context, ranking=decision,
                                    orders=orders, **common_options)
            self.assertEqual(decision["active"], list(expected))
            for raw, wire in profiles.values():
                self.assertEqual(group(publisher.guarded_at(raw, wire, now), publisher.CHATGPT)["proxies"],
                                 list(expected))
                self.assertEqual(yaml.safe_load(js_render(raw, now, publisher.guarded_script(
                    {raw["x-home-snapshot"]: wire}))), publisher.guarded_at(raw, wire, now))
        # An unqualified alias in another source must not steal a qualified member's name.
        shared_nodes = [OTHER | {"name": pokemon["name"]} if node["name"] == pokemon["name"] else node
                        for node in nodes]
        shared_state = deepcopy(dedicated)
        for row in shared_state["records"]:
            if row["identity"] == ids[pokemon["name"]]:
                row["identity"] = ids[OTHER["name"]]
        shared = guarded_pair(rule_bundle(), shared_nodes, shared_state | {"ranking_observations": shared_state},
                              "home.test", "https://geo.home.test", now, priority={},
                              chatgpt_health_url=common, ranking_context=context, ranking={}, **common_options)
        for raw, wire in shared.values():
            names = group(publisher.guarded_at(raw, wire, now), publisher.CHATGPT_LIANGXIN)["proxies"]
            self.assertTrue(names and all(name.startswith("Liangxin|") for name in names))

        # A missing HEAD/unknown business result cannot extend an old deadline or undo a known denial.
        unknown = dedicated | {"records": [item for item in dedicated["records"] if item["metric"] != "openai"]}
        held = {priority_pools[0]: {ids[pokemon["name"]]: now + 1000},
                priority_pools[1]: {ids[OTHER["name"]]: now + 1000},
                dasho: {ids[NODE["name"]]: now + 1000}}
        for denied in ((), (OTHER["name"],)):
            fallback = guarded_pair(rule_bundle(), nodes, unknown, "home.test", "https://geo.home.test",
                                    now, priority={}, chatgpt_health_url=health, retain_chatgpt=held,
                                    denied_chatgpt=denied, **common_options)
            for raw, wire in fallback.values():
                body = publisher.guarded_at(raw, wire, now)
                self.assertEqual(group(body, publisher.CHATGPT)["url"], health)
                self.assertEqual(group(body, publisher.CHATGPT)["proxies"],
                                 [*priority_pools[::-1], dasho] if not denied else [priority_pools[0], dasho])
                self.assertEqual(group(publisher.guarded_at(raw, wire, now + 1000), publisher.CHATGPT)["proxies"],
                                 ["REJECT"])
        wrong_country = deepcopy(unknown)
        for row in wrong_country["records"]:
            if row["metric"] == "exit" and row["identity"] == ids[OTHER["name"]]:
                row.update(result="unknown", exit_country="US", exit_checks={"trace": "US", "json": "http_429"})
        rejected = guarded_pair(rule_bundle(), nodes, wrong_country, "home.test", "https://geo.home.test",
                                now, priority={}, chatgpt_health_url=health, retain_chatgpt=held, **common_options)
        for raw, wire in rejected.values():
            self.assertNotIn(priority_pools[1], group(publisher.guarded_at(raw, wire, now), publisher.CHATGPT)["proxies"])

        for row in records:
            if row["metric"] == "exit" and row["identity"] == ids[OTHER["name"]]:
                row["exit_checks"] = {"trace": "SG", "json": "US"}
        render(liangxin_first, [priority_pools[0], dasho])

        for row in records:
            if row["metric"] == "exit" and row["identity"] == ids[OTHER["name"]]:
                row["exit_checks"] = {"trace": "SG", "json": "SG"}
        recovered = endpoints[ids[OTHER["name"]]]
        recovered.update(client_checks={health: ("timeout", None)}, client_retry=("success", .10),
                         client_retested=True)
        render(liangxin_first, [*priority_pools[::-1], dasho])
        recovered["client_retry"] = ("http_403", None)
        render(liangxin_first, [priority_pools[0], dasho])

    def test_pokemon_rates_distinguish_unmarked_and_ambiguous(self):
        rates = publisher.multiplier_rates({"unmarked": "Pokemon|SG|1",
                                          "[3x] and [8x]": "Pokemon|SG|2",
                                          "【0x】": "Pokemon|SG|3",
                                          "[3x": "Pokemon|SG|4",
                                          "same [3.0x]": "Pokemon|SG|5",
                                          "same 【3×】": "Pokemon|SG|5",
                                          "[fast×]": "Pokemon|SG|6"})
        self.assertEqual(list(rates.values()), [(1, False), None, None, None, (3, True), None])

    def test_pokemon_admission_uses_same_receipt_strict_latency_and_exit(self):
        now = datetime(2026, 12, 17, 10, 55, tzinfo=UTC)
        measured = (now - timedelta(minutes=2)).isoformat()
        node = NODE | {"name": "Pokemon|SG|1"}
        identity = explicit_paths([node])[node["name"]][1]
        receipt = {"pokemon": ("receipt", now - timedelta(minutes=3), now - timedelta(minutes=1))}
        base = dict(source="pokemon", unlock_summary=json.dumps({"providers": [
            {"provider": "openai", "status": "available", "region": "SG"},
            {"provider": "claude", "status": "available", "region": "SG"}]}),
            unlock_check_at=measured, latency_check_at=measured, delay_status="success", landing_ip="8.8.8.8")
        for delta, exit_ip, expected in (({"delay_time": 499}, "8.8.8.8", 1),
                                         ({"delay_time": 500}, "8.8.8.8", 0),
                                         ({"delay_time": 499}, "8.8.4.4", 0),
                                         ({"delay_time": 499, "latency_check_at": now.isoformat()}, "8.8.8.8", 0)):
            with self.subTest(delta=delta, exit=exit_ip), patch.object(publisher, "POKEMON", {"source": "pokemon"}):
                result = publisher.native_ai_observations([node], {"p": node["name"]}, {"p": base | delta},
                                                         now, batch=receipt, exits={identity: exit_ip})
                self.assertEqual([item.metric for item in result], ["openai"] * expected)

        for status, expected in (("unknown", {node["name"]}), ("error", {node["name"]}),
                                 ("restricted", {node["name"]})):
            denials = set()
            sample = base | {"delay_time": 900, "unlock_summary": json.dumps(
                {"providers": [{"provider": "openai", "status": status, "region": "SG"}]})}
            with patch.object(publisher, "POKEMON", {"source": "pokemon"}):
                self.assertEqual(publisher.native_ai_observations(
                    [node], {"p": node["name"]}, {"p": sample}, now, batch=receipt,
                    chatgpt_denied=denials), [])
            self.assertEqual(denials, expected)
        denials = set()
        sample = base | {"delay_time": 500, "unlock_summary": '{"providers":[]}'}
        with patch.object(publisher, "POKEMON", {"source": "pokemon"}):
            self.assertEqual(publisher.native_ai_observations(
                [node], {"p": node["name"]}, {"p": sample}, now, batch=receipt, chatgpt_denied=denials), [])
        self.assertEqual(denials, {node["name"]})

    def test_pokemon_native_job_must_bind_full_source_and_preserve_probe_settings(self):
        cycle = datetime(2026, 12, 17, 10, tzinfo=UTC)
        start, end = (cycle - timedelta(minutes=15), cycle - timedelta(minutes=3))
        update = cycle - timedelta(minutes=30)
        complete = "订阅更新完成 (新增: 0, 更新: 1, 已存在或跳过: 0, 删除: 0)"
        with (closing(sqlite3.connect(":memory:")) as db,
              patch.object(publisher, "POKEMON", {"source": "pokemon", "job": "pokemon-census"})):
            db.row_factory = sqlite3.Row
            db.executescript(f"""
                CREATE TABLE tasks(id,name,type,trigger,status,started_at,completed_at,created_at,result,message,total);
                CREATE TABLE airports(id,name,enabled,success_count,last_run_time,{publisher.SOURCE_SETTINGS});
                CREATE TABLE nodes(id,source_id);
                INSERT INTO nodes VALUES(1,4);
                CREATE TABLE node_check_jobs(id,name,enabled,profile_id,scope,airport_ids,groups,tags,
                                             update_before_check,updated_at);
                CREATE TABLE node_check_profiles(id,updated_at,mode,include_handshake,detect_country,detect_unlock,
                                                 unlock_providers,latency_url,landing_ip_url,test_url,timeout);
            """)
            db.execute("INSERT INTO airports(id,name,enabled,success_count,last_run_time) VALUES(4,'pokemon',1,1,?)",
                       (update.isoformat(),))
            db.execute("INSERT INTO tasks VALUES('source','pokemon','sub_update','scheduled','completed',?,?,?,NULL,?,NULL)",
                       ((update - timedelta(seconds=1)).isoformat(), update.isoformat(), update.isoformat(), complete))
            db.execute("INSERT INTO tasks VALUES('job','pokemon-census','speed_test','scheduled','completed',?,?,?,?,NULL,1)",
                       (start.isoformat(), end.isoformat(), start.isoformat(),
                        json.dumps({"total": 1, "unlockEnabled": True, "unlockProviders": ["openai"]})))
            db.execute("INSERT INTO node_check_jobs VALUES(4,'pokemon-census',1,5,'filtered','[4]','[]','[]',0,?)",
                       (end.isoformat(),))
            db.execute("INSERT INTO node_check_profiles VALUES(5,?,'tcp',1,1,1,'openai','latency','exit','speed',5)",
                       (update.isoformat(),))
            members = {"p": dict(id=1, source="pokemon", link="fixture", content_hash="fixture",
                                 latency_check_at=start.isoformat(), delay_time=499, delay_status="success",
                                 landing_ip="8.8.8.8", unlock_check_at=start.isoformat(), unlock_summary="{}")}
            args = db, members, cycle + timedelta(minutes=50), cycle
            for update_before_check in (0, 1):
                with self.subTest(update_before_check=update_before_check):
                    db.execute("UPDATE node_check_jobs SET update_before_check=?", (update_before_check,))
                    self.assertEqual(publisher.pokemon_inputs(*args)[0], ("job", start, end))
                    with self.assertRaises(publisher.NativeUnlockPending):
                        publisher.pokemon_inputs(*args, primary_url="new-target")
                    self.assertEqual(publisher.pokemon_inputs(*args, primary_url="latency")[0], ("job", start, end))
                    for change in ("UPDATE node_check_profiles SET include_handshake=0",
                                   "UPDATE node_check_jobs SET airport_ids='[1,4]'",
                                   "UPDATE node_check_profiles SET mode='mihomo'",
                                   "UPDATE tasks SET total=2 WHERE id='job'",
                                   "UPDATE tasks SET status='error' WHERE id='source'",
                                   "UPDATE tasks SET status='running' WHERE id='source'",
                                   "UPDATE tasks SET message='partial' WHERE id='source'"):
                        db.execute("SAVEPOINT invalid")
                        db.execute(change)
                        with self.assertRaises(publisher.NativeUnlockPending):
                            publisher.pokemon_inputs(*args)
                        db.execute("ROLLBACK TO invalid")
                        db.execute("RELEASE invalid")
                    for statement, value in (
                        ("UPDATE tasks SET completed_at=? WHERE id='source'",
                         (start + timedelta(seconds=1)).isoformat()),
                        ("UPDATE node_check_jobs SET updated_at=?",
                         (end + timedelta(seconds=3)).isoformat()),
                    ):
                        db.execute("SAVEPOINT invalid")
                        db.execute(statement, (value,))
                        with self.assertRaises(publisher.NativeUnlockPending):
                            publisher.pokemon_inputs(*args)
                        db.execute("ROLLBACK TO invalid")
                        db.execute("RELEASE invalid")

    def test_native_non_available_statuses_are_diagnostics_not_qualifications(self):
        now = datetime.now(UTC).replace(microsecond=0)
        observed = (now - timedelta(minutes=2)).isoformat()
        node = NODE | {"name": "Pokemon|SG|1"}
        receipt = {"pokemon": ("receipt", now - timedelta(minutes=3), now - timedelta(minutes=1))}
        for status in ("unknown", "error", "partial", "restricted"):
            with self.subTest(status=status), patch.object(publisher, "POKEMON", {"source": "pokemon"}):
                diagnostic = {}
                results = publisher.native_ai_observations([node], {"p": node["name"]}, {"p": {
                    "source": "pokemon", "unlock_check_at": observed, "latency_check_at": observed,
                    "delay_time": 499, "delay_status": "success", "landing_ip": "8.8.8.8",
                    "unlock_summary": json.dumps({"providers": [
                        {"provider": "openai", "status": status, "region": "SG"},
                    ]}),
                }}, now, batch=receipt, diagnostics=diagnostic)
                self.assertEqual(results, [])
                self.assertEqual(diagnostic, {"pokemon": {"openai": {status: 1}}})

    def test_gemini_native_results_do_not_participate_in_managed_qualification(self):
        now = datetime.now(UTC)
        diagnostics = {}
        rows = [{"provider": "gemini", "status": status, "region": "US"}
                for status in ("available", "restricted")]
        records = publisher.native_ai_observations([NODE], {"d": NODE["name"]}, {"d": {
            "source": "dasho", "unlock_check_at": now.isoformat(),
            "unlock_summary": json.dumps({"providers": rows}),
        }}, now, diagnostics=diagnostics)
        self.assertEqual(records, [])
        self.assertEqual(diagnostics, {})

    def test_source_operator_hints_are_positive_explicit_and_canonical(self):
        for original, hint in {
            "香港 [移动]": "移动",
            "台湾（中國聯通）": "联通",
            "日本｜电信": "电信",
            "美国 01 · 联通／移动推荐": "移动联通",
            "香港06电信移动联通推荐": "三网",
            "香港 02 电信联通移动推荐": "三网",
            "新加坡 [三网推荐]": "三网",
            "东京 三网通": "三网",
            "美国 [CUCC+CTCC]": "联通电信",
            "日本 [中国移动＋中国电信]": "移动电信",
            "适配移动端": "",
            "美国 不适用电信": "",
            "美国 联通推荐，不支持电信": "",
            "美国 3XCTCC": "",
            "美国 家宽": "",
        }.items():
            with self.subTest(original=original):
                self.assertEqual(publisher.operator_hint(original), hint)
        self.assertEqual(publisher.source_operators({
            "节点 [移动]": "D|US|1", "节点 [联通]": "D|US|1",
            "节点 [电信联通推荐]": "D|SG|2", "别名 [联通+电信]": "D|SG|2",
            "不含标注的节点": "L|JP|1",
        }), {"D|SG|2": "联通电信"})

    def test_source_regions_require_unambiguous_clues_across_aliases(self):
        self.assertEqual(publisher.source_regions({
            "🇺🇸美国圣何塞02｜三网": "D|1", "US04｜三网": "D|1",
            "🇸🇬新加坡高速03|BGP|CTCUCM": "L|2",
            "英国伦敦01": "L|3", "London 02": "L|3",
            "🇺🇸日本01": "D|4", "USA": "D|4",
            "美国02": "D|5", "Singapore 03": "D|5",
            "asus 03": "D|6",
        }), {"D|1": "US", "L|2": "SG", "L|3": "GB"})

    def test_star_is_not_a_rank_penalty_and_uses_native_unlock_in_all_three_profiles(self):
        now = 6 * HOUR
        nodes = [NODE | {"name": f"D|US|{i}", "port": 410 + i} for i in range(1, 6)]
        identities = {n: row[1] for n, row in explicit_paths(nodes).items()}
        hints = {name: "US" for name in identities}
        state = {"outage": False, "round": now, "records": [], "speed": {}, "latencies": {}}
        exits = [("unknown", None, None, {}),
                 ("success", "US", "1.1.1.1", {"trace": "US", "json": "US"}),
                 ("unknown", "SG", None, {"trace": "SG", "json": "http_429"}),
                 ("failed", None, None, {"trace": "GB", "json": "US"}),
                 ("success", "US", None, {"trace": "US", "json": "US"})]
        for i, (identity, exit_case) in enumerate(zip(identities.values(), exits, strict=True)):
            state["latencies"][identity] = (i + 1) / 10
            state["records"] += [asdict(Observation(identity, "health", now, now, "success")),
                                 asdict(Observation(identity, "exit", now, now, *exit_case)),
                                 asdict(Observation(identity, "openai", now, now, "success")),
                                 asdict(Observation(identity, "gemini", now, now, "failed"))]
        with patch.object(publisher, "ROOT_DNS", {n: {} for n in (*publisher.ROOTS, publisher.PHONE)}):
            profiles = guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test",
                                              now, region_hints=hints, operators={"D|US|1": "三网"})
        self.assertEqual(set(profiles), {*publisher.ROOTS, publisher.PHONE})
        for raw, wire in profiles.values():
            config = publisher.guarded_at(raw, wire, now)
            self.assertEqual([node["name"] for node in config["proxies"]],
                             ["D|US*|三网|1", "D|US|2", "D|SG*|3", "D|ZZ|4", "D|US|5"])
            self.assertEqual(group(config, "ChatGPT D")["proxies"], ["D|US*|三网|1", "D|US|2", "D|US|5"])
            self.assertEqual(yaml.safe_load(js_render(raw, now, publisher.guarded_script(
                {raw["x-home-snapshot"]: wire}))), config)

    def test_source_pools_keep_all_qualified_nodes_without_latency_ranking(self):
        now = 6 * HOUR
        nodes = [NODE | {"name": f"{'D' if i < 12 else 'L'}|US|{i}", "port": 410 + i} for i in range(21)]
        identities = {n: row[1] for n, row in explicit_paths(nodes).items()}
        state = {"outage": False, "records": [], "speed": {}, "latencies": {}, "backup_latencies": {},
                 "health_urls": ["https://primary.test/check", "https://backup.test/check"]}
        for i, identity in enumerate(identities.values()):
            state["records"].append(asdict(Observation(identity, "health", now, now, "success")))
            state["speed"][identity] = {"observed_at": now, "payload_bytes": 4_000_000,
                                        "duration": 1.0, "valid": True}
            state["latencies" if i < 20 else "backup_latencies"][identity] = float(i + 1)
        raw, wire = guarded_pair(rule_bundle(), nodes, state, "home.test",
                                            "https://geo.home.test", now)["openclash"]
        config = publisher.guarded_at(raw, wire, now)
        self.assertEqual(group(config, publisher.DEFAULT)["proxies"],
                         [f"{publisher.DEFAULT} D", f"{publisher.DEFAULT} L"])
        for source in ("D", "L"):
            names = [node["name"] for node in nodes if node["name"].startswith(source + "|")]
            for root in (publisher.DEFAULT, publisher.TELEGRAM_GROUP):
                pool = group(config, f"{root} {source}")
                self.assertEqual(pool["type"], "url-test")
                self.assertEqual(pool["proxies"], names)
                self.assertEqual(pool["url"], publisher.CLIENT_HEALTH_URL)
        self.assertFalse({publisher.PREFERRED, publisher.BASE, publisher.MANUAL}
                         & {g["name"] for g in config["proxy-groups"]})

    def test_client_health_uses_selected_endpoint_independent_of_nas_dual_site_evidence(self):
        now = 6 * HOUR
        primary, backup = "https://primary.test/check", "https://backup.test/check"
        nodes = [NODE | {"name": f"{'D' if i < 12 else 'L'}|US|{i}", "port": 410 + i} for i in range(21)]
        identities = [row[1] for row in explicit_paths(nodes).values()]
        state = {"outage": False, "round": now, "speed": {}, "health_urls": [primary, backup],
                 "client_health_controls": [primary, backup],
                 "records": [asdict(Observation(i, "health", now, now, "success")) for i in identities],
                 "latencies": {identity: 0.1 * (i + 1) for i, identity in enumerate(identities[:-1])},
                 "backup_latencies": {identities[-1]: 0.2},
                 "health_endpoints": {i: {"observed_at": now,
                                           "states": {primary: "success", backup: "success"},
                                           "client_ready": [backup]}
                                      for i in identities}}
        state["health_endpoints"][identities[-1]]["states"][primary] = "failed"
        for control, state_changes in (
            ([primary, backup], ("success", now)),
            ([primary, backup], ("failed", now)),
            ([primary, backup], ("unknown", now)),
            ([primary, backup], ("success", now - 1)),
            ([primary], ("success", now)),
        ):
            with self.subTest(control=control, state_changes=state_changes):
                state["client_health_controls"] = control
                state["health_endpoints"][identities[0]]["client_ready"] = (
                    [backup] if state_changes[0] == "success" else [])
                state["health_endpoints"][identities[0]]["observed_at"] = state_changes[1]
                profiles = guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now)
                for raw, wire in profiles.values():
                    config = publisher.guarded_at(raw, wire, now)
                    self.assertEqual(len(config["proxies"]), 21)
                    for automatic in config["proxy-groups"]:
                        if automatic["type"] in {"fallback", "url-test"}:
                            self.assertEqual(automatic["url"], publisher.CLIENT_HEALTH_URL)
                            self.assertEqual(automatic["expected-status"], 204)
                    self.assertEqual(len(group(config, f"{publisher.DEFAULT} D")["proxies"]), 12)
                    self.assertEqual(len(group(config, f"{publisher.DEFAULT} L")["proxies"]), 9)
                    self.assertFalse(any(g.get("hidden") for g in config["proxy-groups"]))

    def test_three_profiles_prune_expired_performance_pools_recursively(self):
        now, speed_at = 68 * HOUR, 20 * HOUR + 1
        p, b = "https://primary.test/check", "https://backup.test/check"
        nodes = [NODE, OTHER, OTHER | {"name": "L|ZZ|2", "port": 444}]
        a, alt, c = [row[1] for row in explicit_paths(nodes).values()]
        bundle = rule_bundle()
        bundle["rules"].insert(-1, f"DOMAIN,download.test,{publisher.DOWNLOAD_GROUP}")
        state = {"outage": False, "round": now, "health_urls": [p, b], "client_health_controls": [p, b],
                 "records": [asdict(Observation(i, "health", now, now, "success")) for i in (a, alt, c)],
                 "health_endpoints": {i: {"observed_at": now, "client_ready": [url]}
                                      for i, url in [(a, p), (alt, b), (c, b)]},
                 "latencies": {a: 0.1}, "backup_latencies": {alt: 0.2},
                 "speed": {a: {"observed_at": speed_at, "payload_bytes": 4_000_000,
                               "duration": 1.0, "valid": True}}}
        with patch.object(publisher, "ROOT_DNS", dict.fromkeys(publisher.DOWNLOAD_PROFILES, {})):
            profiles = guarded_pair(bundle, nodes, state, "home.test", "https://geo.home.test", now)
        self.assertEqual(set(profiles), set(publisher.DOWNLOAD_PROFILES))
        for kind, (raw, wire) in profiles.items():
            script = publisher.guarded_script({raw["x-home-snapshot"]: wire})
            for stamp in (now, now + 1, now + 12 * HOUR):
                config = publisher.guarded_at(raw, wire, stamp)
                self.assertEqual(yaml.safe_load(js_render(raw, stamp, script)), config)
                home = group(config, publisher.DEFAULT)
                self.assertEqual(home["interval"], 120 if kind == publisher.PHONE else 60)
                if stamp == now + 12 * HOUR:
                    self.assertEqual(config["proxies"], [])
                    self.assertEqual(home["proxies"], ["REJECT"])
                    continue
                self.assertEqual(home["proxies"], [f"{publisher.DEFAULT} D", f"{publisher.DEFAULT} L"])
                self.assertEqual(group(config, home["proxies"][0])["proxies"], ["D|ZZ|1"])
                self.assertEqual(group(config, home["proxies"][1])["proxies"], ["L|ZZ|1", "L|ZZ|2"])
                for name in (publisher.TELEGRAM_GROUP, publisher.DOWNLOAD_GROUP):
                    special = group(config, name)
                    self.assertEqual(special["proxies"][-1], publisher.DEFAULT)
                    self.assertEqual(len(special["proxies"]), 2 if stamp == now else 1)
                    if stamp == now:
                        pool = group(config, special["proxies"][0])
                        self.assertEqual(pool["proxies"], ["D|ZZ|1"])

    def test_all_strict_candidates_remain_independent_of_client_endpoint_proof(self):
        now = 6 * HOUR
        target = "https://primary.test/check"
        nodes = [NODE | {"name": f"D|US|{i}", "port": 410 + i} for i in range(6)]
        identities = [row[1] for row in explicit_paths(nodes).values()]
        state = {"outage": False, "round": now, "speed": {},
                 "health_urls": [target, "https://backup.test/check"], "client_health_controls": [target],
                 "records": [asdict(Observation(i, m, now, now, "success", "US",
                                                "8.8.8.8" if m == "exit" else None))
                             for i in identities for m in ("health", "openai", "exit")],
                 "latencies": dict(zip(identities, [0.1, 0.2, 0.3, 0.4, 0.5, 0.6])),
                 "health_endpoints": {i: {"observed_at": now, "client_ready": [target]} for i in identities}}
        for covered in (False, True):
            state["health_endpoints"][identities[-1]]["client_ready"] = [target] if covered else []
            for raw, wire in guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now).values():
                config = publisher.guarded_at(raw, wire, now)
                group_ai = group(config, "ChatGPT")
                automatic = group(config, "ChatGPT D")
                self.assertEqual(group_ai["type"], "fallback")
                self.assertEqual(group_ai["proxies"], ["ChatGPT D"])
                self.assertEqual(automatic["type"], "url-test")
                self.assertEqual(automatic["proxies"], [f"D|US|{i}" for i in range(6)])
                expired = publisher.guarded_at(raw, wire, now + 12 * HOUR)
                self.assertEqual(group(expired, "ChatGPT")["proxies"], ["REJECT"])

    def test_all_profiles_enforce_ipv4_before_groups_and_bound_outage_grace(self):
        now = 20 * HOUR
        denied = OTHER | {"server": "2001:db8::1"}
        nodes = [NODE, denied]
        stamp = now - 2 * HOUR
        evidence = {k: (path[1]) for k, path in explicit_paths(nodes).items()}
        state = {"outage": True, "round": now, "records": [], "speed": {},
                 "ipv4_verified": {evidence[NODE["name"]]: stamp}}
        for identity in evidence.values():
            state["records"].append(asdict(Observation(identity, "health", stamp, stamp, "success")))
        with patch.object(publisher, "ROOT_DNS", {key: {} for key in (*publisher.ROOTS, publisher.PHONE)}):
            configs = publisher.guarded_pair(rule_bundle(), nodes, state, "home.test", "https://geo.home.test", now)
        self.assertEqual(set(configs), {*publisher.ROOTS, publisher.PHONE})
        for raw, wire in configs.values():
            config = publisher.guarded_at(raw, wire, now)
            self.assertEqual([p["server"] for p in config["proxies"]], [NODE["server"]])
            self.assertFalse(any(p["name"].startswith("L|") for p in config["proxies"]))
            self.assertNotIn(denied["name"], {member for g in config["proxy-groups"] for member in g["proxies"]})
            self.assertEqual(list(wire[2].values()), [stamp + 12 * HOUR])
            self.assertFalse(publisher.guarded_at(raw, wire, stamp + 12 * HOUR)["proxies"])

    def test_native_receipt_waits_for_current_completed_unlock_after_refresh(self):
        now = datetime(2026, 1, 1, 13, tzinfo=UTC)
        start = now - timedelta(minutes=10)
        end = now - timedelta(minutes=1)
        with (TemporaryDirectory() as temporary, patch.object(publisher, "DB", Path(temporary) / "test.db"),
              closing(sqlite3.connect(publisher.DB)) as db):
            db.executescript("""
                CREATE TABLE tasks(id, name, type, trigger, status, started_at, completed_at, created_at, result);
            """)
            result = json.dumps({"unlockEnabled": True, "unlockProviders": ["openai"]})
            for trigger in ("scheduled", "manual"):
                with self.subTest(trigger=trigger):
                    db.execute("DELETE FROM tasks")
                    db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?)",
                               ("r1", "job", "speed_test", trigger, "completed", start.isoformat(),
                                end.isoformat(), start.isoformat(), result))
                    db.commit()
                    self.assertEqual(publisher.native_unlock_batch(db, "job", now, start), ("r1", start, end))
                    with self.assertRaises(publisher.NativeUnlockPending):
                        publisher.native_unlock_batch(db, "job", now, end)
                    db.execute("UPDATE tasks SET status='running'")
                    db.commit()
                    with self.assertRaises(publisher.NativeUnlockPending):
                        publisher.native_unlock_batch(db, "job", now)

    def test_new_manual_census_cannot_reuse_an_older_scheduled_success(self):
        now = datetime(2026, 1, 1, 13, tzinfo=UTC)
        start = now - timedelta(minutes=10)
        end = now - timedelta(minutes=1)
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                CREATE TABLE tasks(id, name, type, trigger, status, started_at, completed_at, created_at, result);
            """)
            complete = json.dumps({"unlockEnabled": True, "unlockProviders": list(publisher.AI_SERVICE.values())})
            db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?)",
                       ("old", "job", "speed_test", "scheduled", "completed",
                        (start - timedelta(hours=1)).isoformat(), start.isoformat(),
                        (start - timedelta(hours=1)).isoformat(), complete))
            db.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?)",
                       ("new", "job", "speed_test", "manual", "running",
                        start.isoformat(), None, start.isoformat(), "{}"))
            with self.assertRaises(publisher.NativeUnlockPending):
                publisher.native_unlock_batch(db, "job", now)
            partial = json.dumps({"unlockEnabled": True, "unlockProviders": ["gemini", "claude"]})
            db.execute("UPDATE tasks SET status='completed',completed_at=?,result=? WHERE id='new'",
                       (end.isoformat(), partial))
            with self.assertRaises(publisher.NativeUnlockPending):
                publisher.native_unlock_batch(db, "job", now)
            db.execute("UPDATE tasks SET result=? WHERE id='new'", (complete,))
            self.assertEqual(publisher.native_unlock_batch(db, "job", now), ("new", start, end))
            db.execute("UPDATE tasks SET trigger='airport_update' WHERE id='new'")
            self.assertEqual(publisher.native_unlock_batch(db, "job", now)[0], "old")
            db.execute("UPDATE tasks SET name='another-job' WHERE id='old'")
            with self.assertRaises(publisher.NativeUnlockPending):
                publisher.native_unlock_batch(db, "job", now)

    def test_source_receipts_distinguish_withdrawal_shrinkage_and_unchanged_fallback(self):
        now = datetime(2026, 1, 1, 5, 10, tzinfo=UTC)
        source_at, unlock_at = now - timedelta(minutes=55), now - timedelta(minutes=15)
        complete = "订阅更新完成 (新增: 0, 更新: 0, 已存在或跳过: 1, 删除: 0)"
        sources = ("dasho", "liangxin")

        class FixedTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return now.astimezone(tz)

        with TemporaryDirectory() as temporary, patch.multiple(
            publisher, DB=Path(temporary) / "test.db", HOME=Path(temporary), SOURCES=sources, datetime=FixedTime,
        ), closing(sqlite3.connect(publisher.DB)) as db:
            db.executescript(f"""
                CREATE TABLE tasks(id, name, type, trigger, status, started_at, completed_at, created_at,
                                   result, message, total);
                CREATE TABLE airports(id, name, enabled, success_count, last_run_time, {publisher.SOURCE_SETTINGS});
                CREATE TABLE nodes(id,source_id,link,link_name,link_country,delay_status,latency_check_at,
                       delay_time,speed,speed_status,speed_check_at,unlock_summary,unlock_check_at,landing_ip,content_hash,
                       link_port,clash_extra);
                CREATE TABLE subcription_airports(airport_id,subcription_id);
                CREATE TABLE subcriptions(id,name,deleted_at);
                CREATE TABLE system_settings(key,value);
                CREATE TABLE node_check_jobs(id,name,enabled,profile_id,scope,airport_ids,groups,tags,
                                             update_before_check,updated_at);
                CREATE TABLE node_check_profiles(id,updated_at,mode,include_handshake,detect_country,detect_unlock,
                                                 unlock_providers,latency_url,landing_ip_url,test_url,timeout);
                INSERT INTO subcriptions VALUES(1,'inventory',NULL);
                INSERT INTO subcription_airports VALUES(1,1),(2,1);
                INSERT INTO nodes(id,source_id,link,link_name,content_hash) VALUES
                    (1,1,'a','one','ha'),(2,1,'b','two','hb'),(3,2,'c','three','hc');
            """)

            def task(key, name, kind, status, at, *, result=None, message=None):
                db.execute("INSERT INTO tasks(id,name,type,trigger,status,started_at,completed_at,created_at,"
                           " result,message) VALUES(?,?,?,?,?,?,?,?,?,?)",
                           (key, name, kind, "scheduled", status, (at - timedelta(seconds=1)).isoformat(),
                            (at + timedelta(seconds=1)).isoformat(), at.isoformat(), result, message))

            result = json.dumps({"unlockEnabled": True, "unlockProviders": list(publisher.AI_SERVICE.values())})
            task("r1", "job", "speed_test", "completed", unlock_at, result=result)
            for index, name in enumerate(sources, 1):
                db.execute("INSERT INTO airports(id,name,enabled,success_count,last_run_time) VALUES(?,?,1,?,?)",
                           (index, name, 2 if index == 1 else 1,
                            (source_at + timedelta(seconds=3)).isoformat()))
                task(f"source-{index}", name, "sub_update", "completed", source_at, message=complete)
            db.commit()

            def inputs():
                return publisher.guarded_inputs("job", "fixture")

            initial, _, proof, degraded, revision = inputs()
            self.assertEqual(set(initial), {"one", "two", "three"})
            self.assertEqual(degraded, [])
            self.assertEqual(proof[sources[0]]["at"], (source_at + timedelta(seconds=1)).isoformat())
            with patch.object(publisher, "POKEMON", {"source": "pokemon"}):
                def dasho_proof():
                    _, _, source_proof, _, source_revision = publisher.guarded_inputs(
                        "job", "fixture", include_pokemon=False)
                    row = source_proof[sources[0]]
                    return row["input"], row["chatgpt_observed"], source_revision, row["chatgpt_full_census"]

                with self.assertRaisesRegex(publisher.NativeUnlockPending, "current full unlock census"):
                    dasho_proof()
                db.execute("UPDATE tasks SET total=3,result=? WHERE id='r1'",
                           (json.dumps(json.loads(result) | {"total": 3}),))
                db.execute("INSERT INTO node_check_jobs VALUES(1,'job',1,1,'filtered','[1,3]','[]','[]',0,?)",
                           (unlock_at.isoformat(),))
                db.execute("INSERT INTO node_check_profiles VALUES(1,?,'tcp',1,1,1,'openai,gemini','latency','exit','speed',5)",
                           (source_at.isoformat(),))
                db.execute("UPDATE nodes SET latency_check_at=?, unlock_check_at=?",
                           (unlock_at.isoformat(), unlock_at.isoformat()))
                db.commit()
                with self.assertRaisesRegex(publisher.NativeUnlockPending, "scope or settings"):
                    dasho_proof()
                db.execute("UPDATE node_check_jobs SET airport_ids='[1,2]'")
                db.execute("UPDATE nodes SET latency_check_at=NULL WHERE id=1")
                db.commit()
                with self.assertRaisesRegex(publisher.NativeUnlockPending, "does not cover the current inventory"):
                    dasho_proof()
                db.execute("UPDATE nodes SET latency_check_at=? WHERE id=1", (unlock_at.isoformat(),))
                task("other", "unrelated", "speed_test", "completed", unlock_at, result=result)
                db.commit()
                with self.assertRaisesRegex(publisher.NativeUnlockPending, "Overlapping native checks"):
                    dasho_proof()
                db.execute("DELETE FROM tasks WHERE id='other'")
                db.commit()
                before = dasho_proof()
                self.assertTrue(before[-1])
                db.execute("UPDATE node_check_jobs SET update_before_check=1")
                db.commit()
                preupdated = dasho_proof()
                self.assertEqual(preupdated[0], before[0])
                self.assertNotEqual(preupdated[1], before[1])
                self.assertTrue(preupdated[-1])
                original_source = db.execute(
                    "SELECT status,completed_at FROM tasks WHERE id='source-1'").fetchone()
                for statement, arguments in (
                    ("UPDATE tasks SET status='error' WHERE id='source-1'", ()),
                    ("UPDATE tasks SET completed_at=? WHERE id='source-1'",
                     ((unlock_at + timedelta(seconds=2)).isoformat(),)),
                ):
                    db.execute(statement, arguments)
                    db.commit()
                    with self.assertRaises(publisher.NativeUnlockPending):
                        dasho_proof()
                    db.execute("UPDATE tasks SET status=?,completed_at=? WHERE id='source-1'", original_source)
                    db.commit()
                db.execute("UPDATE node_check_jobs SET update_before_check=0")
                db.commit()
                self.assertEqual(dasho_proof(), before)
                model = [{"source": name, "job": job, "prefix": prefix, "required": True, "enabled": True}
                         for name, job, prefix in zip(sources, ("job", "second"), ("first", "second"))]
                with patch.multiple(publisher, REGIONAL=True, POKEMON=None, SOURCE_MODEL=model):
                    later = unlock_at + timedelta(minutes=5)
                    task("r2", "second", "speed_test", "completed", later,
                         result=json.dumps(json.loads(result) | {"total": 1}))
                    db.execute("UPDATE tasks SET total=1 WHERE id='r2'")
                    db.execute("UPDATE tasks SET total=2,result=? WHERE id='r1'",
                               (json.dumps(json.loads(result) | {"total": 2}),))
                    db.execute("UPDATE node_check_jobs SET airport_ids='[1]'")
                    db.execute("INSERT INTO node_check_jobs VALUES(2,'second',1,1,'filtered','[2]','[]','[]',0,?)",
                               (later.isoformat(),))
                    db.execute("UPDATE nodes SET latency_check_at=?,unlock_check_at=? WHERE source_id=2",
                               (later.isoformat(), later.isoformat()))
                    db.commit()
                    _, batches, regional_proof, _, _ = publisher.guarded_inputs(None, "fixture", primary_url="latency")
                    self.assertEqual([batches[s][0] for s in sources], ["r1", "r2"])
                    self.assertEqual(regional_proof[sources[1]]["census"]["task"], "r2")
                    db.execute("UPDATE node_check_jobs SET airport_ids='[1,2]' WHERE id=2")
                    db.commit()
                    with self.assertRaisesRegex(publisher.NativeUnlockPending, "scope or settings"):
                        publisher.guarded_inputs(None, "fixture", primary_url="latency")
                    db.execute("DELETE FROM tasks WHERE id='r2'")
                    db.execute("DELETE FROM node_check_jobs WHERE id=2")
                    db.execute("UPDATE node_check_jobs SET airport_ids='[1,2]'")
                    db.execute("UPDATE tasks SET total=3,result=? WHERE id='r1'",
                               (json.dumps(json.loads(result) | {"total": 3}),))
                    db.execute("UPDATE nodes SET latency_check_at=?,unlock_check_at=? WHERE source_id=2",
                               (unlock_at.isoformat(), unlock_at.isoformat()))
                    db.commit()
                for sql in ("delay_time=999", "unlock_summary='changed'"):
                    db.execute(f"UPDATE nodes SET {sql} WHERE id=1")
                    db.commit()
                    changed = dasho_proof()
                    self.assertEqual(changed[0], before[0])
                    self.assertNotEqual(changed[1:], before[1:])
                    before = changed
            release = publisher.HOME / "guarded-release.json"
            model = [{"source": source, "id": f"source-{index}", "prefix": ("D", "L")[index], "required": True}
                     for index, source in enumerate(sources)]
            model.append({"source": "extra", "id": "extra", "prefix": "extra", "required": False})
            db.execute("INSERT INTO airports(id,name,enabled,success_count,last_run_time) VALUES(3,'extra',1,1,?)",
                       ((source_at + timedelta(seconds=3)).isoformat(),))
            db.execute("INSERT INTO subcription_airports VALUES(3,1)")
            db.execute("INSERT INTO nodes(id,source_id,link,link_name,content_hash,latency_check_at,unlock_check_at)"
                       " VALUES(4,3,'d','extra-node','hd',?,?)", (unlock_at.isoformat(), unlock_at.isoformat()))
            task("extra-source", "extra", "sub_update", "completed", source_at, message=complete)
            db.commit()
            with patch.multiple(publisher, SOURCE_MODEL=model, SOURCES=(*sources, "extra")):
                identity = publisher.source_model_stamp()
                with self.assertRaisesRegex(publisher.NativeUnlockPending, "current full unlock census"):
                    inputs()
                db.execute("UPDATE tasks SET total=4,result=? WHERE id='r1'",
                           (json.dumps(json.loads(result) | {"total": 4}),))
                db.execute("UPDATE node_check_jobs SET airport_ids='[1,2]'")
                db.commit()
                with self.assertRaisesRegex(publisher.NativeUnlockPending, "scope or settings"):
                    inputs()
                db.execute("UPDATE node_check_jobs SET airport_ids='[1,2,3]'")
                db.commit()
                model_proof = inputs()[2]
                release.write_text(json.dumps({"source_model": identity, "sources": model_proof,
                                               "source_integrations": {
                                                   name: publisher.source_binding(name) for name in (*sources, "extra")}}))
                model[0]["id"] = "replacement"
                with self.assertRaisesRegex(publisher.NativeUnlockPending, "new native source commit"):
                    inputs()
                model[0]["id"] = "source-0"
                task("optional-failure", "extra", "sub_update", "error",
                     source_at + timedelta(minutes=5), message="fixture")
                db.execute("UPDATE airports SET url='changed' WHERE id=3")
                db.commit()
                absent, _, present, _, _ = inputs()
                self.assertEqual(set(absent), {"one", "two", "three"})
                self.assertEqual(set(present), set(sources))
                model.append({"source": "disabled", "id": "disabled", "prefix": "disabled",
                              "required": False, "enabled": False})
                self.assertEqual(set(inputs()[0]), {"one", "two", "three"})
                model.pop()
                release.write_text(json.dumps({"source_model": identity,
                                               "sources": {name: model_proof[name] for name in sources}}))
                with self.assertRaises(publisher.NativeUnlockPending):
                    inputs()
                db.execute("DELETE FROM tasks WHERE id='optional-failure'")
                db.execute("DELETE FROM tasks WHERE id='extra-source'")
                db.execute("DELETE FROM nodes WHERE id=4")
                db.execute("DELETE FROM subcription_airports WHERE airport_id=3")
                db.execute("DELETE FROM airports WHERE id=3")
                db.execute("UPDATE tasks SET total=3,result=? WHERE id='r1'",
                           (json.dumps(json.loads(result) | {"total": 3}),))
                db.execute("UPDATE node_check_jobs SET airport_ids='[1,2]'")
                db.commit()
            release.write_text(json.dumps({"sources": proof}))
            db.execute("UPDATE airports SET node_name_blacklist='changed' WHERE id=1")
            db.commit()
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "without a new native source commit"):
                inputs()
            db.execute("UPDATE airports SET node_name_blacklist=NULL WHERE id=1")
            db.execute("DELETE FROM nodes WHERE id=2")
            db.commit()
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "count and inventory disagree"):
                inputs()
            withdrew_at = source_at + timedelta(minutes=2)
            task("withdrawal", sources[0], "sub_update", "completed", withdrew_at, message=complete)
            db.execute("UPDATE airports SET success_count=1,last_run_time=? WHERE id=1", (withdrew_at.isoformat(),))
            db.commit()
            shrunk, _, settled, degraded, _ = inputs()
            self.assertEqual(set(shrunk), {"one", "three"})
            self.assertEqual(degraded, [])
            self.assertNotEqual(settled[sources[0]]["input"], proof[sources[0]]["input"])
            release.write_text(json.dumps({"sources": settled}))
            failure_at = source_at + timedelta(minutes=5)
            task("failure", sources[0], "sub_update", "error", failure_at, message="fixture")
            db.execute("UPDATE airports SET last_run_time=? WHERE id=1",
                       ((failure_at + timedelta(seconds=3)).isoformat(),))
            db.commit()
            _, _, retained, degraded, changed = inputs()
            self.assertEqual(degraded, [sources[0]])
            self.assertEqual(retained, settled)
            self.assertNotEqual(changed, revision)
            db.execute("UPDATE airports SET last_run_time=NULL WHERE id=1")
            db.commit()
            self.assertEqual(inputs()[2:4], (settled, [sources[0]]))
            db.execute("UPDATE airports SET url='changed' WHERE id=1")
            db.commit()
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "completeness is not verified"):
                inputs()
            db.execute("UPDATE airports SET url=NULL,last_run_time=? WHERE id=1", (failure_at.isoformat(),))
            db.execute("UPDATE tasks SET status='completed',message=? WHERE id='failure'",
                       (complete[:-1] + publisher.SOURCE_INCOMPLETE,))
            db.commit()
            self.assertEqual(inputs()[3], [sources[0]])
            release.unlink()
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "completeness is not verified"):
                inputs()

    def test_native_batch_cannot_qualify_an_old_result_or_a_different_exit(self):
        now = datetime(2026, 1, 1, 13, tzinfo=UTC)
        stamp = now - timedelta(minutes=5)
        receipt = ("r1", now - timedelta(minutes=10), now - timedelta(minutes=1))
        identity = explicit_paths([NODE])[NODE["name"]][1]
        row = {"unlock_check_at": stamp.isoformat(), "landing_ip": "8.8.8.8",
               "unlock_summary": json.dumps({"providers": [{"provider": "openai", "status": "available"}]})}

        def read(nodes, exit_ip):
            return publisher.native_ai_observations(nodes, {"node": NODE["name"]}, {"node": row}, now,
                                                     batch=receipt, exits={identity: exit_ip})

        self.assertEqual(len(read([NODE], "8.8.8.8")), 1)
        self.assertFalse(read([NODE], "1.1.1.1"))
        parent = OTHER | {"name": "other"}
        self.assertFalse(read([parent, NODE | {"dialer-proxy": "other"}], "8.8.8.8"))
        row["unlock_check_at"] = (now - timedelta(hours=1)).isoformat()
        self.assertFalse(read([NODE], "8.8.8.8"))

    def test_strict_source_graph_rejects_cross_source_and_default_escapes(self):
        now = 6 * HOUR
        identity = explicit_paths([NODE])[NODE["name"]][1]
        state = {"outage": False, "records": [
            asdict(Observation(identity, metric, now, now, "success"))
            for metric in ("health", "openai")], "speed": {}}
        _, wire = guarded_pair(rule_bundle(), [NODE], state, "home.test", "https://geo.home.test", now)["openclash"]
        original = {"proxies": wire[0], "proxy-groups": wire[1]}
        for target, members in (
            ("ChatGPT", [publisher.DEFAULT]),
            ("ChatGPT D", [publisher.DEFAULT]),
            ("ChatGPT L", [NODE["name"]]),
        ):
            with self.subTest(target=target):
                profile, expiries = deepcopy(original), deepcopy(wire[3])
                group(profile, target)["proxies"] = members
                if target == "ChatGPT L":
                    expiries[target] = {NODE["name"]: now + HOUR}
                with self.assertRaises(ValueError):
                    publisher.guarded_template(profile, wire[2], expiries)

    def test_strict_source_expiry_and_unified_ordinary_groups(self):
        now = 6 * HOUR
        paths = explicit_paths([NODE, OTHER])
        a, b = (paths[node["name"]][1] for node in (NODE, OTHER))
        records = [Observation(i, "health", now, now, "success") for i in (a, b)]
        records += [Observation(a, "openai", now - HOUR, now - HOUR, "success", "US"),
                    Observation(b, "openai", now, now, "success", "US")]
        records += [Observation(i, "exit", now, now, "success", "US", "8.8.8.8") for i in (a, b)]
        ordinary = sorted(publisher.ORDINARY_TARGETS)
        bundle = rule_bundle()
        bundle["rules"][-1:-1] = [f"DOMAIN,business-{i}.test,{name}" for i, name in enumerate(ordinary)]
        bundle["rules"].insert(-1, f"DOMAIN,former-claude.test,{publisher.DEFAULT}")
        state = {"outage": False, "records": [asdict(o) for o in records], "speed": {}}
        for raw, wire in guarded_pair(bundle, [NODE, OTHER], state, "home.test",
                                      "https://geo.home.test", now).values():
            script = publisher.guarded_script({raw["x-home-snapshot"]: wire})
            for stamp, expected in (
                (now, ["ChatGPT D", "ChatGPT L"]),
                (now + 11 * HOUR, ["ChatGPT L"]),
                (now + 12 * HOUR, ["REJECT"]),
            ):
                actual = publisher.guarded_at(raw, wire, stamp)
                self.assertEqual(yaml.safe_load(js_render(raw, stamp, script)), actual)
                self.assertEqual(group(actual, "ChatGPT")["proxies"], expected)
                self.assertFalse(set(ordinary + ["Claude"]) & {g["name"] for g in actual["proxy-groups"]})
                for i in range(len(ordinary)):
                    self.assertIn(f"DOMAIN,business-{i}.test,{publisher.DEFAULT}", actual["rules"])
                self.assertIn(f"DOMAIN,former-claude.test,{publisher.DEFAULT}", actual["rules"])

    def test_legacy_and_migrated_gemini_rules_render_identically_in_managed_profiles(self):
        now = 6 * HOUR
        profiles = {}
        state = {"outage": False, "speed": {}, "records": [
            asdict(Observation(explicit_paths([NODE])[NODE["name"]][1], "health", now, now, "success"))]}
        with patch.object(publisher, "ROOT_DNS", dict.fromkeys(publisher.DOWNLOAD_PROFILES, {})):
            for target in ("Gemini", publisher.DEFAULT):
                bundle = rule_bundle()
                bundle["rules"] = [r for r in bundle["rules"] if not r.endswith(",Gemini")]
                expected = "DOMAIN-SUFFIX,gemini.example," + publisher.DEFAULT
                bundle["rules"].insert(0, f"DOMAIN-SUFFIX,gemini.example,{target}")
                profiles[target] = {}
                for kind, (raw, wire) in guarded_pair(bundle, [NODE], state, "home.test",
                                                      "https://geo.home.test", now).items():
                    rendered = publisher.guarded_at(raw, wire, now)
                    self.assertEqual(rendered["rules"][0], expected)
                    self.assertFalse(any(g["name"].startswith("Gemini") for g in rendered["proxy-groups"]))
                    self.assertEqual(group(rendered, publisher.CHATGPT)["proxies"], ["REJECT"])
                    self.assertEqual(yaml.safe_load(js_render(raw, now, publisher.guarded_script(
                        {raw["x-home-snapshot"]: wire}))), rendered)
                    profiles[target][kind] = rendered
        self.assertEqual(set(profiles["Gemini"]), set(publisher.DOWNLOAD_PROFILES))
        self.assertEqual(profiles["Gemini"], profiles[publisher.DEFAULT])

    def test_both_profiles_use_native_unlock_with_independent_country_and_health(self):
        now = datetime(2026, 11, 27, 8, tzinfo=UTC)
        stamp = int(now.timestamp() * 1000)
        nodes = [NODE, OTHER, OTHER | {"name": "D|US|3", "port": 4003}]
        def node_row(hours, **provides):
            return {"unlock_check_at": (now - timedelta(hours=hours)).isoformat(),
                    "unlock_summary": json.dumps({"providers": [
                        {"provider": provider, "status": status, "region": region}
                        for provider, (status, region) in provides.items()]})}

        aliases = {f"raw-{i}": node["name"] for i, node in enumerate(nodes)}
        members = {
            "raw-0": node_row(1, openai=("partial", "US"), claude=("available", "JP"),
                              gemini=("available", "US")),
            "raw-1": node_row(1, openai=("available", "US"), claude=("available", "US")),
            "raw-2": node_row(13, openai=("available", "US")),
        }
        events = publisher.native_ai_observations(nodes, aliases, members, now)
        paths = explicit_paths(nodes)
        for index, node in enumerate(nodes):
            events.append(Observation(paths[node["name"]][1], "health", stamp, stamp,
                                      "failed" if index == 1 else "success"))
            events.append(Observation(paths[node["name"]][1], "exit", stamp, stamp,
                                      "success", "US", "8.8.8.8"))
        state = {"outage": False, "speed": {}, "records": [asdict(event) for event in events]}
        for raw, wire in guarded_pair(rule_bundle(), nodes, state, "home.test",
                                                 "https://geo.home.test", stamp).values():
            actual = publisher.guarded_at(raw, wire, stamp)
            self.assertEqual(group(actual, "ChatGPT")["proxies"], ["REJECT"])
            self.assertFalse({"claude", "gemini"} & {event.metric for event in events})
        members["raw-0"] = node_row(0, openai=("available", "us"), gemini=("available", "JP"))
        actual = publisher.native_ai_observations(nodes, aliases, members, now)
        self.assertTrue(any(o.metric == "openai" and o.exit_country == "US" and o.result == "success"
                            for o in actual))

    def test_guarded_pair_requires_independent_round_evidence(self):
        now = 6 * HOUR
        paths = explicit_paths([NODE, OTHER])
        a, b = (paths[node["name"]][1] for node in (NODE, OTHER))
        events = [Observation(a, "health", now, now, "success"),
                  Observation(b, "health", now, now, "failed"),
                  Observation(a, "exit", now, now, "success", "US", "8.8.8.8"),
                  Observation(a, "openai", now, now, "success", "US"),
                  Observation(a, "gemini", now, now, "failed", "SG")]
        state = {"records": [asdict(event) for event in events], "outage": False,
                 "speed": {a: {"observed_at": now, "payload_bytes": 1024, "duration": 1.0, "valid": True}}}
        bundle = rule_bundle()
        download_rule = f"DOMAIN,release-assets.githubusercontent.com,{publisher.DOWNLOAD_GROUP}"
        bundle["rules"].insert(-1, download_rule)
        config = guarded_pair(bundle, [NODE, OTHER], state, "home.test",
                                        "https://geo.home.test", now)
        for raw, wire in config.values():
            script = publisher.guarded_script({raw["x-home-snapshot"]: wire})
            good = yaml.safe_load(js_render(raw, now, script))
            self.assertEqual(good["proxies"], [NODE])
            self.assertEqual(group(good, f"{publisher.DEFAULT} D")["proxies"], [NODE["name"]])
            self.assertEqual(group(good, "ChatGPT")["proxies"], ["ChatGPT D"])
            self.assertEqual(group(good, "ChatGPT D")["proxies"], [NODE["name"]])
            self.assertEqual(group(good, publisher.TELEGRAM_GROUP)["proxies"], [publisher.DEFAULT])
            download = group(good, publisher.DOWNLOAD_GROUP)
            self.assertEqual(download["proxies"][-1], publisher.DEFAULT)
            band = group(good, download["proxies"][0])
            self.assertEqual(band["proxies"], [NODE["name"]])
            self.assertTrue(band["hidden"])
            self.assertIn(download_rule, good["rules"])
            expired = yaml.safe_load(js_render(raw, now + 12 * HOUR, script))
            self.assertEqual(expired["proxies"], [])
            self.assertEqual(group(expired, publisher.DEFAULT)["proxies"], ["REJECT"])
            self.assertEqual(group(expired, "ChatGPT")["proxies"], ["REJECT"])

    def test_download_preserves_target_band_priority_without_truncating_members(self):
        now = 6 * HOUR
        nodes = [NODE | {"name": f"D|US|{i}", "port": 410 + i} for i in range(1, 9)]
        paths = explicit_paths(nodes)
        state = {"outage": False, "records": [], "speed": {}, "latencies": {}}
        for index, node in enumerate(nodes):
            identity = paths[node["name"]][1]
            state["records"].append(asdict(Observation(identity, "health", now, now, "success")))
            state["latencies"][identity] = (8 - index) / 10
            state["speed"][identity] = {"observed_at": now, "payload_bytes": 4_000_000 if index < 6 else 100,
                                        "duration": 1.0, "valid": True}
        state["speed"][paths[nodes[-1]["name"]][1]].update(payload_bytes=100_000, target=1)
        state["speed"][paths[nodes[-2]["name"]][1]].update(payload_bytes=100_000, band=7)
        bundle = rule_bundle()
        bundle["rules"].insert(-1, f"DOMAIN,downloads.test,{publisher.DOWNLOAD_GROUP}")
        raw, wire = guarded_pair(bundle, nodes, state, "home.test",
                                            "https://geo.home.test", now)["openclash"]
        config = publisher.guarded_at(raw, wire, now)
        self.assertEqual(group(config, publisher.TELEGRAM_GROUP)["proxies"],
                         [f"{publisher.TELEGRAM_GROUP} D", publisher.DEFAULT])
        self.assertEqual(group(config, f"{publisher.TELEGRAM_GROUP} D")["proxies"],
                         [node["name"] for node in nodes[:6]])
        download = group(config, publisher.DOWNLOAD_GROUP)
        self.assertEqual(download["proxies"][-1], publisher.DEFAULT)
        main, backup = (group(config, name) for name in download["proxies"][:2])
        self.assertEqual(group(config, main["proxies"][0])["proxies"], [node["name"] for node in nodes[:6]])
        self.assertEqual(group(config, main["proxies"][1])["proxies"], [nodes[-2]["name"]])
        self.assertEqual(backup["proxies"], [nodes[-1]["name"]])
        self.assertEqual({g["name"] for g in config["proxy-groups"]
                          if g["name"].startswith(publisher.DOWNLOAD_GROUP) and not g.get("hidden")},
                         {publisher.DOWNLOAD_GROUP})

    def test_observed_region_and_source_carrier_replace_all_refs_without_changing_path(self):
        now = 6 * HOUR
        nodes = [NODE, OTHER | {"dialer-proxy": NODE["name"]}]
        identities = {name: path[1] for name, path in explicit_paths(nodes).items()}
        records = [Observation(i, "health", now, now, "success") for i in identities.values()]
        records += [Observation(identities[NODE["name"]], "exit", now, now, "success", "SG", "8.8.8.8"),
                    Observation(identities[NODE["name"]], "openai", now, now, "success", "US"),
                    Observation(identities[NODE["name"]], "gemini", now, now, "success")]
        state = {"records": [asdict(item) for item in records], "outage": False, "round": now,
                 "speed": {}, "latencies": {identities[NODE["name"]]: 0.1}}
        raw, wire = guarded_pair(rule_bundle(), nodes, state, "home.test",
                                            "https://geo.home.test", now,
                                            operators={NODE["name"]: "移动联通"})["openclash"]
        config = publisher.guarded_at(raw, wire, now)
        parent, child = config["proxies"]
        self.assertEqual(parent["name"], "D|SG|移动联通|1")
        self.assertEqual(child["name"], "L|ZZ|1")
        self.assertEqual(child["dialer-proxy"], parent["name"])
        self.assertEqual(set(identities.values()), {path[1] for path in explicit_paths(config["proxies"]).values()})
        self.assertEqual(group(config, f"{publisher.DEFAULT} D")["proxies"], [parent["name"]])
        self.assertEqual(group(config, f"{publisher.DEFAULT} L")["proxies"], [child["name"]])
        self.assertEqual(group(config, "ChatGPT")["proxies"], ["REJECT"])
        self.assertEqual(yaml.safe_load(js_render(raw, now, publisher.guarded_script(
            {raw["x-home-snapshot"]: wire}))), config)

    def test_guarded_native_template_does_not_export_unrendered_or_expired_nodes(self):
        direct = publisher.DIRECT_GROUP
        strict = min(publisher.AI)
        child = OTHER | {"dialer-proxy": NODE["name"]}
        profile = {
            "mode": "rule", "proxies": [NODE, child],
            "proxy-groups": [
                {"name": direct, "type": "select", "proxies": ["DIRECT"]},
                {"name": "manual", "type": "select", "proxies": [child["name"], NODE["name"]]},
                {"name": strict, "type": "select", "proxies": [child["name"]]},
            ],
            "rules": [f"DOMAIN,home.test,{direct}", f"DOMAIN,ai.test,{strict}", "MATCH,manual"],
        }
        raw, wire = publisher.guarded_template(profile, {NODE["name"]: 300, child["name"]: 400},
                                               {strict: {child["name"]: 250}})
        self.assertEqual(raw["proxies"], [])
        self.assertEqual(group(raw, strict)["proxies"], ["REJECT"])
        self.assertNotIn("fixture", publisher.dump_profile(raw))
        with self.assertRaisesRegex(ValueError, "marker does not match"):
            publisher.guarded_script({raw["x-home-snapshot"]: [[], [], {}, {}]})
        script = publisher.guarded_script({raw["x-home-snapshot"]: wire})

        for now, active, ai in (
            (249, [NODE, child], [child["name"]]),
            (250, [NODE, child], ["REJECT"]),
            (300, [], ["REJECT"]),
        ):
            with self.subTest(now=now):
                code = """
const fs = require("fs"), vm = require("vm");
const [script, input] = JSON.parse(fs.readFileSync(0, "utf8"));
const s = {Date:{now:() => Number(process.argv[1])}};
vm.runInNewContext(script, s);
process.stdout.write(s.subMod(input, "clash"));
"""
                rendered = yaml.safe_load(subprocess.check_output(
                    ["node", "-e", code, str(now)], text=True,
                    input=json.dumps([script, publisher.dump_profile(raw)]),
                ))
                self.assertEqual(rendered["proxies"], active)
                self.assertEqual(group(rendered, strict)["proxies"], ai)
                self.assertEqual(group(rendered, direct)["proxies"], ["DIRECT"])
                self.assertEqual(group(rendered, "manual")["proxies"],
                                 [child["name"], NODE["name"]] if active else ["REJECT"])
                self.assertNotIn("x-home-snapshot", rendered)
                self.assertEqual(rendered["rules"], profile["rules"])

        group(profile, strict)["proxies"] = ["manual"]
        with self.assertRaisesRegex(ValueError, "Strict groups"):
            publisher.guarded_template(profile, {NODE["name"]: 300, child["name"]: 400}, {})

    def test_original_fields_use_configured_proxy_and_refresh_on_native_pull(self):
        with TemporaryDirectory() as temp:
            home = Path(temp)
            db = home / "fixture.db"
            url = "https://source.example.test/profile"
            link = "vless://fixture@proxy.example.test"
            headers = '[{"key":"X-Example","value":"test"}]'
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute("""CREATE TABLE airports (
                    name, url, user_agent, request_headers, download_with_proxy,
                    proxy_link, skip_tls_verify, last_run_time)""")
                conn.execute("INSERT INTO airports VALUES (?, ?, ?, ?, 1, ?, 0, ?)",
                             ("source-a", url, "clash.meta", headers, link, "first"))
            fixture = b"proxies: [{name: example, udp: true}]"
            members = {"example": {"source": "source-a", "id": 1, "link": "fixture", "content_hash": "test"}}
            with (
                patch.multiple(publisher, DB=db, HOME=home),
                patch.object(publisher, "source_tunnel", side_effect=lambda _: nullcontext(10000)) as tunnel,
                patch.object(publisher, "download_source", return_value=fixture) as download,
            ):
                updates = {}
                self.assertEqual(publisher.original_proxies(members, updates=updates)["example"]["udp"], True)
                tunnel.assert_called_once_with(link)
                download.assert_called_once_with(url, "clash.meta", headers, 10000)
                cache = home / "source-fields-source-a.json"
                self.assertFalse(cache.exists())
                publisher.write_state(cache, updates[cache])
                publisher.original_proxies(members)
                self.assertEqual(download.call_count, 1)
                prior_cache = cache.read_bytes()
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("UPDATE airports SET last_run_time='second'")
                download.side_effect = OSError("private failure")
                with self.assertLogs(level="WARNING") as log:
                    self.assertTrue(publisher.original_proxies(members)["example"]["udp"])
                self.assertIn("verified unchanged cached fields: source-a", log.output[0])
                self.assertNotIn("private failure", log.output[0])
                self.assertEqual(download.call_count, 2)
                self.assertEqual(cache.read_bytes(), prior_cache)
                changed = {"example": members["example"] | {"content_hash": "new"}}
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(changed)
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("UPDATE airports SET user_agent='changed'")
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(members)
                self.assertEqual(download.call_count, 4)
                legacy = {"revision": publisher.hashlib.sha256(
                    json.dumps(sorted(publisher.native_inventory(members)), ensure_ascii=False).encode()
                ).hexdigest(), "proxies": {"example": {"name": "example", "udp": True}}}
                cache.write_text(json.dumps(legacy))
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(members)
                self.assertEqual(json.loads(cache.read_text()), legacy)
                download.side_effect = ValueError("invalid source response")
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(members)
                with closing(sqlite3.connect(db)) as conn, conn:
                    conn.execute("UPDATE airports SET proxy_link=''")
                with self.assertRaisesRegex(RuntimeError, "^Cannot verify original proxy fields for source-a$"):
                    publisher.original_proxies(members)
                self.assertEqual(download.call_count, 6)

    def test_missing_render_fields_require_native_binding_or_fixed_policy(self):
        entry = {"name": "fixture", "type": "hysteria2", "server": "fixture.invalid", "ports": "443,8443"}
        original = entry | {"port": 443, "skip-cert-verify": False, "hop-interval": 30}
        row = {"link_port": 443, "clash_extra": "hop-interval: 30\n"}
        self.assertEqual(publisher.committed_proxy_fields(entry, original, row, "fixture"), original)
        for key, value in (("port", 444), ("skip-cert-verify", True), ("hop-interval", 40), ("dialer-proxy", "other")):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "not bound to the native commit"):
                publisher.committed_proxy_fields(entry, original | {key: value}, row, "fixture")
        for protocol in ("vless", "trojan"):
            native = {"name": "fixture", "type": protocol}
            self.assertTrue(publisher.committed_proxy_fields(native, native | {"udp": True}, row, "fixture")["udp"])

    def test_source_request_keeps_native_headers_and_never_follows_redirect(self):
        with patch.object(source_fetch.http.client, "HTTPSConnection") as https:
            connection = https.return_value
            response = connection.getresponse.return_value.__enter__.return_value
            response.status = 302
            with self.assertRaisesRegex(ValueError, "Unexpected source status"):
                source_fetch.download_source(
                    "https://source.example.test/path?q=fixture", " native ",
                    '[{"key":"X-Foo","value":"one"},{"key":"X-Foo","value":"two"},'
                    '{"key":"user-agent","value":"must-not-win"}]', 10000,
                )
            https.assert_called_once_with("127.0.0.1", 10000, timeout=20)
            connection.set_tunnel.assert_called_once_with("source.example.test", 443)
            connection.putrequest.assert_called_once_with("GET", "/path?q=fixture", skip_host=True)
            self.assertEqual([tuple(c.args) for c in connection.putheader.call_args_list], [
                ("Host", "source.example.test"), ("User-Agent", "native"),
                ("X-Foo", "one"), ("X-Foo", "two"),
            ])
            response.read.assert_not_called()
            connection.close.assert_called_once_with()

    def test_missing_source_cannot_replace_live_pair(self):
        with TemporaryDirectory() as temporary:
            database = Path(temporary) / "fixture.db"
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.executescript("""
                    CREATE TABLE nodes (id, link, link_name, link_country, delay_status, latency_check_at, landing_ip,
                        speed, speed_status, speed_check_at, unlock_summary, unlock_check_at,
                        content_hash, source_id);
                    CREATE TABLE airports (id, name);
                    CREATE TABLE subcription_airports (subcription_id, airport_id);
                    CREATE TABLE subcriptions (id, name, deleted_at);
                    INSERT INTO airports VALUES (1, 'source-a'), (2, 'source-b');
                    INSERT INTO subcriptions VALUES (1, 'inventory', NULL);
                    INSERT INTO subcription_airports VALUES (1, 1), (1, 2);
                    INSERT INTO nodes (id, link_name, source_id) VALUES (1, 'fixture-source-a', 1);
                """)
            with patch.object(publisher, "DB", database), self.assertRaisesRegex(RuntimeError, "missing nodes"):
                publisher.snapshot()

    def test_independent_variants_inherit_protected_fields(self):
        common = candidate()
        base = common["dns"]["fake-ip-filter"]
        variants = publisher.derive_profiles(common, {
            "openclash": {"fake-ip-filter": base + ["+.router.test"]}, "flclash": {},
        })
        self.assertEqual(variants["flclash"], common)
        self.assertEqual(variants["openclash"]["dns"]["fake-ip-filter"], base + ["+.router.test"])
        for field in ("rules", "rule-providers", "geox-url", "proxies", "proxy-groups"):
            self.assertEqual(variants["openclash"][field], variants["flclash"][field])
        self.assertIsNot(variants["openclash"]["rules"], variants["flclash"]["rules"])
        for override in ({"enable": False}, {"fake-ip-filter": ["+.router.test"]}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                publisher.derive_profiles(common, {"openclash": override, "flclash": {}})

    def test_three_variants_keep_desktop_tun_off_other_targets(self):
        common = candidate()
        dns = {"openclash": {}, "flclash": {}, "flclash-phone": {}}
        variants = publisher.derive_profiles(common, dns, 1500)
        self.assertEqual(variants, {
            "openclash": common, "flclash": {**common, "tun": {"mtu": 1500}}, "flclash-phone": common,
        })
        for bad in (True, "1500", 1279, 9001):
            with self.subTest(mtu=bad), self.assertRaisesRegex(ValueError, "PC TUN MTU"):
                publisher.derive_profiles(common, dns, bad)
        del dns["flclash-phone"]
        with self.assertRaisesRegex(ValueError, "separate phone"):
            publisher.derive_profiles(common, dns, 1500)

    def test_phone_admission_preserves_both_native_bindings_and_rejects_aliases(self):
        original = {kind: {"url": f"/{kind}", "subscription_id": i, "share_id": i + 10}
                    for i, kind in enumerate(publisher.ROOTS, 1)}
        phone = {"url": "/phone", "subscription_id": 3, "share_id": 13}
        shares = {**original, publisher.PHONE: phone}
        self.assertTrue(publisher.phone_admission(original, shares))
        self.assertFalse(publisher.phone_admission(shares, shares))
        for field in phone:
            with self.subTest(field=field):
                bad = {**shares, publisher.PHONE: {**phone, field: shares["flclash"][field]}}
                self.assertFalse(publisher.phone_admission(original, bad))
        self.assertFalse(publisher.phone_admission(original, {**shares, "flclash": phone}))

    def test_native_render_fresh_expired_and_recovered(self):
        name, other = NODE["name"], OTHER["name"]
        for stamp, preferred, telegram in (
            (200, [name, other], [other, name]), (220, [other], [other]), (240, [], []),
        ):
            with self.subTest(stamp=stamp):
                config = candidate({name: 210, other: 230}, [(other, 230), (name, 210)])
                raw = js_render(config, stamp)
                publisher.verify_profile(raw, config, stamp, stamp)
                self.assertEqual(yaml.safe_load(raw), publisher.rendered_profile(config, preferred, telegram))
        config = candidate({name: 300}, [(name, 300)])
        publisher.verify_profile(js_render(config, 240), config, 240, 240)

    def test_output_drifts_are_rejected(self):
        template = candidate({NODE["name"]: 300}, [(NODE["name"], 300)])
        good = yaml.safe_load(js_render(template, 200))
        cases = {
            "dns": lambda c: c["dns"].update(enable=False),
            "mode": lambda c: c.update(mode="global"),
            "direct preferred": lambda c: group(c, publisher.PREFERRED).update(proxies=["DIRECT"]),
            "foreign provider": lambda c: c.update({"proxy-providers": {"foreign": {"type": "http"}}}),
            "strict AI": lambda c: group(c, "🤖 ChatGPT").update(proxies=[publisher.LEGACY_DEFAULT]),
            "telegram": lambda c: group(c, publisher.LEGACY_TELEGRAM).update(proxies=[publisher.LEGACY_DEFAULT]),
            "wrong fallback": lambda c: group(c, publisher.LEGACY_DEFAULT).update(proxies=[publisher.BASE]),
            "duplicate group": lambda c: c["proxy-groups"].append(c["proxy-groups"][-1]),
        }
        for label, alter in cases.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                bad = deepcopy(good)
                alter(bad)
                publisher.verify_profile(publisher.dump_profile(bad), template, 200, 200)

    def test_expiry_must_match_a_single_render_time(self):
        expires = {"earlier": 200, "later": 201, "same": 201}
        self.assertTrue(publisher.verify_active(["later", "same"], expires, 199, 202))
        self.assertFalse(publisher.verify_active(["earlier"], expires, 199, 202))
        self.assertFalse(publisher.verify_active(["later"], expires, 199, 202))

    def test_numbering_and_conservative_telegram_qualification(self):
        now = datetime(2026, 11, 27, tzinfo=UTC)
        fresh = {"source": "source-a", "link_country": "US", "delay_status": "success",
                 "latency_check_at": now.isoformat(), "speed_status": "success", "speed": 4.1,
                 "speed_check_at": now.isoformat(), "unlock_check_at": None, "unlock_summary": ""}
        to_render = [NODE | {"name": "one"}, OTHER | {"name": "two"}]
        originals = {node["name"]: node for node in to_render}
        another = fresh | {"source": "source-b", "link_country": None, "speed": 4.8}
        registry = {"D": {}, "L": {}}
        for changes in ({"speed": 0}, {"speed": float("inf")}, {"speed_status": "timeout"},
                        {"speed_check_at": (now - timedelta(hours=13)).isoformat()},
                        {"latency_check_at": None}, {"delay_status": "timeout"}):
            with self.subTest(changes=changes):
                _, _, telegram, _ = publisher.managed_proxies(
                    to_render, {"one": fresh, "two": another | changes}, originals, registry, now,
                )
                self.assertEqual([name for name, _ in telegram], [NODE["name"]])
        renamed = to_render[0] | {"name": "renamed"}
        proxies, _, telegram, _ = publisher.managed_proxies(
            [renamed, to_render[1]], {"renamed": fresh, "two": another},
            {"renamed": renamed, "two": to_render[1]}, registry, now,
        )
        self.assertEqual(proxies, [NODE, OTHER])
        self.assertEqual([name for name, _ in telegram], [OTHER["name"], NODE["name"]])
        with self.assertRaisesRegex(RuntimeError, "differs"):
            publisher.managed_proxies([renamed], {"renamed": fresh, "two": another},
                                      {"renamed": renamed}, registry, now)

    def test_numbering_preserves_aliases_and_distinguishes_concurrent_fingerprints(self):
        now = datetime(2026, 11, 27, tzinfo=UTC)
        row = {"source": publisher.SOURCES[0], "link_country": "US", "delay_status": "success",
               "latency_check_at": None, "clash_extra": "", "link_port": 443}
        first = NODE | {"name": "first", "client-fingerprint": "chrome"}
        alias = first | {"name": "alias"}
        second = first | {"name": "second", "client-fingerprint": "firefox"}
        registry = {"version": 2, "D": {publisher.proxy_identity(first): "D|US|17"}}

        def render(entries, numbers):
            originals = {entry["name"]: entry for entry in entries}
            return publisher.managed_proxies(entries, dict.fromkeys(originals, row), originals, numbers, now)

        proxies, _, _, aliases = render([first, alias], registry)
        self.assertEqual(aliases, {"first": "D|US|17", "alias": "D|US|17"})
        changed, _, _, names = render([second], registry)
        self.assertEqual(names["second"], "D|US|17")
        self.assertNotEqual(explicit_paths(proxies)["D|US|17"][1], explicit_paths(changed)["D|US|17"][1])
        for order in ([first, second, alias], [second, alias, first]):
            state = deepcopy(registry)
            proxies, _, _, names = render(order, state)
            self.assertEqual(names, {"first": "D|US|18", "second": "D|US|17", "alias": "D|US|18"})
            self.assertEqual(len(proxies), 2)
            self.assertEqual(render([first], state)[3], {"first": "D|US|18"})
            self.assertEqual(render([second, first], state)[3], {"first": "D|US|18", "second": "D|US|17"})

    def test_only_optional_source_rendering_drift_can_enter_two_source_recovery(self):
        original = {"name": "fixture", "type": "trojan", "server": "192.0.2.10",
                    "port": 443, "sni": "original.test", "password": "fixture"}
        rendered = original | {"server": "192.0.2.20", "port": 8443, "sni": "rendered.test"}
        with patch.object(publisher, "POKEMON", {"source": "optional", "job": "census"}):
            for source, error in (("optional", publisher.PokemonFieldsPending),
                                  (publisher.SOURCES[0], RuntimeError)):
                with self.subTest(source=source), self.assertRaises(error) as caught:
                    publisher.managed_proxies([rendered], {"fixture": {"source": source}},
                                              {"fixture": original}, {})
                self.assertIs(type(caught.exception), error)
                missing = {key: value for key, value in original.items() if key != "sni"}
                committed = {"source": source, "clash_extra": "", "link_port": 443}
                with self.subTest(source=source, missing=True), self.assertRaises(error) as caught:
                    publisher.managed_proxies([missing], {"fixture": committed}, {"fixture": original}, {})
                self.assertIs(type(caught.exception), error)

    def test_exclusion_cannot_hide_an_unverified_shared_endpoint(self):
        nodes = [{"name": name, "server": "192.0.2.1", "port": 443} for name in ("ordinary", "optional")]
        members = {name: {"source": name, "id": i, "link": "fixture", "content_hash": "fresh"}
                   for i, name in enumerate(("ordinary", "optional"))}
        with (TemporaryDirectory() as temporary, patch.multiple(publisher, REGIONAL=True, POKEMON=None),
              patch.object(publisher, "read_subscription", return_value={"url": "/fixture"}),
              patch.object(publisher, "template_path", return_value=Path(temporary, "raw.yaml")),
              patch.object(publisher, "snapshot", return_value=members),
              patch.object(publisher, "request", return_value=yaml.safe_dump({"proxies": nodes}))):
            Path(temporary, "raw.yaml").touch()
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "shares an endpoint"):
                publisher.prepare_inventory((), excluded_sources={"optional"})

    def test_optional_field_mismatch_does_not_poison_same_native_generation(self):
        source = "pokemon"
        original = {"name": "fixture", "type": "trojan", "server": "192.0.2.10",
                    "port": 443, "sni": "original.test", "password": "fixture"}
        members = {"fixture": {"id": 1, "link": "fixture", "content_hash": "generation",
                               "source": source, "link_port": 443, "clash_extra": "sni: original.test",
                               "link_country": "SG", "latency_check_at": None}}
        with TemporaryDirectory() as temporary:
            home = Path(temporary)
            template = home / "raw.yaml"
            template.touch()
            path = home / f"source-fields-{source}.json"
            render = yaml.safe_dump({"proxies": [original]})
            stale = yaml.safe_dump({"proxies": [original | {"sni": "stale.test"}]})
            with (
                patch.multiple(publisher, HOME=home, POKEMON={"source": source}),
                patch.object(publisher, "read_subscription", return_value={"url": "/fixture"}),
                patch.object(publisher, "template_path", return_value=template),
                patch.object(publisher, "snapshot", return_value=members),
                patch.object(publisher, "request", return_value=render),
                patch.object(publisher, "original_source_settings",
                             return_value=("https://fixture.test", "", "[]", False, "", False, "now")),
                patch.object(publisher, "download_source", side_effect=[stale, render]) as download,
            ):
                with self.assertRaises(publisher.PokemonFieldsPending):
                    publisher.prepare_inventory((), source_fields_degraded=[])
                self.assertFalse(path.exists())
                publisher.prepare_inventory((), source_fields_degraded=[])
                self.assertTrue(json.loads(path.read_text())["verified"])
                publisher.prepare_inventory((), source_fields_degraded=[])
                self.assertEqual(download.call_count, 2)


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.home = root / "home"
        self.home.mkdir()
        self.stage = root / "stage"
        (root / "template").mkdir()
        self.journal = self.home / "pending-release.json"
        self.targets = {kind: f"{kind}.yaml" for kind in publisher.ROOTS}
        self.shares = {kind: {"url": f"/{kind}", "subscription_id": i, "share_id": i + 5, "script_id": 1}
                       for i, kind in enumerate(publisher.ROOTS, 1)}
        self.before = {kind: candidate() for kind in publisher.ROOTS}
        self.configs = {kind: deepcopy(config) for kind, config in self.before.items()}
        for kind, config in self.configs.items():
            config["dns"]["fake-ip-filter"].append(f"+.{kind}.test")
        self.writes, self.reads = [], []
        self.enterContext(patch.multiple(publisher, HOME=self.home, DB=root / "db" / "fake.db"))
        self.enterContext(patch.object(publisher, "check_core"))
        for kind, name in self.targets.items():
            publisher.template_path(name).write_text(publisher.dump_profile(self.before[kind]))

    def write(self, key, name, content, exists=False):
        self.writes.append(name)
        publisher.template_path(name).write_text(content)

    def readback(self, origin, share, expected):
        kind = share.removeprefix("/")
        self.reads.append(kind)
        contents = publisher.template_path(self.targets[kind]).read_bytes()
        self.assertEqual(yaml.safe_load(contents), expected)
        return contents

    def publish(self, write=None, readback=None):
        with patch.multiple(publisher, template=write or self.write, native_readback=readback or self.readback):
            publisher.publish_profiles("https://fixture.test", "test", self.shares,
                                       lambda: self.shares, self.targets, self.configs, self.stage, self.journal)

    def restore(self, readback=None, settled=None, write=None):
        with patch.multiple(publisher, template=write or self.write, native_readback=readback or self.readback):
            publisher.restore_pending("test", self.journal, self.targets, lambda: self.shares, "origin", settled)

    def pending_digest(self):
        return sha256(self.journal.read_bytes()).hexdigest()

    def test_each_target_is_written_and_read_back(self):
        # Older state used only native download paths; preserve them while adding IDs.
        (self.home / "shares.json").write_text(json.dumps({k: v["url"] for k, v in self.shares.items()}))
        self.publish()
        self.assertEqual(self.writes, ["openclash.yaml", "flclash.yaml"])
        self.assertEqual(self.reads, ["openclash", "flclash"] * 2)
        self.assertEqual(json.loads((self.home / "shares.json").read_bytes()), self.shares)
        self.assertFalse(self.journal.exists())

    def test_second_write_timeout_after_it_was_applied(self):
        def times_out(key, name, content, exists=False):
            self.write(key, name, content, exists)
            if name == "flclash.yaml" and yaml.safe_load(content) == self.configs["flclash"]:
                raise TimeoutError("Unknown response")

        with self.assertRaises(TimeoutError):
            self.publish(write=times_out)
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore()
        self.restore(settled=self.pending_digest())
        self.assertEqual(self.reads, ["openclash", "flclash"] * 2)
        self.assertEqual(self.writes, ["openclash.yaml", "flclash.yaml"] * 2)
        self.assertFalse(self.journal.exists())
        self.assertFalse((self.home / "shares.json").exists())

    def test_unconfirmed_late_write_retains_journal(self):
        def times_out(key, name, content, exists=False):
            if name == "flclash.yaml":
                raise TimeoutError("Unknown response before server write")
            self.write(key, name, content, exists)

        with self.assertRaises(TimeoutError):
            self.publish(write=times_out)
        self.assertTrue(self.journal.exists())
        self.assertEqual(self.writes, ["openclash.yaml"])
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore()
        self.write("test", "flclash.yaml", publisher.dump_profile(self.configs["flclash"]), exists=True)
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore(settled="stale")
        self.restore(settled=self.pending_digest())
        self.assertFalse(self.journal.exists())

    def interrupt_release(self):
        def interrupt(key, name, content, exists=False):
            if name == "flclash.yaml":
                self.assertEqual(json.loads(self.journal.read_bytes())["in_flight"], {
                    "target": "flclash", "direction": "candidate",
                })
                raise KeyboardInterrupt()
            self.write(key, name, content, exists)

        with self.assertRaises(KeyboardInterrupt):
            self.publish(write=interrupt)
        self.assertTrue(self.journal.is_file())

    def test_restart_and_failed_recovery_readback_keep_journal(self):
        self.interrupt_release()
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore()

        def bad_readback(origin, share, expected):
            self.readback(origin, share, expected)
            if share == "/flclash":
                raise ValueError("Unconfirmed native response")

        with self.assertRaises(ValueError):
            self.restore(readback=bad_readback, settled=self.pending_digest())
        self.assertTrue(self.journal.is_file())
        self.restore()
        self.assertFalse(self.journal.exists())

    def test_external_edit_on_second_target_prevents_any_rollback_write(self):
        self.interrupt_release()
        publisher.template_path("flclash.yaml").write_text("mode: global\n")
        with self.assertRaisesRegex(RuntimeError, "external edit"):
            self.restore(settled=self.pending_digest())
        self.assertEqual(self.writes, ["openclash.yaml"])
        self.assertTrue(self.journal.is_file())

    def test_drift_during_recovery_readback_keeps_journal(self):
        for drift in ("template", "share"):
            with self.subTest(drift=drift):
                self.interrupt_release()
                original = self.shares
                path = publisher.template_path("openclash.yaml")

                def drift_during_readback(origin, share, expected, drift=drift, path=path, original=original):
                    raw = self.readback(origin, share, expected)
                    if share == "/flclash":
                        if drift == "template":
                            path.write_text("mode: global\n")
                        else:
                            self.shares = deepcopy(original)
                            self.shares["openclash"]["share_id"] += 1
                    return raw

                with self.assertRaisesRegex(RuntimeError, "Native subscriptions changed during rollback"):
                    self.restore(readback=drift_during_readback, settled=self.pending_digest())
                self.assertTrue(self.journal.is_file())
                if drift == "template":
                    self.assertEqual(path.read_text(), "mode: global\n")
                    path.write_text(publisher.dump_profile(self.before["openclash"]))
                self.shares = original
                self.restore()
                self.assertFalse(self.journal.exists())

    def test_restore_write_is_journaled_before_dispatch(self):
        self.interrupt_release()

        def interrupt(key, name, content, exists=False):
            self.assertEqual(json.loads(self.journal.read_bytes())["in_flight"], {
                "target": "openclash", "direction": "before",
            })
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            self.restore(settled=self.pending_digest(), write=interrupt)
        with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
            self.restore()

    def test_missing_share_never_bootstraps_formal_objects(self):
        self.shares["openclash"] = None
        with self.assertRaisesRegex(RuntimeError, "Existing root subscriptions"):
            self.publish()
        self.assertEqual(self.writes, [])
        self.assertFalse(self.journal.exists())

    def test_same_link_on_a_different_object_is_not_the_same_share(self):
        self.publish()
        self.shares["openclash"]["subscription_id"] += 20
        with self.assertRaisesRegex(RuntimeError, "Unexpected change to the published share"):
            self.publish()
        self.assertEqual(self.writes, ["openclash.yaml", "flclash.yaml"])

    def test_legacy_journal_is_not_consumed(self):
        self.journal.write_text('{"candidate":"old one", "before":{}}')
        with self.assertRaisesRegex(RuntimeError, "previous publisher"):
            self.restore()
        self.assertTrue(self.journal.is_file())
        self.assertFalse(self.writes)

    def test_capture_native_ids_without_replacing_the_legacy_registry(self):
        registry = self.home / "shares.json"
        registry.write_text(json.dumps({kind: share["url"] for kind, share in self.shares.items()}))
        before = registry.read_bytes()
        script = (HERE / "home-managed.js").read_text()
        with patch.multiple(publisher, managed_script=lambda key: (1, script), enabled_airports=lambda: [1, 2],
                            read_subscription=lambda name, *args: self.shares[name], native_readback=self.readback):
            publisher.register_guarded_bindings("https://fixture.test", "key")
        self.assertEqual(self.reads, list(self.targets))
        self.assertEqual(registry.read_bytes(), before)
        self.assertEqual(json.loads((self.home / "guarded-bindings.json").read_bytes()), self.shares)

    def test_binding_capture_rejects_unrecognized_native_script(self):
        with (patch.object(publisher, "managed_script", return_value=(1, "unknown")),
              self.assertRaisesRegex(RuntimeError, "not a known legacy renderer")):
            publisher.register_guarded_bindings("https://fixture.test", "key")
        self.assertFalse((self.home / "guarded-bindings.json").exists())

    def test_scheduled_publication_refuses_replaced_preview_before_native_writes(self):
        script = (HERE / "home-managed.js").read_text()
        (self.home / "shares.json").write_text(json.dumps(self.shares))
        expected = {"round": 1000, "batch": "rules", "entry_ipv4_policy": 1}
        (self.home / "guarded-preview.json").write_text(json.dumps(expected | {"batch": "different"}))
        with (patch.multiple(publisher, enabled_airports=lambda: [1, 2],
                             read_subscription=lambda name, *a, **kw: self.shares[name],
                             managed_script=lambda key: (1, script)),
              patch.object(publisher, "known_legacy_script", return_value=True),
              patch.object(publisher, "api") as write,
              self.assertRaisesRegex(RuntimeError, "preview changed before scheduled publication")):
            publisher.run_guarded(SimpleNamespace(), "key", expected_candidate=expected)
        write.assert_not_called()
        self.assertFalse(self.journal.exists())

    def test_pending_size_includes_proof_before_any_native_write(self):
        script = (HERE / "home-managed.js").read_text()
        (self.home / "shares.json").write_text(json.dumps(self.shares))
        wire = [[], [], {}, {}]
        stamp = publisher.snapshot_stamp(wire)
        candidate = {"round": 1000, "batch": "rules", "entry_ipv4_policy": 1, "padding": "x" * 3000,
                     "templates": {kind: {"x-home-snapshot": stamp} for kind in self.targets},
                     "snapshots": {stamp: wire}}
        (self.home / "guarded-preview.json").write_text(json.dumps(candidate))
        with (patch.multiple(publisher, enabled_airports=lambda: [1, 2],
                             read_subscription=lambda name, *a, **kw: self.shares[name],
                             managed_script=lambda key: (1, script), DOWNLOAD_MAX_BODY=800),
              patch.object(publisher, "known_legacy_script", return_value=True),
              patch.object(publisher, "download_admission", return_value={"round": 1000, "batch": "rules",
                           "profiles": {str(i): {} for i in range(3)}}),
              patch.object(publisher, "api") as write,
              self.assertRaisesRegex(RuntimeError, "state size before native writes")):
            publisher.run_guarded(SimpleNamespace(guard_downloads=True), "key")
        write.assert_not_called()
        self.assertFalse(self.journal.exists())

    def test_confirmed_recovery_retries_ordinary_reads_without_native_writes(self):
        self.confirmed_recovery(refresh=False)

    def test_confirmed_refresh_only_retries_readback(self):
        self.confirmed_recovery(refresh=True)

    def confirmed_recovery(self, *, refresh):
        state = {"records": [], "speed": {}, "latencies": {}, "outage": False}
        guarded = guarded_pair(rule_bundle(), [NODE, OTHER], state, "home.test", "https://geo.home.test", 1000)
        candidate = {"batch": "rules", "round": 1000,
                     "templates": {kind: raw for kind, (raw, _) in guarded.items()},
                     "snapshots": {raw["x-home-snapshot"]: wire for raw, wire in guarded.values()}}
        script = publisher.guarded_script(candidate["snapshots"])
        for kind, target in self.targets.items():
            publisher.template_path(target).write_text(publisher.dump_profile(candidate["templates"][kind]))
        self.journal.write_text(json.dumps({"version": publisher.GUARDED_TRANSACTION_VERSION,
                                            "candidate": candidate, "shares": self.shares}))
        receipt = {"batch": "rules", "round": 1000, "profiles": {}}
        (self.home / publisher.DOWNLOAD_ADMISSION).write_text(json.dumps(receipt))
        (self.home / "guarded-release.json").write_text(json.dumps(receipt | {"script": publisher.digest_text(script)}))
        opts = SimpleNamespace(verify_origin="https://fixture.test", guard_downloads=True)
        with (patch.multiple(publisher, enabled_airports=lambda: [1, 2],
                             read_subscription=lambda name, *a, **kw: self.shares[name],
                             managed_script=lambda key: (1, script),
                             epoch_ms=lambda: 1000, ordinary_until=lambda *a: 1001,
                             download_admission=lambda *a, **kw: receipt),
              patch.object(publisher, "api") as write,
              patch.object(publisher, "build_preview") as rebuild,
              patch.object(publisher, "guarded_readback", side_effect=RuntimeError("not ready")) as readback):
            with self.assertLogs("publisher", level="ERROR"), self.assertRaisesRegex(RuntimeError, "not ready"):
                publisher.run_guarded(opts, "key", recover=True, refresh=refresh)
            self.assertTrue(self.journal.exists())
            readback.reset_mock(side_effect=True)
            publisher.run_guarded(opts, "key", recover=True, refresh=refresh)
            self.assertEqual([call.args[1] for call in readback.call_args_list],
                             [row["url"] for row in self.shares.values()])
            self.assertTrue(all(call.kwargs == {"direct": True} for call in readback.call_args_list))
            write.assert_not_called()
            rebuild.assert_not_called()
        self.assertFalse(self.writes)
        self.assertFalse(self.journal.exists())

    def test_recovery_after_inventory_change_rebuilds_without_replaying_old_candidate(self):
        members = {"sample": {"id": 42, "link": "fixture", "content_hash": "fresh"}}
        fresh_input = publisher.snapshot_stamp(sorted(publisher.native_inventory(members)))
        state = {"records": [], "speed": {}, "latencies": {}, "outage": False}
        guarded = guarded_pair(rule_bundle(), [NODE, OTHER], state,
                                         "home.test", "https://geo.home.test", 1000)
        clock = 2 * STABILITY_GAP + 3
        sources = {name: {"input": name} for name in publisher.SOURCES}
        probes = {"health": ["https://health.fixture.test/check"]}
        fresh = {"batch": "rules", "round": clock, "inventory": fresh_input, "registry": {}, "entry_ipv4_policy": 1,
                 "source_revision": "receipt", "sources": sources, "verified_sources": {},
                 "degraded_sources": [], "source_fields": {},
                 "templates": {kind: raw for kind, (raw, _) in guarded.items()},
                 "snapshots": {raw["x-home-snapshot"]: wire for raw, wire in guarded.values()}}
        fresh["stability"] = {
            "version": 1, "input": publisher.stability_binding({}, sources, probes), "paths": {},
            "rounds": [{"round": stamp, "finished": stamp, "records": [], "outage": False,
                        "health_urls": probes["health"], "health_controls": probes["health"]}
                       for stamp in (1, STABILITY_GAP + 2, clock)],
            "snapshots": publisher.snapshot_stamp(fresh["snapshots"]),
        }
        old = deepcopy(fresh)
        old["round"], old["batch"] = clock - 1, "old-rules"
        old["stability"]["rounds"][-1]["round"] = old["round"]
        old["inventory"] = "outdated"
        old["templates"]["openclash"]["dns"]["fake-ip-filter"].append("+.old.test")
        script_before = "fixture legacy script"
        pending = {"version": publisher.GUARDED_TRANSACTION_VERSION, "candidate": old,
                   "shares": self.shares, "in_flight": "openclash",
                   "admission_round": old["round"],
                   "download_proof": {"expires": 9999999, "shares": {"old": "proof"}},
                   "script_before": publisher.digest_text(script_before),
                   "before": {kind: publisher.digest_text(publisher.template_path(name).read_text())
                              for kind, name in self.targets.items()}}
        self.journal.write_text(json.dumps(pending))
        (self.home / publisher.DOWNLOAD_ADMISSION).write_text(json.dumps({
            "round": old["round"], "batch": old["batch"]}))
        self.write("key", "openclash.yaml", publisher.dump_profile(old["templates"]["openclash"]), exists=True)
        self.writes.clear()
        script = script_before

        def update(key, endpoint, body):
            nonlocal script
            self.assertEqual(endpoint, "script/update")
            script = body["content"]

        locked = 2
        attempts = []
        database = self.home / "lock-fixture.db"
        database.touch()

        def inputs(job, phase):
            def read(db):
                nonlocal locked
                attempts.append(phase)
                if phase == "confirm-sources" and locked:
                    locked -= 1
                    failure = sqlite3.OperationalError("fixture secret")
                    failure.sqlite_errorcode = sqlite3.SQLITE_BUSY
                    failure.sqlite_errorname = "SQLITE_BUSY"
                    raise failure
                return members, None, sources, [], "receipt"
            return publisher.read_native(phase, read)

        rules = self.home / "rule-state"
        rules.mkdir()
        (rules / "rules").mkdir()
        (rules / "current").symlink_to("rules", target_is_directory=True)
        (rules / ".publish.lock").touch()
        with patch.multiple(publisher, SPOOL=self.stage.parent, DB=database, RULES=rules, enabled_airports=lambda: [1, 2],
                            read_subscription=lambda name, target, *a, **kw: self.shares[name],
                            managed_script=lambda key: (1, script), api=update, template=self.write,
                            guarded_readback=lambda *args, **kwargs: b"fixture", rule_snapshot=lambda staging: ({}, "rules"),
                            guarded_inputs=inputs, epoch_ms=lambda: clock), patch.object(
                                publisher, "build_preview", return_value=fresh) as build:
            opts = SimpleNamespace(verify_origin="https://fixture.test", native_unlock_job="job", probes=probes)
            with self.assertRaisesRegex(RuntimeError, "Unconfirmed native write"):
                publisher.run_guarded(opts, "key", recover=True, refresh=True)
            build.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "inventory changed"):
                publisher.run_guarded(opts, "key", recover=True, settled_digest=self.pending_digest())
            self.assertEqual(self.writes, [])
            saved = self.journal.read_bytes()
            def reject(candidate):
                raise RuntimeError("maintenance candidate rejected")
            with self.assertRaisesRegex(RuntimeError, "maintenance candidate rejected"):
                publisher.run_guarded(opts, "key", recover=True, settled_digest=self.pending_digest(),
                                      refresh=True, validate_candidate=reject)
            self.assertEqual(self.journal.read_bytes(), saved)
            self.assertEqual(self.writes, [])
            build.reset_mock()
            with (self.assertLogs("publisher", level="INFO") as events,
                  self.assertRaisesRegex(RuntimeError, "stopped at confirm-sources")):
                publisher.run_guarded(opts, "key", recover=True, settled_digest=self.pending_digest(), refresh=True)
            build.assert_called_once_with(opts)
            self.assertIn("code=5 type=SQLITE_BUSY result=stopped", events.output[-1])
            self.assertNotIn("fixture secret", "\n".join(events.output))
            self.assertEqual(attempts.count("confirm-sources"), 2)
            self.assertEqual(json.loads(self.journal.read_bytes())["candidate"]["round"], clock)
            self.assertNotIn("in_flight", json.loads(self.journal.read_bytes()))
            refreshed = json.loads(self.journal.read_bytes())
            self.assertEqual((refreshed["admission_round"], refreshed["admission_batch"]),
                             (old["round"], old["batch"]))
            self.assertNotIn("download_proof", refreshed)
            self.assertFalse((self.home / "guarded-release.json").exists())
            locked = 2
            with self.assertLogs("publisher", level="INFO"), self.assertRaisesRegex(
                    RuntimeError, "stopped at confirm-sources"):
                publisher.run_guarded(opts, "key", recover=True, refresh=True)
            self.assertEqual(build.call_count, 2)
            self.assertEqual(json.loads(self.journal.read_bytes())["admission_batch"], old["batch"])
            locked = 1
            attempts.clear()
            with self.assertLogs("publisher", level="INFO") as events:
                publisher.run_guarded(opts, "key", recover=True)
            self.assertEqual(attempts.count("confirm-sources"), 2)
            self.assertIn("result=recovered", events.output[-1])
        self.assertEqual(self.writes, list(self.targets.values()))
        self.assertEqual(script, publisher.guarded_script(fresh["snapshots"]))
        self.assertEqual(json.loads((self.home / "guarded-release.json").read_bytes())["round"], clock)
        self.assertFalse(self.journal.exists())


if __name__ == "__main__":
    unittest.main()
