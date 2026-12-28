import json
import unittest
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import publisher
import schedule
import stability_shadow
from node_probe import explicit_paths
from qualification import HOUR, STABILITY_GAP, Observation, stability_deadlines


class StabilityTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.nodes = [{"name": f"{source}|1", "type": "ss", "server": f"192.0.2.{index}",
                       "port": 443, "cipher": "aes-128-gcm", "password": "fixture"}
                      for index, source in enumerate(("D", "L"), 1)]
        self.paths = {name: row[1] for name, row in explicit_paths(self.nodes).items()}
        self.urls = ["https://health-a.fixture.test/check", "https://health-b.fixture.test/check"]
        self.clock = 4 * HOUR
        self.args = SimpleNamespace(probes={"health": self.urls}, native_unlock_job="job",
                                    domain="home.test", geo_origin="https://geo.home.test")
        self.sources = {name: {"input": name, "at": "fixture"} for name in publisher.SOURCES}
        self.members = {"sample": {"id": 42, "link": "fixture", "content_hash": "fresh"}}
        bundle = {
            "rule-providers": {},
            "rules": [f"DOMAIN,ai-{i}.test,{name}" for i, name in enumerate(sorted(publisher.AI))]
                     + [f"DOMAIN,apple.test,{publisher.APPLE_GROUP}",
                        f"DOMAIN,telegram.test,{publisher.TELEGRAM_GROUP}",
                        f"DOMAIN,download.test,{publisher.DOWNLOAD_GROUP}", f"MATCH,{publisher.DEFAULT}"],
        }
        self.enterContext(patch.multiple(
            publisher, HOME=self.home, SPOOL=self.home,
            ROOT_DNS={kind: {} for kind in publisher.DOWNLOAD_PROFILES}, PC_TUN_MTU=None,
            enabled_airports=lambda **kw: (), epoch_ms=lambda: self.clock,
            guarded_inputs=lambda *a, **kw: (
                self.members, ("task",), self.sources, [], "same-invocation-revision"),
            prepare_inventory=lambda *a, **kw: (
                (self.nodes, {}, (), {}), {}, publisher.native_inventory(self.members)),
            native_ai_observations=lambda *a, **kw: (),
            rule_snapshot=lambda _: (bundle, "rules"), check_core=lambda *a: None,
        ))
        self.collect = self.enterContext(patch.object(publisher, "collect_round", side_effect=self.collect_round))

    def collect_round(self, nodes, settings, prior, *, health_only=False, throughput_names=None,
                      client_target=None, legacy_retry=None, chatgpt_retry=None):
        return {"round": self.clock, "outage": False, "entry_counts": {},
                "health_urls": settings.get("health", [settings.get("primary")]),
                "health_controls": settings.get("health", []),
                **({"primary": {"url": settings["primary"], "method": "HEAD", "timeout": 5,
                                "samples": dict.fromkeys(self.paths.values(), ["success", .2])}}
                   if "health" not in settings else {}),
                "records": [asdict(Observation(identity, "health", self.clock, self.clock, "success"))
                            for identity in self.paths.values()],
                "ipv4_verified": dict.fromkeys(self.paths.values(), self.clock), "speed": {}}

    def prepare(self, **kwargs):
        for _ in range(2):
            with self.assertRaises(publisher.StabilityPending):
                publisher.build_preview(self.args, **kwargs)
            self.clock += STABILITY_GAP
        return publisher.build_preview(self.args, **kwargs)

    def test_regional_rebuild_cannot_skip_verification_without_a_ranking(self):
        model = [{"id": "first", "prefix": "first", "name": "First", "source": "one",
                  "purposes": ["ordinary"], "required": True, "enabled": True, "chatgpt": True}]
        self.nodes = [self.nodes[0] | {"name": "first|SG|1"}]
        self.paths = {name: path[1] for name, path in explicit_paths(self.nodes).items()}
        self.sources = {"one": {"input": "one", "census": {"task": "first"}}}
        self.args.probes["primary"] = self.urls[0]
        self.enterContext(patch.multiple(publisher, REGIONAL=True, SOURCE_MODEL=model, SOURCES=("one",),
                                         SOURCE_LABELS={"first": "First"}))
        publisher.change_withdrawals("init")
        slot = datetime(2026, 12, 28, 6, 5, tzinfo=UTC)
        candidate = self.prepare(native_after=slot.replace(minute=0), scheduled_slot=slot)
        self.assertNotIn("chatgpt_ranking", candidate)
        publisher.verify_ranking(candidate, self.args, rebuild=True)
        self.assertEqual(self.collect.call_count, 3)
        wrong = deepcopy(candidate)
        wrong["stability"]["slot"] = slot.isoformat()
        with self.assertRaisesRegex(RuntimeError, "original complete preparation"):
            publisher.verify_ranking(wrong, self.args, rebuild=True)
        self.assertEqual(self.collect.call_count, 3)
        candidate["registry"]["runtime"].clear()
        with self.assertRaisesRegex(RuntimeError, "differs from the frozen candidate"):
            publisher.verify_ranking(candidate, self.args, rebuild=True)

    def test_regional_schedule_commits_once_after_three_rounds(self):
        model = [{"id": "first", "prefix": "first", "name": "First", "source": "one",
                  "purposes": ["ordinary"], "required": True, "enabled": True, "chatgpt": True}]
        self.nodes = [self.nodes[0] | {"name": "first|SG|1"}]
        self.paths = {name: path[1] for name, path in explicit_paths(self.nodes).items()}
        self.sources = {"one": {"input": "one", "census": {"task": "first"},
                                "at": datetime.fromtimestamp(self.clock / 1000, UTC).isoformat()}}
        self.args.probes = {"primary": self.urls[0], "exit": {"json": self.urls[1]}}
        self.args.guard_downloads = True
        self.args.verify_origin = "https://fixture.test"
        shares = {kind: {"url": f"/c/?token={token * 32}&client=mihomo"}
                  for kind, token in zip(publisher.DOWNLOAD_PROFILES, "abc")}
        script = "old"
        def write_script(key, endpoint, body):
            nonlocal script
            script = body["content"]

        (self.home / "guarded-release.json").write_text(json.dumps({"script": publisher.digest_text(script)}))
        (self.home / "shares.json").write_text(json.dumps(shares))
        for kind in shares:
            (self.home / (publisher.PREFIX + kind + ".yaml")).write_text("{}")
        rule_state = self.home / "rule-state"
        (rule_state / "rules").mkdir(parents=True)
        (rule_state / "current").symlink_to("rules")
        (rule_state / ".publish.lock").touch()
        self.enterContext(patch.multiple(
            publisher, REGIONAL=True, SOURCE_MODEL=model, SOURCES=("one",), SOURCE_LABELS={"first": "First"},
            RULES=rule_state, template_path=lambda name: self.home / name,
            template=lambda key, name, content, exists: (self.home / name).write_text(content),
            read_subscription=lambda name, *a, **kw: shares.get(name.removeprefix(publisher.PREFIX), True),
            managed_script=lambda key: (1, script), api=write_script, verify_public_geo=lambda *a: None,
            guarded_readback=lambda *a, **kw: b"fixture"))
        publisher.change_withdrawals("init")
        slot = datetime.fromtimestamp(self.clock / 1000, schedule.ZONE).replace(minute=5)
        marker = self.home / ".guarded-scheduled-slot.json"
        for expected in ("waiting_stability", "waiting_stability", "verified_sources", "verified_sources"):
            now = datetime.fromtimestamp(self.clock / 1000, schedule.ZONE)
            schedule.attempt(slot.isoformat(), self.home,
                             lambda: schedule.publish_cycle(self.args, "key", True, slot=slot),
                             guarded=True, now=now)
            self.assertEqual(json.loads(marker.read_bytes())["status"], expected)
            self.clock += STABILITY_GAP
        self.assertEqual(self.collect.call_count, 3)
        self.assertFalse((self.home / "pending-release.json").exists())
        release = json.loads((self.home / "guarded-release.json").read_bytes())
        admission = json.loads((self.home / publisher.DOWNLOAD_ADMISSION).read_bytes())
        self.assertEqual(release["round"], admission["round"])
        self.assertEqual(len(admission["profiles"]), 3)
        self.assertTrue(publisher.matches_regional_probes(release, self.args.probes))
        self.assertFalse(publisher.matches_regional_probes(release, self.args.probes | {"health": self.urls}))
        candidate = json.loads((self.home / "guarded-preview.json").read_bytes())
        for sample in (None, ["http_403", .2], ["success", 5], ["timeout", None]):
            broken = deepcopy(candidate)
            samples = broken["stability"]["rounds"][0]["primary"]["samples"]
            identity = next(iter(samples))
            if sample is None:
                del samples[identity]
            else:
                samples[identity] = sample
            with self.assertRaises(ValueError):
                publisher.verify_stability(broken, self.args)
        proof = candidate["stability"]["rounds"][-1]["primary"]
        proof["samples"][identity] = ["http_429", .1]
        proof["retries"] = {identity: ["success", .2]}
        publisher.verify_stability(candidate, self.args)
        proof["samples"][identity] = ["http_403", .1]
        with self.assertRaises(ValueError):
            publisher.verify_stability(candidate, self.args)

    def test_primary_migration_preserves_ordinary_throughput_rotation(self):
        identity = next(iter(self.paths.values()))
        previous = {
            "probe_settings": publisher.snapshot_stamp(self.args.probes),
            "speed": {identity: {"observed_at": self.clock, "rate": 1000000}},
        }
        (self.home / "guarded-observations.json").write_text(json.dumps(previous))
        self.args.probes["primary"] = "https://connect.rom.miui.com/generate_204"
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args)
        self.assertEqual(self.collect.call_args.args[2], previous)

    def test_optional_rendering_drift_restarts_with_required_sources_only_after_integration(self):
        pokemon = {"source": "optional", "job": "optional-census"}
        required = (self.members, ("task",), self.sources, [], "required-revision")
        combined = (self.members, ("task",), self.sources | {"optional": {}}, [], "combined-revision")
        accepted = self.home / "guarded-release.json"
        for integrated in (False, True):
            with self.subTest(integrated=integrated):
                accepted.write_text(json.dumps({"pokemon_integration": integrated}))
                reads = [combined, required, required] if integrated else [combined, required]
                with (
                    patch.object(publisher, "POKEMON", pokemon),
                    patch.object(publisher, "read_withdrawals", return_value={"paths": {}, "revision": 0}),
                    patch.object(publisher, "enabled_airports", return_value=()),
                    patch.object(publisher, "guarded_inputs", side_effect=reads),
                    patch.object(publisher, "prepare_inventory", side_effect=[
                        publisher.PokemonFieldsPending("optional rendering drift"),
                        ((self.nodes, {}, (), {}), {}, publisher.native_inventory(self.members)),
                    ]) as inventory,
                ):
                    if integrated:
                        with self.assertRaises(publisher.StabilityPending):
                            publisher.build_preview(self.args)
                    else:
                        with self.assertRaisesRegex(publisher.NativeUnlockPending, "First Pokemon publication"):
                            publisher.build_preview(self.args)
                    self.assertEqual([call.kwargs["include_pokemon"] for call in inventory.call_args_list],
                                     [True, False])
        self.collect.assert_called_once()
        preparation = json.loads((self.home / "guarded-stability.json").read_bytes())
        self.assertFalse(preparation["pokemon"])
        self.assertEqual(preparation["optional_source"], "unverified_retained_fields")
        self.assertEqual(len(preparation["rounds"]), 1)
        self.assertFalse((self.home / "guarded-preview.json").exists())

    def test_complete_unpublished_preparation_rechecks_recovered_optional_source(self):
        pokemon = {"source": "optional"}
        accepted = self.home / "guarded-release.json"
        accepted.write_text(json.dumps({"pokemon_integration": True}))
        path = self.home / "guarded-stability.json"
        with (
            patch.object(publisher, "POKEMON", pokemon),
            patch.object(publisher, "read_withdrawals", return_value={"paths": {}, "revision": 0}),
            patch.object(publisher, "enabled_airports", return_value=()),
        ):
            with self.assertRaises(publisher.StabilityPending):
                publisher.build_preview(self.args)
            initial = json.loads(path.read_bytes())
            self.assertFalse(initial["pokemon"])
            self.clock += STABILITY_GAP
            combined = self.sources | {"optional": {"input": "recovered", "at": "fixture"}}
            for count, expected_choice, expected_rounds in ((1, False, 2), (3, None, 1)):
                state = deepcopy(initial)
                state["rounds"] *= count
                path.write_text(json.dumps(state))
                def inputs(*args, **kwargs):
                    sources = self.sources if kwargs["include_pokemon"] is False else combined
                    return self.members, ("task",), sources, [], "same-revision"
                with patch.object(publisher, "guarded_inputs", side_effect=inputs) as reads:
                    with self.assertRaises(publisher.StabilityPending):
                        publisher.build_preview(self.args)
                self.assertIs(reads.call_args_list[0].kwargs["include_pokemon"], expected_choice)
                current = json.loads(path.read_bytes())
                self.assertEqual(len(current["rounds"]), expected_rounds)
                self.assertEqual(current["pokemon"], count == 3)
                self.assertEqual(current["input"] == initial["input"], count != 3)

    def test_optional_field_outage_requires_matching_prior_integration(self):
        for integrated in (False, True):
            with self.subTest(integrated=integrated):
                self.collect.reset_mock()
                model = [{"id": str(index), "source": name, "prefix": prefix, "required": False}
                         for index, (name, prefix) in enumerate(zip(publisher.SOURCES, ("D", "L")))]
                with (
                    patch.object(publisher, "SOURCE_MODEL", model),
                    patch.object(publisher, "required_source", return_value=False),
                    patch.object(publisher, "source_integrated", return_value=integrated),
                    patch.object(publisher, "prepare_inventory", side_effect=[
                        publisher.SourceFieldsUnavailable("extra"),
                        ((self.nodes, {}, (), {}), {}, publisher.native_inventory(self.members)),
                    ]) as inventory,
                    patch.object(publisher, "guarded_inputs", return_value=(
                        self.members, ("task",), self.sources, [], "same-invocation-revision")) as inputs,
                ):
                    error = publisher.StabilityPending if integrated else publisher.SourceFieldsUnavailable
                    with self.assertRaises(error):
                        publisher.build_preview(self.args)
                    self.assertEqual(inventory.call_count, 2 if integrated else 1)
                    if integrated:
                        self.assertEqual(inputs.call_args.kwargs["excluded_sources"], {"extra"})
                if integrated:
                    self.collect.assert_called_once()
                else:
                    self.collect.assert_not_called()

    def test_native_latency_policy_change_invalidates_prepared_candidate_not_probe_history(self):
        with patch.object(publisher, "POKEMON", {"source": "optional"}):
            current = publisher.stability_binding(self.paths, self.sources, self.args.probes)
            with patch.object(publisher, "DASHO_NATIVE_MAX_MS", 1000):
                self.assertNotEqual(current, publisher.stability_binding(
                    self.paths, self.sources, self.args.probes))

    def test_first_complete_source_publication_allows_empty_chatgpt_pools(self):
        self.sources["optional"] = {"input": "optional", "at": "fixture"}
        for source in self.sources.values():
            source["chatgpt_full_census"] = True
        with (
            patch.object(publisher, "POKEMON", {"source": "optional"}),
            patch.object(publisher, "read_withdrawals", return_value={"paths": {}, "revision": 0}),
            patch.object(publisher, "enabled_airports", return_value=()),
            patch.object(publisher, "guarded_inputs", side_effect=lambda *a, **kw: (
                self.members, dict.fromkeys(self.sources, ("task",)), self.sources, [], "same-revision")),
        ):
            candidate = self.prepare()
        self.assertTrue(candidate["pokemon_integration"])
        self.assertTrue(candidate["pokemon_present"])
        self.assertEqual(candidate["diagnostics"]["optional_source"], "no_qualified_paths")
        for wire in candidate["snapshots"].values():
            self.assertTrue(wire[0])
            self.assertFalse(any(wire[3].get(pool) for pool in (
                *publisher.CHATGPT_PRIORITY, publisher.CHATGPT_DASHO)))
        for raw in candidate["templates"].values():
            wire = candidate["snapshots"][raw["x-home-snapshot"]]
            rendered = publisher.guarded_at(raw, wire, self.clock)
            group = next(row for row in rendered["proxy-groups"] if row["name"] == publisher.CHATGPT)
            self.assertEqual(group["proxies"], ["REJECT"])

    def test_released_path_consumed_only_when_qualified_and_keeps_order_next_round(self):
        self.nodes.extend(self.nodes[0] | {"name": f"D|{index}", "port": 450 + index} for index in (2, 3))
        self.paths = {name: row[1] for name, row in explicit_paths(self.nodes).items()}
        returned, middle, alternate = (self.paths[f"D|{index}"] for index in (1, 2, 3))
        key = publisher.CHATGPT_SOURCE_ORDER[publisher.CHATGPT_DASHO]
        ready = {middle}
        target = publisher.CLIENT_HEALTH_URL
        for source in self.sources.values():
            source["chatgpt_full_census"] = True
        receipt = dict.fromkeys(self.sources, ("task",))

        def collect(*args, **kwargs):
            record = self.collect_round(*args, **kwargs)
            for index, identity in enumerate((returned, middle, alternate), 1):
                record["records"].append(asdict(Observation(identity, "exit", self.clock, self.clock,
                                                         "success", "US", f"192.0.2.{100 + index}")))
            record["health_endpoints"] = {identity: {
                "states": dict.fromkeys(self.urls, "success"), "client_ready": [target],
                "client_checks": {target: ("success", .1)},
            } for identity in ready}
            return record

        def native(*args, **kwargs):
            return [Observation(identity, "openai", self.clock, self.clock, "success", "US",
                                native_name=name) for name, identity in self.paths.items() if identity in ready]

        def confirm(release):
            publisher.write_state(self.home / "guarded-release.json", release)
            self.clock += STABILITY_GAP

        self.collect.side_effect = collect
        with patch.multiple(
            publisher, POKEMON={"source": "optional"}, enabled_airports=lambda **kwargs: (),
            guarded_inputs=lambda *a, **kw: (self.members, receipt, self.sources, [], "generation"),
            native_ai_observations=native,
        ):
            publisher.change_withdrawals("init")
            confirm({"pokemon_integration": True, "chatgpt_policy": publisher.CHATGPT_POLICY,
                     "chatgpt_order": {key: [returned, middle]},
                     "chatgpt_priority": publisher.legacy_policy.priority({}, {}, publisher.CHATGPT_PRIORITY)})
            publisher.change_withdrawals("withdraw", returned, "fixture withdrawal")
            publisher.change_withdrawals("release", returned, "fixture recovered")
            excluded = self.prepare()
            self.assertNotIn(returned, excluded["chatgpt_rejoined"])
            self.assertEqual(excluded["chatgpt_order"][key], [middle])
            confirm(excluded)
            ready.update((returned, alternate))
            first = self.prepare()
            self.assertEqual(first["chatgpt_rejoined"], {returned: 2})
            self.assertEqual(first["chatgpt_order"][key], [middle, alternate, returned])
            confirm(first)
            second = self.prepare()
            self.assertEqual(second["chatgpt_rejoined"], first["chatgpt_rejoined"])
            self.assertEqual(second["chatgpt_order"][key], first["chatgpt_order"][key])
            confirm(second)
            publisher.change_withdrawals("withdraw", returned, "fixture withdrawn again")
            publisher.change_withdrawals("release", returned, "fixture recovered again")
            self.assertEqual(self.prepare()["chatgpt_rejoined"], {returned: 4})

    def test_separated_rounds_resume_without_sleep_or_repeating_complete_round(self):
        with self.assertRaises(publisher.StabilityPending) as pending:
            publisher.build_preview(self.args)
        self.assertEqual(pending.exception.retry_after, self.clock + STABILITY_GAP)
        self.assertFalse((self.home / "guarded-preview.json").exists())
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args)
        self.assertEqual(self.collect.call_count, 1)
        # A restart uses the atomic preparation, not a possibly stale auxiliary record.
        (self.home / "guarded-observations.json").unlink()
        self.clock += STABILITY_GAP
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args)
        self.clock += STABILITY_GAP
        candidate = publisher.build_preview(self.args)
        self.assertEqual([call.kwargs["health_only"] for call in self.collect.call_args_list], [True, True, False])
        self.assertEqual(publisher.build_preview(self.args), candidate)
        self.assertEqual(self.collect.call_count, 3)
        self.assertEqual(len(candidate["stability"]["rounds"]), 3)
        for kind, raw in candidate["templates"].items():
            wire = candidate["snapshots"][raw["x-home-snapshot"]]
            config = publisher.guarded_at(raw, wire, self.clock)
            groups = {row["name"]: row for row in config["proxy-groups"]}
            expected = 120 if kind == publisher.PHONE else 60
            self.assertNotIn(publisher.APPLE_GROUP, groups)
            self.assertIn(f"DOMAIN,apple.test,{publisher.DEFAULT}", config["rules"])
            for root in (publisher.DEFAULT, publisher.TELEGRAM_GROUP, *publisher.AI):
                self.assertEqual(groups[root]["type"], "fallback")
                self.assertEqual(groups[root]["interval"], expected)
                self.assertEqual(groups[root + " D"]["max-failed-times"], 2)
                self.assertEqual(groups[root + " D"]["interval"], expected)
                self.assertEqual(groups[root + " L"]["interval"], 600 if kind == publisher.PHONE else 300)
            self.assertNotIn("max-failed-times", groups[publisher.DOWNLOAD_GROUP])
            self.assertTrue(all(until == 16 * HOUR for until in wire[2].values()))
        publisher.verify_stability(candidate, self.args)
        with self.assertRaisesRegex(RuntimeError, "bound stability"):
            publisher.verify_stability({k: v for k, v in candidate.items() if k != "stability"}, self.args)
        changed = deepcopy(candidate)
        next(iter(changed["snapshots"].values()))[2].clear()
        with self.assertRaisesRegex(RuntimeError, "bound stability"):
            publisher.verify_stability(changed, self.args)
        latest = {"records": [asdict(Observation(next(iter(self.paths.values())), "health",
                                               self.clock, self.clock, "failed"))]}
        (self.home / "guarded-observations.json").write_text(json.dumps(latest))
        with self.assertRaisesRegex(RuntimeError, "newer failed"):
            publisher.verify_stability(candidate, self.args)

    def test_source_refresh_metadata_does_not_reset_but_input_path_probe_and_slot_do(self):
        slot = datetime(2026, 12, 5, 12, tzinfo=UTC)
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args, native_after=slot)
        self.sources = {name: row | {"at": "refreshed"} for name, row in self.sources.items()}
        self.clock += STABILITY_GAP
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args, native_after=slot)
        path = self.home / "guarded-stability.json"
        self.assertEqual(len(json.loads(path.read_bytes())["rounds"]), 2)
        for change in ("source", "path", "probe", "slot"):
            with self.subTest(change=change):
                self.clock += STABILITY_GAP
                if change == "source":
                    self.sources[publisher.SOURCES[0]]["input"] = "changed"
                elif change == "path":
                    self.nodes[0]["password"] = "changed"
                    self.paths = {name: row[1] for name, row in explicit_paths(self.nodes).items()}
                elif change == "probe":
                    self.args.probes["timeout"] = 12
                else:
                    slot = slot.replace(hour=18)
                with self.assertRaises(publisher.StabilityPending):
                    publisher.build_preview(self.args, native_after=slot)
                self.assertEqual(len(json.loads(path.read_bytes())["rounds"]), 1)

    def test_three_successes_are_intersection_with_controls_and_earliest_expiry(self):
        candidate = self.prepare()
        rounds = candidate["stability"]["rounds"]
        expected = dict.fromkeys(self.paths.values(), 16 * HOUR)
        self.assertEqual(stability_deadlines(rounds, self.clock, self.urls), expected)
        identity = rounds[1]["records"][0]["identity"]
        for result in ("unknown", "failed"):
            changed = deepcopy(rounds)
            changed[1]["records"][0]["result"] = result
            self.assertEqual(stability_deadlines(changed, self.clock, self.urls),
                             {key: until for key, until in expected.items() if key != identity})
        for field, value in (("outage", True), ("health_controls", self.urls[:1])):
            changed = deepcopy(rounds)
            changed[0][field] = value
            self.assertEqual(stability_deadlines(changed, self.clock, self.urls), {})
        self.assertEqual(stability_deadlines(rounds, 16 * HOUR, self.urls), {})
        changed = deepcopy(rounds)
        changed[1]["round"] -= 1
        with self.assertRaisesRegex(ValueError, "timing"):
            stability_deadlines(changed, self.clock, self.urls)
        changed = deepcopy(rounds)
        changed[0]["records"].append(deepcopy(changed[0]["records"][0]))
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            stability_deadlines(changed, self.clock, self.urls)

    def test_expired_uncommitted_preparation_restarts_at_first_round(self):
        self.prepare()
        self.clock = 16 * HOUR
        with self.assertRaises(publisher.StabilityPending):
            publisher.build_preview(self.args)
        prepared = json.loads((self.home / "guarded-stability.json").read_bytes())
        self.assertEqual([r["round"] for r in prepared["rounds"]], [self.clock])

    def test_shadow_slot_outlives_candidate_failure_and_manual_does_not_write(self):
        slot = datetime.fromtimestamp(self.clock / 1000, UTC)
        file = self.home / stability_shadow.FILENAME
        self.args.probes["timeout"] = 10
        for row in self.sources.values():
            row["chatgpt_full_census"] = True
        publisher.write_state(self.home / "guarded-release.json", {
            "pokemon_integration": True, "chatgpt_priority": {"order": list(publisher.CHATGPT_PRIORITY)},
        })
        with patch.multiple(
            publisher, POKEMON={"source": "optional"}, enabled_airports=lambda **kwargs: (),
            guarded_inputs=lambda *a, **kw: (self.members, dict.fromkeys(self.sources, ("task",)),
                                             self.sources, [], "revision"),
            read_withdrawals=lambda: {"paths": {}, "revision": 0},
        ):
            manual = self.prepare()
            self.assertFalse(file.exists())
            (self.home / "guarded-stability.json").unlink()
            self.clock = int(slot.timestamp() * 1000)
            actual = self.prepare(scheduled_slot=slot)
            self.assertEqual(actual, manual)
            saved = file.read_bytes()
            self.assertEqual(next(iter(stability_shadow.read_slots(file)))["results"],
                             dict.fromkeys(self.paths.values(), "pass"))
            self.assertEqual(publisher.build_preview(self.args, scheduled_slot=slot), manual)
            self.assertEqual(file.read_bytes(), saved)
            with (patch.object(stability_shadow, "record_slot",
                               side_effect=ValueError("incomparable_round_group")),
                  patch.object(stability_shadow, "record_performance") as performance,
                  self.assertLogs(publisher.LOGGER, "WARNING") as warning):
                self.assertEqual(publisher.build_preview(self.args, scheduled_slot=slot), manual)
            self.assertIn("incomparable_round_group", " ".join(warning.output))
            self.assertEqual(file.read_bytes(), saved)
            performance.assert_not_called()
            file.write_text('{"version":2,"slots":[]}')
            with self.assertLogs(publisher.LOGGER, "WARNING") as warning:
                self.assertEqual(publisher.build_preview(self.args, scheduled_slot=slot), manual)
            self.assertIn("invalid_state", " ".join(warning.output))
            self.assertEqual(file.read_text(), '{"version":2,"slots":[]}')
            with (patch.object(stability_shadow, "record_slot", side_effect=PermissionError(13, "private filename")),
                  self.assertLogs(publisher.LOGGER, "WARNING") as warning):
                self.assertEqual(publisher.build_preview(self.args, scheduled_slot=slot), manual)
            self.assertIn("state_io_error errno=13", " ".join(warning.output))
            self.assertNotIn("private filename", " ".join(warning.output))

            file.unlink()
            with patch.object(publisher, "check_core", side_effect=RuntimeError("fixture validator failure")):
                with self.assertRaisesRegex(RuntimeError, "validator failure"):
                    publisher.build_preview(self.args, scheduled_slot=slot)
            self.assertEqual(file.read_bytes(), saved)

            (self.home / "guarded-stability.json").unlink()
            file.unlink()
            self.clock = int(slot.timestamp() * 1000)

            def fail_all(*args, **kwargs):
                row = self.collect_round(*args, **kwargs)
                for record in row["records"]:
                    record["result"] = "failed"
                return row

            self.collect.side_effect = fail_all
            for _ in range(2):
                with self.assertRaises(publisher.StabilityPending):
                    publisher.build_preview(self.args, scheduled_slot=slot)
                self.assertFalse(file.exists())
                self.clock += STABILITY_GAP
            with self.assertRaisesRegex(publisher.NativeUnlockPending, "no stable path"):
                publisher.build_preview(self.args, scheduled_slot=slot)
            self.assertEqual(stability_shadow.read_slots(file)[0]["results"],
                             dict.fromkeys(self.paths.values(), "fail"))
