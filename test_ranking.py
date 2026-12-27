import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import publisher as p
import stability_shadow as shadow


class RankingBindingTest(unittest.TestCase):
    def test_transaction_freezes_policy_before_stability_and_inventory_rechecks(self):
        for frozen in ({"percent": 10, "min_ms": 40, "slots": 3}, None):
            with self.subTest(frozen=frozen), TemporaryDirectory() as temporary:
                home = Path(temporary)
                current = {"percent": 25, "min_ms": 200, "slots": 5}
                args = SimpleNamespace(promotion=current)
                share = {"id": 1}
                candidate = {"round": 2, "batch": "fixture",
                             "templates": {"openclash": {"x-home-snapshot": "fixture"}},
                             "snapshots": {"fixture": [[], [], {}, {}]},
                             "chatgpt_ranking": {} if frozen is None else {"promotion": frozen}}
                (home / "pending-release.json").write_text(json.dumps({
                    "version": p.GUARDED_TRANSACTION_VERSION, "shares": {"openclash": share},
                    "candidate": candidate}))

                def stability(candidate, replay_args):
                    self.assertEqual(replay_args.promotion, frozen)
                    raise RuntimeError("stability reached before native writes")

                with (patch.object(p, "HOME", home), patch.object(p, "ROOT_DNS", {"openclash": {}}),
                      patch.object(p, "enabled_airports", return_value=[]),
                      patch.object(p, "managed_script", return_value=(1, "fixture")),
                      patch.object(p, "read_subscription", return_value=share),
                      patch.object(p, "guarded_script", return_value="fixture"),
                      patch.object(p, "verify_stability", side_effect=stability)):
                    with self.assertRaisesRegex(RuntimeError, "stability reached"):
                        p.run_guarded(args, "fixture-key", recover=True)
                self.assertEqual(args.promotion, current)

    def test_own_admission_advance_keeps_bound_prior_qualification_without_extending_it(self):
        with TemporaryDirectory() as temporary, patch.object(p, "HOME", Path(temporary)):
            previous = {"round": 1, "batch": "old", "chatgpt_health_url": "https://fixture.test/"}
            files = {
                p.DOWNLOAD_ADMISSION: {"round": 2, "batch": "new"},
                "pending-release.json": {"admission_round": 2, "candidate": {
                    "chatgpt_baseline_round": 1, "batch": "new"}},
                "guarded-stability.json": {"chatgpt_baseline": {
                    "release": p.snapshot_stamp(previous), "url": previous["chatgpt_health_url"],
                    "members": {p.CHATGPT_SG: {"a": 100, "b": 200}}}},
            }
            for name, contents in files.items():
                (p.HOME / name).write_text(json.dumps(contents))
            self.assertEqual(p.confirmed_chatgpt(previous, 150)[1], {p.CHATGPT_SG: {"b": 200}})
            pending = files["pending-release.json"]
            pending["admission_batch"] = "new"
            pending["candidate"]["batch"] = "third"
            (p.HOME / "pending-release.json").write_text(json.dumps(pending))
            self.assertEqual(p.confirmed_chatgpt(previous, 150)[1], {p.CHATGPT_SG: {"b": 200}})
            pending["admission_batch"] = "unrelated"
            (p.HOME / "pending-release.json").write_text(json.dumps(pending))
            self.assertEqual(p.confirmed_chatgpt(previous, 150)[1], {})
            (p.HOME / "pending-release.json").unlink()
            self.assertEqual(p.confirmed_chatgpt(previous, 150)[1], {})

    def test_promotion_replays_frozen_history_confirmation_observations_and_all_profiles(self):
        with TemporaryDirectory() as temporary, patch.object(p, "HOME", Path(temporary)):
            pools = [*p.CHATGPT_PRIORITY, p.CHATGPT_DASHO]
            nodes = [{"name": name, "type": "ss", "server": f"192.0.2.{i}", "port": 443}
                     for i, name in enumerate(pools, 1)]
            ids = {name: path[1] for name, path in p.explicit_paths(nodes).items()}
            prior = {"round": 1, "chatgpt_priority": {"order": pools[:2]}}
            observed = {"records": []}
            args = SimpleNamespace(probes={"health": ["a", "b"], "timeout": 6,
                                          "chatgpt": {"common": "a"}, "exit": {}})
            (p.HOME / "guarded-release.json").write_text(json.dumps(prior))
            (p.HOME / "guarded-observations.json").write_text(json.dumps(observed))
            context = p.ranking_context(prior, args.probes, 10)
            inputs = {"pools": {name: [[identity, identity, None]] for name, identity in ids.items()},
                      "routes": dict.fromkeys(ids.values(), [None, None]),
                      "observations": p.snapshot_stamp(observed)}
            decision = shadow.formal_decision(context, inputs, p.CHATGPT_SG)
            groups = [{"name": p.CHATGPT, "proxies": decision["active"]},
                      *[{"name": name, "proxies": [name]} for name in pools]]
            wire = [nodes, groups, {}, {}]
            candidate = {"chatgpt_ranking": decision, "snapshots": {"one": wire}, "round": 3,
                         "chatgpt_order": {}, "templates": {}}
            p.verify_ranking(candidate, args)
            changed_args = SimpleNamespace(**(vars(args) | {
                "promotion": {"percent": 15, "min_ms": 60, "slots": 4}}))
            with self.assertRaisesRegex(RuntimeError, "ranking inputs changed"):
                p.verify_ranking(candidate, changed_args)
            p.verify_ranking(candidate, changed_args, recover=True)
            legacy = candidate | {"chatgpt_ranking": {
                key: value for key, value in decision.items() if key != "promotion"}}
            with self.assertRaisesRegex(RuntimeError, "ranking inputs changed"):
                p.verify_ranking(legacy, args)
            p.verify_ranking(legacy, changed_args, recover=True)
            (p.HOME / "guarded-stability.json").write_text('{"slot":null}')
            for frozen in (candidate, legacy):
                with self.subTest(legacy=frozen is legacy), patch.object(
                        p, "build_preview", return_value=frozen) as rebuild:
                    p.verify_ranking(frozen, changed_args, recover=True, rebuild=True)
                    replay_args = rebuild.call_args.args[0]
                    self.assertEqual(replay_args.promotion,
                                     frozen["chatgpt_ranking"].get("promotion"))
            for key, value in (("source_policy", 2), ("source_policy", True),
                               ("source_policy", None), ("fallback", p.CHATGPT_LIANGXIN)):
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    p.verify_ranking(candidate | {"chatgpt_ranking": decision | {key: value}}, args)
            for changed in ("history", "observations", "baseline", "projection"):
                with self.subTest(changed=changed):
                    if changed == "history":
                        (p.HOME / shadow.FILENAME).write_text(json.dumps({
                            "version": 1, "slots": [{"slot_ms": 1, "probe_policy": context["probe_policy"],
                                                    "results": {}}]}))
                    elif changed == "observations":
                        (p.HOME / "guarded-observations.json").write_text('{"records":[1]}')
                    elif changed == "baseline":
                        (p.HOME / "guarded-release.json").write_text(json.dumps(prior | {"round": 2}))
                    else:
                        groups[0]["proxies"] = decision["active"][::-1]
                    with self.assertRaises(RuntimeError):
                        p.verify_ranking(candidate, args)
                    (p.HOME / shadow.FILENAME).unlink(missing_ok=True)
                    (p.HOME / "guarded-observations.json").write_text(json.dumps(observed))
                    (p.HOME / "guarded-release.json").write_text(json.dumps(prior))
                    groups[0]["proxies"] = decision["active"]
            (p.HOME / "guarded-stability.json").write_text('{"slot":null}')
            with patch.object(p, "build_preview", return_value=candidate) as rebuild:
                p.verify_ranking(candidate, args, rebuild=True)
                rebuild.assert_called_once_with(args, revalidate=True, native_after=None)
            for key in ("chatgpt_ranking", "chatgpt_order", "templates", "snapshots"):
                with self.subTest(key=key), patch.object(p, "build_preview",
                                                        return_value=candidate | {key: {}}):
                    if candidate[key] == {}:
                        with patch.object(p, "build_preview", return_value=candidate | {key: {"wrong": True}}):
                            with self.assertRaisesRegex(RuntimeError, "independently rebuilt"):
                                p.verify_ranking(candidate, args, rebuild=True)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "independently rebuilt"):
                            p.verify_ranking(candidate, args, rebuild=True)
