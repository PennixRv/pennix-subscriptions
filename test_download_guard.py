import fcntl
import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import download_guard as guard
import publisher
from node_probe import explicit_paths
from qualification import STABILITY_GAP
from state import write_state


class DownloadGuardTest(unittest.TestCase):
    def test_dedicated_only_survival_is_not_an_ordinary_lease(self):
        now = 1_000
        nodes = [{"name": "normal", "type": "ss", "server": "192.0.2.1", "port": 443},
                 {"name": "dedicated", "type": "ss", "server": "192.0.2.2", "port": 443}]
        groups = [{"name": publisher.DEFAULT, "type": "select", "proxies": ["normal"]},
                  {"name": publisher.CHATGPT, "type": "select", "proxies": ["dedicated"]}]
        raw = {"proxies": nodes, "proxy-groups": groups, "rules": [f"MATCH,{publisher.DEFAULT}"]}
        wire = [nodes, groups, {"normal": now - 1, "dedicated": now + 99_000}, {}]
        self.assertEqual(publisher.ordinary_until(raw, wire), now - 1)
        profile = {"wire": wire, "stamp": publisher.snapshot_stamp(wire)}
        with self.assertRaises(guard.Unavailable):
            guard.projection(profile, now)
        wire[2].update(normal=now + 10_000, dedicated=now - 1)
        self.assertEqual(publisher.ordinary_until(raw, wire), now + 10_000)
        profile.update(stamp=publisher.snapshot_stamp(wire))
        self.assertEqual(len(guard.projection(profile, now)["proxies"]), 1)

    def test_failed_socket_write_does_not_report_sent_delivery(self):
        handler = object.__new__(guard.Handler)
        handler.command = "GET"
        handler.wfile = SimpleNamespace(write=lambda body: (_ for _ in ()).throw(BrokenPipeError()))
        with (patch.object(handler, "send_response"), patch.object(handler, "send_header"),
              patch.object(handler, "end_headers")):
            self.assertFalse(handler.respond(200, {}, b"fixture"))

    tokens = {kind: digit * 32 for kind, digit in zip(publisher.DOWNLOAD_PROFILES, "abc")}
    identities = frozenset(publisher.digest_text(token) for token in tokens.values())
    uri = f"/c/?client=mihomo&token={tokens['openclash']}"
    now = 1_000
    deadline = 1_000 + 180 * 60_000

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.pending = self.home / "pending-release.json"
        self.receipt = self.home / publisher.DOWNLOAD_ADMISSION
        self.release = self.home / "guarded-release.json"
        self.fence = self.home / publisher.DOWNLOAD_FENCE
        self.fence.touch()
        self.shares = {kind: {"url": f"/c/?token={token}&client=mihomo"}
                       for kind, token in self.tokens.items()}
        self.candidate = {"templates": {}, "snapshots": {}, "round": 5, "batch": "fixture"}
        for kind in self.tokens:
            proxy = {"name": "fixture", "type": "ss", "server": "proxy.invalid", "port": 443,
                     "cipher": "aes-128-gcm", "password": "not-a-real-credential"}
            profile = {"proxies": [proxy], "proxy-groups": [
                {"name": "MAIN", "type": "select", "proxies": ["fixture"]}],
                "mode": "rule", "rules": ["MATCH,MAIN"]}
            raw, wire = publisher.guarded_template(profile, {"fixture": self.deadline}, {})
            self.candidate["templates"][kind] = raw
            self.candidate["snapshots"][raw["x-home-snapshot"]] = wire
        with patch.object(publisher, "epoch_ms", return_value=self.now):
            self.admission = publisher.download_admission(self.candidate, self.shares)
        write_state(self.receipt, self.admission)
        write_state(self.release, {"round": 5, "batch": "fixture"})
        raw = self.candidate["templates"]["openclash"]
        self.good = publisher.guarded_at(raw, self.candidate["snapshots"][raw["x-home-snapshot"]], self.now)
        self.response = (200, {"Content-Type": "text/plain"}, publisher.dump_profile(self.good).encode())

    def download(self, reply=None, clock=None, method="GET", uri=None, *, proof=None, observe_delivery=None):
        with (patch.object(guard, "fetch", return_value=reply or self.response),
              patch.object(guard, "epoch_ms", side_effect=clock, return_value=self.now)):
            return guard.download(self.home, self.identities, method, uri or self.uri, {},
                                  proof=proof, observe_delivery=observe_delivery)

    def test_delivery_tracks_current_generation_separately_from_remaining_window(self):
        status = guard.DeliveryStatus()
        generation, _ = guard.admission(self.home, self.identities)
        seen = {"observe_delivery": status.observe}
        self.assertEqual(status.state(generation, self.identities), "unknown")
        with self.assertRaises(guard.NON_DELIVERY):
            self.download(reply=(200, {}, b"proxies: []\n"), **seen)
        self.assertEqual(status.state(generation, self.identities), "failed")
        self.download(method="HEAD", **seen)
        self.assertEqual(status.state(generation, self.identities), "failed")
        for token in self.tokens.values():
            self.download(uri=f"/c/?client=mihomo&token={token}", **seen)
        self.assertEqual(status.state(generation, self.identities), "verified")
        self.assertEqual(status.state(("next",), self.identities), "unknown")
        status.observe(publisher.digest_text(self.tokens["openclash"]), ("old",), 0, False)
        self.assertEqual(status.state(generation, self.identities), "verified")

    def test_http_health_reports_known_delivery_even_below_maintenance_threshold(self):
        status = guard.DeliveryStatus()
        generation, _ = guard.admission(self.home, self.identities)
        self.download(reply=(503, {}, b""), observe_delivery=status.observe)
        handler = object.__new__(guard.Handler)
        handler.path = "/healthz"
        handler.client_address = ("127.0.0.1", 12345)
        handler.server = SimpleNamespace(health=("renewal_due", 100), delivery=status, identities=self.identities)
        with patch.object(guard, "HOME", self.home), patch.object(handler, "respond") as respond:
            handler.do_GET()
        respond.assert_called_once_with(503, {"X-Pennix-Delivery-State": "failed"}, b"")
        self.assertEqual(status.state(generation, self.identities), "failed")

    def test_normal_response_keeps_original_native_document_and_head_metadata(self):
        self.assertEqual(self.download(), self.response)
        self.assertEqual(self.download(reply=(200, self.response[1], b""), method="HEAD")[0], 200)

    def test_empty_placeholder_duplicate_and_wrong_profiles_are_all_rejected(self):
        wrong = deepcopy(self.good)
        wrong["proxies"][0]["server"] = "placeholder.invalid"
        for payload in (b"", b"proxies: []\n", publisher.dump_profile(wrong).encode(),
                        self.response[2] + b"mode: rule\n",
                        b"x: &a [proxy]\ny: [*a]\n", b"\0", b"[" * 3000):
            with self.subTest(payload=payload[:20]), self.assertRaises(guard.NON_DELIVERY):
                self.download(reply=(200, {}, payload))

    def test_large_native_body_uses_compact_static_digest_without_accepting_rule_drift(self):
        expected = {k: self.good[k] for k in publisher.DOWNLOAD_DYNAMIC}
        static = {k: v for k, v in self.good.items() if k not in publisher.DOWNLOAD_DYNAMIC}
        static["rules"] = [f"DOMAIN,{n:07d}.fixture.invalid,MAIN" for n in range(170_000)]
        data = publisher.dump_profile(expected | static).encode()
        self.assertGreater(len(data), 6 * 1024 * 1024)
        digest = publisher.snapshot_stamp(static)
        guard.verify_payload(data, expected, digest)
        with self.assertRaises(guard.Unavailable):
            guard.verify_payload(data.replace(b"0000001.fixture.invalid", b"0000001.changed.invalid", 1),
                                 expected, digest)

    def test_integral_float_round_trip_applies_only_to_dynamic_payload(self):
        profile = deepcopy(self.good)
        profile["keep-alive-interval"] = 50.0
        profile["proxy-groups"][0]["tolerance"] = 50.0
        raw, wire = publisher.guarded_template(profile, {"fixture": self.deadline}, {})
        actual = publisher.guarded_at(raw, wire, self.now)
        expected = {k: actual[k] for k in publisher.DOWNLOAD_DYNAMIC}
        static = {k: v for k, v in actual.items() if k not in publisher.DOWNLOAD_DYNAMIC}
        self.assertIs(type(expected["proxy-groups"][0]["tolerance"]), int)
        self.assertIs(type(static["keep-alive-interval"]), float)
        digest = publisher.snapshot_stamp(static)
        guard.verify_payload(publisher.dump_profile(actual).encode(), expected, digest)
        for key, value in (("static", 50), ("dynamic", 50.25), ("dynamic", True)):
            with self.subTest(key=key, value=value), self.assertRaises(guard.Unavailable):
                wrong = deepcopy(actual)
                if key == "static":
                    wrong["keep-alive-interval"] = value
                else:
                    wrong["proxy-groups"][0]["tolerance"] = value
                guard.verify_payload(publisher.dump_profile(wrong).encode(), expected, digest)

    def test_expiry_during_download_and_after_parse_are_rejected(self):
        for clock in ([self.now, self.deadline], [self.now, self.now, self.deadline]):
            with self.assertRaises(guard.Unavailable):
                self.download(clock=clock)
        with self.assertRaises(guard.Unavailable):
            self.download(clock=[self.deadline])

    def test_generation_replacement_during_request_is_rejected(self):
        def swap(*args):
            write_state(self.receipt, self.admission)
            return self.response

        with (patch.object(guard, "fetch", side_effect=swap),
              patch.object(guard, "epoch_ms", return_value=self.now),
              self.assertRaises(guard.Unavailable)):
            guard.download(self.home, self.identities, "GET", self.uri, {})

    def test_provisional_recovery_requires_the_dedicated_live_publication_fence(self):
        write_state(self.release, {"round": 4, "batch": "past"})
        proof = "a" * 43
        identity = publisher.digest_text(self.tokens["openclash"])
        pending = {"admission_round": 5, "download_proof": {
            "expires": self.now + 1, "shares": {identity: publisher.digest_text(proof)},
        }}
        write_state(self.pending, pending)
        with ((self.home / ".publish.lock").open("a") as unrelated,
              self.assertRaises(guard.Unavailable)):
            fcntl.flock(unrelated, fcntl.LOCK_EX)
            self.download(proof=proof)
        with self.fence.open("rb") as live:
            fcntl.flock(live, fcntl.LOCK_EX)
            self.assertEqual(self.download(proof=proof)[0], 200)
            for options in ({}, {"proof": "b" * 43},
                            {"proof": proof, "method": "HEAD"},
                            {"proof": proof, "clock": [self.now + 1]},
                            {"proof": proof, "uri": self.uri.replace("a" * 32, "b" * 32)}):
                with self.subTest(options=options), self.assertRaises(guard.NON_DELIVERY):
                    self.download(**options)
            write_state(self.pending, pending | {"in_flight": "script"})
            with self.assertRaises(guard.Unavailable):
                self.download(proof=proof)
            write_state(self.pending, pending)
        with self.assertRaises(guard.Unavailable):
            self.download(proof=proof)
        write_state(self.release, {"round": 5, "batch": "fixture"})
        self.assertEqual(self.download()[0], 200)

    def test_unregistered_share_redirects_only_after_unambiguous_parsing(self):
        unmanaged = "d" * 32
        self.assertEqual(self.download(uri=f"/c/?client=Mihomo&token={unmanaged.upper()}"),
                         (307, {"Location": f"/c/?token={unmanaged}&client=mihomo"}, b""))
        self.assertEqual(self.download(uri=self.uri.replace("token=", "%74oken=%61", 1)
                                       .replace("a" * 32, "a" * 31))[0], 200)
        for uri in (self.uri + "&token=" + unmanaged, self.uri + "&x=y",
                    "/api/v1/users", self.uri.replace("/c/", "//example.invalid/c/")):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                self.download(uri=uri)
        self.assertEqual(self.download(uri=self.uri.replace("mihomo", "uri"))[0], 400)

    def test_upstream_denial_not_converted_to_success_and_never_leaks_its_body(self):
        self.assertEqual(self.download(reply=(403, {}, b"private data")), (403, {}, b""))
        self.assertEqual(self.download(reply=(302, {}, b"private data")), (503, {}, b""))

    def test_minimum_three_profile_window_and_pause_gate(self):
        self.assertEqual(guard.remaining_window(self.home, self.identities, self.now, 120), ("ready", 180))
        write_state(self.pending, {"in_flight": "script"})
        self.assertEqual(guard.remaining_window(self.home, self.identities, self.now, 120), ("pending", 180))
        self.assertEqual(guard.remaining_window(self.home, self.identities, self.now + 60 * 60000, 120),
                         ("waiting_on_transaction", 120))
        self.assertEqual(guard.remaining_window(self.home, self.identities, self.deadline, 120), ("expired", 0))

    def test_no_admission_for_empty_or_duplicate_identity(self):
        with patch.object(publisher, "epoch_ms", return_value=self.deadline), \
                self.assertRaisesRegex(RuntimeError, "no currently qualified path"):
            publisher.download_admission(self.candidate, self.shares)
        self.shares["openclash"] = self.shares["flclash"]
        with patch.object(publisher, "epoch_ms", return_value=self.now), \
                self.assertRaisesRegex(RuntimeError, "Duplicate native share"):
            publisher.download_admission(self.candidate, self.shares)
        self.assertNotIn(self.tokens["openclash"], json.dumps(self.admission))

    def test_failed_public_readback_does_not_leave_an_admitted_round_after_writer_exit(self):
        self.now = 2 * STABILITY_GAP + 10
        templates = self.home / "templates"
        templates.mkdir()
        rules = self.home / "rules"
        (rules / "fixture").mkdir(parents=True)
        (rules / "current").symlink_to(rules / "fixture")
        (rules / ".publish.lock").touch()
        records = {kind: templates / f"{kind}.yaml" for kind in self.shares}
        for path in records.values():
            path.write_text("mode: direct\n")
        before = "old managed script"
        script = before
        events = []
        write_state(self.release, {"round": 4, "batch": "past", "script": publisher.digest_text(before)})
        write_state(self.home / "shares.json", self.shares)
        sources = {name: {"input": name} for name in publisher.SOURCES}
        probes = {"health": ["https://health.fixture.invalid/check"]}
        candidate = self.candidate | {"round": self.now, "inventory": publisher.snapshot_stamp([]), "entry_ipv4_policy": 1,
                                      "source_revision": "unchanged", "sources": sources, "degraded_sources": [],
                                      "source_fields": {}, "verified_sources": {}, "registry": {}}
        paths = {name: value[1] for name, value in explicit_paths(
            next(iter(candidate["snapshots"].values()))[0]).items()}
        candidate["stability"] = {
            "version": 1, "input": publisher.stability_binding(paths, sources, probes), "paths": paths,
            "rounds": [{"round": stamp, "finished": stamp, "outage": False,
                        "health_urls": probes["health"], "health_controls": probes["health"],
                        "records": [{"identity": identity, "metric": "health", "round_started": stamp,
                                     "observed_at": stamp, "result": "success"} for identity in paths.values()]}
                       for stamp in (10, STABILITY_GAP + 10, self.now)],
            "snapshots": publisher.snapshot_stamp(candidate["snapshots"]),
        }
        write_state(self.home / "guarded-preview.json", candidate)

        def template(_key, name, text, *, exists):
            events.append("template")
            (templates / name).write_text(text)

        def api(_key, _endpoint, *, body):
            nonlocal script
            events.append("script")
            script = body["content"]

        def readback(origin, uri, raw, wire, *, direct, publication_proof=None):
            self.assertTrue(direct)
            with ((rules / ".publish.lock").open("rb") as competing,
                  self.assertRaises(BlockingIOError)):
                fcntl.flock(competing, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if origin == "http://sublinkpro:8000":
                events.append("private")
                self.assertFalse(guard.publisher_holds_lock(self.home))
            else:
                events.append("public")
                self.assertTrue(guard.publisher_holds_lock(self.home))
                with patch.object(guard, "epoch_ms", return_value=self.now):
                    with self.assertRaises(guard.Unavailable):
                        guard.admission(self.home, self.identities)
                    guard.admission(self.home, self.identities, proof=publication_proof,
                                    identity=publisher.digest_text(guard.query(uri)[0]))
                raise RuntimeError("Public fixture failure")
            return b"fixture"

        args = SimpleNamespace(guard_downloads=True, verify_origin="https://fixture.invalid",
                               geo_origin="https://geo.fixture.invalid", native_unlock_job="job", probes=probes)
        patches = dict(HOME=self.home, SPOOL=self.home, RULES=rules, PREFIX="",
                            ROOT_DNS={kind: {} for kind in self.shares}, PC_TUN_MTU=None,
                            epoch_ms=lambda: self.now, enabled_airports=lambda: (),
                            managed_script=lambda _key: (1, script),
                            template_path=lambda name: templates / name,
                            read_subscription=lambda name, *a, **kw: self.shares[name],
                            guarded_inputs=lambda *a: ({}, (), sources, (), "unchanged"),
                            rule_snapshot=lambda _stage: ({}, "fixture"), check_core=lambda *a: None,
                            template=template, api=api, guarded_readback=readback)
        with (patch.multiple(publisher, **patches),
              patch.object(publisher, "verify_public_geo", side_effect=RuntimeError("Geo missing")),
              self.assertRaisesRegex(RuntimeError, "Geo missing")):
            publisher.run_guarded(args, "key")
        self.assertEqual(events, [])
        self.assertFalse(self.pending.exists())
        with (patch.multiple(publisher, **patches),
              patch.object(publisher, "verify_public_geo"),
              self.assertRaisesRegex(RuntimeError, "Public fixture failure")):
            publisher.run_guarded(args, "key")
        self.assertEqual(events, ["template"] * 3 + ["script"] + ["private"] * 3 + ["public"])
        self.assertEqual(json.loads(self.release.read_bytes())["round"], 4)
        self.assertEqual(json.loads(self.pending.read_bytes())["admission_round"], self.now)
        self.assertFalse(guard.publisher_holds_lock(self.home))
        with self.assertRaises(guard.Unavailable):
            self.download()


    def test_confirmed_cleanup_failure_recovers_by_readback_even_after_journal_unlink(self):
        script = publisher.guarded_script(self.candidate["snapshots"])
        candidate = self.candidate
        args = SimpleNamespace(guard_downloads=True, verify_origin="https://fixture.invalid")
        original_unlink = Path.unlink
        for fault in ("unlink", "directory_sync"):
            with self.subTest(fault=fault):
                write_state(self.home / "shares.json", self.shares)
                write_state(self.home / "guarded-preview.json", candidate)
                write_state(self.release, {"round": candidate["round"], "batch": candidate["batch"],
                                          "script": publisher.digest_text(script)})
                write_state(self.pending, {"version": publisher.GUARDED_TRANSACTION_VERSION,
                                          "candidate": candidate, "shares": self.shares})
                def unlink(path, **kwargs):
                    if fault == "unlink" and path == self.pending:
                        raise PermissionError("fixture_cleanup_failure")
                    return original_unlink(path, **kwargs)
                with (patch.multiple(publisher, HOME=self.home, ROOT_DNS=dict.fromkeys(self.shares, {}),
                                     SOURCE_MODEL=None, REGIONAL=False, epoch_ms=lambda: self.now,
                                     enabled_airports=lambda: (), managed_script=lambda key: (1, script),
                                     read_subscription=lambda name, *args, **kwargs: self.shares[name],
                                     template_matches=lambda *args: True),
                      patch.object(publisher, "guarded_readback") as readback,
                      patch.object(publisher, "api") as api,
                      patch.object(publisher, "template") as template,
                      patch.object(publisher, "build_preview") as preview):
                    with (patch.object(Path, "unlink", unlink),
                          patch.object(publisher, "sync_directory",
                                       side_effect=OSError("fixture_sync_failure") if fault == "directory_sync" else None),
                          self.assertRaises(publisher.ConfirmedCleanupPending) as caught):
                        publisher.run_guarded(args, "key", recover=True)
                    self.assertEqual((caught.exception.round, caught.exception.batch), (5, "fixture"))
                    self.assertEqual(self.pending.exists(), fault == "unlink")
                    publisher.run_guarded(args, "key", recover=True)
                    self.assertFalse(self.pending.exists())
                    self.assertEqual(readback.call_count, 6)
                    api.assert_not_called()
                    template.assert_not_called()
                    preview.assert_not_called()
                    if fault == "directory_sync":
                        with self.assertRaisesRegex(RuntimeError, "only readback"):
                            publisher.run_guarded(args, "key", recover=True, refresh=True)
                        write_state(self.home / "shares.json", {})
                        with self.assertRaisesRegex(RuntimeError, "registered native identity"):
                            publisher.run_guarded(args, "key", recover=True)
                        write_state(self.home / "shares.json", self.shares)
                        wrong = candidate | {"round": candidate["round"] + 1}
                        write_state(self.home / "guarded-preview.json", wrong)
                        with self.assertRaisesRegex(RuntimeError, "matching confirmed"):
                            publisher.run_guarded(args, "key", recover=True)
                        api.assert_not_called()
                        template.assert_not_called()
                        preview.assert_not_called()

    def test_expired_confirmed_cleanup_requires_refusal_and_never_republishes(self):
        from urllib.error import HTTPError, URLError
        script = publisher.guarded_script(self.candidate["snapshots"])
        args = SimpleNamespace(guard_downloads=True, verify_origin="https://fixture.invalid")
        for fault in ("unlink", "directory_sync"):
            with self.subTest(fault=fault):
                write_state(self.home / "shares.json", self.shares)
                write_state(self.home / "guarded-preview.json", self.candidate)
                write_state(self.release, {"round": 5, "batch": "fixture",
                                          "script": publisher.digest_text(script)})
                write_state(self.pending, {"version": publisher.GUARDED_TRANSACTION_VERSION,
                                          "candidate": self.candidate, "shares": self.shares})
                original_unlink = Path.unlink
                def unlink(path, **kwargs):
                    if fault == "unlink" and path == self.pending:
                        raise PermissionError("fixture")
                    return original_unlink(path, **kwargs)
                clock = [self.now]
                with (patch.multiple(publisher, HOME=self.home, ROOT_DNS=dict.fromkeys(self.shares, {}),
                                     SOURCE_MODEL=None, REGIONAL=False, epoch_ms=lambda: clock[0],
                                     enabled_airports=lambda: (), managed_script=lambda key: (1, script),
                                     read_subscription=lambda name, *a, **kw: self.shares[name],
                                     template_matches=lambda *a: True),
                      patch.object(publisher, "guarded_readback") as readback,
                      patch.object(publisher, "request") as request,
                      patch.object(publisher, "api") as api,
                      patch.object(publisher, "template") as template,
                      patch.object(publisher, "build_preview") as preview):
                    with (patch.object(Path, "unlink", unlink),
                          patch.object(publisher, "sync_directory", side_effect=(
                              OSError("fixture") if fault == "directory_sync" else None)),
                          self.assertRaises(publisher.ConfirmedCleanupPending)):
                        publisher.run_guarded(args, "key", recover=True)
                    clock[0] = self.deadline + 1
                    for response in (b"unexpected-success", URLError("offline"),
                                     HTTPError("https://fixture.invalid", 401, "unauthorized", {}, None)):
                        with self.subTest(response=type(response).__name__):
                            request.side_effect = response if isinstance(response, Exception) else None
                            request.return_value = response
                            with self.assertRaises((RuntimeError, URLError)):
                                publisher.run_guarded(args, "key", recover=True)
                            self.assertEqual(self.pending.exists(), fault == "unlink")
                    # Frozen admission drift must fail even if the public guard refuses.
                    write_state(self.receipt, self.admission | {"batch": "other"})
                    request.reset_mock()
                    with self.assertRaisesRegex(RuntimeError, "download admission"):
                        publisher.run_guarded(args, "key", recover=True)
                    request.assert_not_called()
                    write_state(self.receipt, self.admission)
                    request.side_effect = lambda *a, **kw: (_ for _ in ()).throw(
                        HTTPError("https://fixture.invalid", 503, "unavailable", {}, None))
                    publisher.run_guarded(args, "key", recover=True, refresh=fault == "unlink")
                    self.assertFalse(self.pending.exists())
                    self.assertEqual(json.loads(self.receipt.read_bytes()), self.admission)
                    self.assertEqual(readback.call_count, 3)
                    api.assert_not_called()
                    template.assert_not_called()
                    preview.assert_not_called()


if __name__ == "__main__":
    unittest.main()
