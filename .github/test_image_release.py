import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import image_release as release

SHA = "a" * 40
MANIFEST = "sha256:" + "b" * 64
CONFIG = "sha256:" + "c" * 64
SOURCE = f"ghcr.io/{release.REPOSITORY}@{MANIFEST}"
DECLARATION = f"Promote-Image: {SOURCE}\nTested-Config: {CONFIG}"


class ImageReleaseTest(unittest.TestCase):
    def test_workflow_preserves_annotated_tag_refs_and_other_event_defaults(self):
        workflow = Path(__file__).with_name("workflows") / "image.yml"
        checkout = workflow.read_text().split("- uses: actions/checkout@v4\n", 1)[1].split("- name:", 1)[0]
        self.assertIn("ref: ${{ github.ref_type == 'tag' && github.ref || '' }}", checkout)
        self.assertIn("fetch-depth: 0", checkout)
        self.assertIn("persist-credentials: false", checkout)

    def test_declaration_is_all_or_nothing_and_repository_bound(self):
        self.assertIsNone(release.declaration("ordinary release"))
        self.assertEqual(release.declaration(DECLARATION), {"source": SOURCE, "config": CONFIG})
        for value in (DECLARATION + "\nTested-Config: " + CONFIG,
                      DECLARATION.splitlines()[0], DECLARATION + "\nextra: value",
                      DECLARATION.replace(release.REPOSITORY, "other/project"),
                      DECLARATION.replace(CONFIG, "invalid"), " Promote-Image: " + SOURCE):
            with self.subTest(value=value), self.assertRaises(ValueError):
                release.declaration(value)

    def test_context_preserves_normal_releases_and_limits_candidates_to_main(self):
        def command(*args):
            if args[1] == "rev-parse":
                return SHA
            if args[1] == "for-each-ref":
                return self.annotation
            if args[1] == "cat-file":
                return "tag"
            raise AssertionError(args)
        env = {"GITHUB_REPOSITORY": release.REPOSITORY, "GITHUB_SHA": SHA}
        for event, ref, annotation, mode in (
                ("push", "refs/tags/v1.2.3", "ordinary", "build"),
                ("push", "refs/tags/v1.2.3", DECLARATION, "promote"),
                ("workflow_dispatch", "refs/heads/main", "", "build"),
                ("pull_request", "refs/pull/1/merge", "", "test"),
                ("push", "refs/heads/main", "", "test")):
            self.annotation = annotation
            with (self.subTest(event=event, ref=ref, mode=mode),
                  patch.dict(os.environ, env | {"GITHUB_EVENT_NAME": event, "GITHUB_REF": ref}),
                  patch.object(release, "command", side_effect=command),
                  patch.object(release.subprocess, "run")):
                plan = release.release_plan()
                self.assertEqual(plan["mode"], mode)
                if event == "workflow_dispatch":
                    self.assertTrue(plan["target"].endswith(":candidate-" + SHA))
        for event, ref in (("workflow_dispatch", "refs/heads/feature"), ("push", "refs/tags/v1.2.3-rc1")):
            with (patch.dict(os.environ, env | {"GITHUB_EVENT_NAME": event, "GITHUB_REF": ref}),
                  patch.object(release, "command", side_effect=command),
                  self.assertRaises(ValueError)):
                release.release_plan()

    def test_manifest_rejects_index_and_invalid_content(self):
        manifest = {"config": {"digest": CONFIG}, "layers": [{"digest": MANIFEST}]}
        self.assertEqual(release.image_manifest(manifest), CONFIG)
        for value in ({}, manifest | {"manifests": []}, manifest | {"layers": []},
                      manifest | {"config": {"digest": "bad"}}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                release.image_manifest(value)

    def test_lightweight_tag_does_not_treat_the_commit_message_as_an_annotation(self):
        env = {"GITHUB_REPOSITORY": release.REPOSITORY, "GITHUB_SHA": SHA,
               "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/tags/v1.2.3"}
        def command(*args):
            if args[1] == "rev-parse":
                return SHA
            if args[1] == "cat-file":
                return "commit"
            raise AssertionError("lightweight tag has no annotation")
        with (patch.dict(os.environ, env), patch.object(release, "command", side_effect=command),
              patch.object(release.subprocess, "run")):
            self.assertEqual(release.release_plan()["mode"], "build")

    def test_prepare_pulls_only_the_verified_candidate_without_building(self):
        plan = {"mode": "promote", "commit": SHA, "source": SOURCE, "config": CONFIG}
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (patch.dict(os.environ, {"RUNNER_TEMP": temporary, "GITHUB_OUTPUT": str(root / "outputs")}),
                  patch.object(release, "verify_promotion") as verify,
                  patch.object(release, "check_local"), patch.object(release.subprocess, "run") as run):
                release.prepare(plan)
                verify.assert_called_once_with(plan)
                self.assertEqual([c.args[0] for c in run.call_args_list], [
                    ["docker", "pull", "--platform", "linux/amd64", SOURCE],
                    ["docker", "tag", SOURCE, release.LOCAL_IMAGE]])
                self.assertEqual(json.loads((root / "image-release.json").read_text()), plan)

    def test_registry_permission_failure_is_not_a_missing_tag(self):
        with patch.object(release.subprocess, "run", return_value=SimpleNamespace(
                returncode=1, stderr="unauthorized: authentication required")):
            with self.assertRaisesRegex(RuntimeError, "registry_inspect_failed"):
                release.registry(SOURCE, missing=True)

    def test_candidate_identity_must_match_both_digest_and_config(self):
        plan = {"commit": SHA, "source": SOURCE, "config": CONFIG}
        for manifest, config in ((MANIFEST, CONFIG), (CONFIG, CONFIG), (MANIFEST, MANIFEST)):
            with patch.object(release, "registry", return_value={"digest": manifest, "config": config}):
                if (manifest, config) == (MANIFEST, CONFIG):
                    release.verify_promotion(plan)
                else:
                    with self.assertRaises(ValueError):
                        release.verify_promotion(plan)

    def test_promotion_never_builds_and_existing_tags_are_immutable(self):
        plan = {"mode": "promote", "commit": SHA, "source": SOURCE, "config": CONFIG,
                "target": f"ghcr.io/{release.REPOSITORY}:v1.2.3"}
        for existing in (None, {"digest": MANIFEST, "config": CONFIG},
                         {"digest": MANIFEST, "config": MANIFEST},
                         {"digest": CONFIG, "config": CONFIG}):
            with self.subTest(existing=existing), TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "image-release.json").write_text(json.dumps(plan))
                with (patch.dict(os.environ, {"RUNNER_TEMP": temporary,
                                              "GITHUB_STEP_SUMMARY": str(root / "summary")}),
                      patch.object(release, "check_local"), patch.object(release, "verify_promotion"),
                      patch.object(release, "local_config", return_value=CONFIG),
                      patch.object(release, "registry", side_effect=[existing, {"digest": MANIFEST, "config": CONFIG}]),
                      patch.object(release.subprocess, "run") as run):
                    if existing and existing != {"digest": MANIFEST, "config": CONFIG}:
                        with self.assertRaises(ValueError):
                            release.publish(plan)
                    else:
                        release.publish(plan)
                    if existing is None:
                        run.assert_called_once_with([
                            "docker", "buildx", "imagetools", "create", "--prefer-index=false",
                            "--tag", plan["target"], SOURCE], check=True)
                    else:
                        run.assert_not_called()

    def test_saved_config_not_local_index_id_defines_tested_content(self):
        content = b"synthetic image config"
        def save(*args, **kwargs):
            archive = Path(args[0][args[0].index("--output") + 1])
            with tarfile.open(archive, "w") as stream:
                for name, raw in (("manifest.json", b'[{"Config":"config.json"}]'), ("config.json", content)):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(raw)
                    stream.addfile(entry, BytesIO(raw))
        with (TemporaryDirectory() as temporary, patch.dict(os.environ, {"RUNNER_TEMP": temporary}),
              patch.object(release.subprocess, "run", side_effect=save)):
            self.assertEqual(release.local_config(), "sha256:" + hashlib.sha256(content).hexdigest())
            self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_normal_release_keeps_build_publication_and_checks_source_platform(self):
        plan = {"mode": "build", "commit": SHA, "target": f"ghcr.io/{release.REPOSITORY}:v1.2.3"}
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "image-release.json").write_text(json.dumps(plan))
            with (patch.dict(os.environ, {"RUNNER_TEMP": temporary, "GITHUB_STEP_SUMMARY": str(root / "summary")}),
                  patch.object(release, "check_local"), patch.object(release, "local_config", return_value=CONFIG),
                  patch.object(release, "registry", side_effect=[None, {"digest": MANIFEST, "config": CONFIG}]),
                  patch.object(release.subprocess, "run") as run):
                release.publish(plan)
                self.assertEqual([c.args[0] for c in run.call_args_list], [
                    ["docker", "tag", release.LOCAL_IMAGE, plan["target"]],
                    ["docker", "push", "--platform", "linux/amd64", plan["target"]]])
        image = {"Os": "linux", "Architecture": "amd64", "Config": {"Labels": {
            "org.opencontainers.image.revision": SHA,
            "org.opencontainers.image.source": f"https://github.com/{release.REPOSITORY}"}}}
        for value in (image, image | {"Architecture": "arm64"}, image | {"Config": {"Labels": {}}}):
            with patch.object(release, "command", return_value=json.dumps([value])):
                if value == image:
                    release.check_local(SHA)
                else:
                    with self.assertRaises(ValueError):
                        release.check_local(SHA)


if __name__ == "__main__":
    unittest.main()
