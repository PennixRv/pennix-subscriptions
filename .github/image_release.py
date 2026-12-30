"""Select and publish one CI-tested image without rebuilding a promoted candidate."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

REPOSITORY = "pennixrv/pennix-subscriptions"
LOCAL_IMAGE = "home-subscriptions:local"
DIGEST = r"sha256:[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def declaration(text):
    if not any(key in text for key in ("Promote-Image", "Tested-Config")):
        return None
    fields = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"(Promote-Image|Tested-Config): ([^\s]+)", line)
        require(match is not None and match[1] not in fields, "invalid_promotion_declaration")
        fields[match[1]] = match[2]
    require(set(fields) == {"Promote-Image", "Tested-Config"}, "incomplete_promotion_declaration")
    require(re.fullmatch(r"ghcr\.io/" + re.escape(REPOSITORY) + "@" + DIGEST,
                         fields["Promote-Image"]) is not None, "promotion_repository_or_digest")
    require(re.fullmatch(DIGEST, fields["Tested-Config"]) is not None, "tested_config_digest")
    return {"source": fields["Promote-Image"], "config": fields["Tested-Config"]}


def release_plan():
    require(os.environ["GITHUB_REPOSITORY"].lower() == REPOSITORY, "unexpected_repository")
    commit = command("git", "rev-parse", "HEAD")
    require(re.fullmatch(COMMIT, commit) is not None, "source_commit")
    require(command("git", "rev-parse", os.environ["GITHUB_SHA"] + "^{commit}") == commit,
            "checkout_changed")
    event, ref = os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"]
    plan = {"mode": "test", "commit": commit}
    if event == "workflow_dispatch":
        require(ref == "refs/heads/main", "candidate_requires_main")
        plan.update(mode="build", target=f"ghcr.io/{REPOSITORY}:candidate-{commit}")
    elif event == "push" and ref.startswith("refs/tags/"):
        tag = ref.removeprefix("refs/tags/")
        require(re.fullmatch(r"v\d+\.\d+\.\d+", tag) is not None, "fixed_release_tag")
        require(command("git", "rev-parse", ref + "^{commit}") == commit, "tag_source_changed")
        plan.update(mode="build", target=f"ghcr.io/{REPOSITORY}:{tag}")
        annotated = command("git", "cat-file", "-t", ref) == "tag"
        fields = declaration(command("git", "for-each-ref", "--format=%(contents)", ref)) if annotated else None
        if fields:
            plan.update(mode="promote", **fields)
    else:
        require(event == "pull_request" or event == "push" and ref == "refs/heads/main",
                "unsupported_image_event")
    if plan["mode"] != "test":
        subprocess.run(["git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main"],
                       check=True)
    return plan


def image_manifest(manifest):
    require(isinstance(manifest, dict) and "manifests" not in manifest, "single_platform_manifest_required")
    config = manifest.get("config", {}).get("digest", "")
    layers = manifest.get("layers")
    require(re.fullmatch(DIGEST, config) is not None and isinstance(layers, list) and bool(layers),
            "invalid_image_manifest")
    require(all(re.fullmatch(DIGEST, row.get("digest", "")) is not None for row in layers),
            "invalid_image_layers")
    return config


def registry(reference, *, missing=False):
    result = subprocess.run(["docker", "buildx", "imagetools", "inspect", "--format",
                             "{{.Manifest.Digest}}", reference], capture_output=True, text=True)
    if result.returncode:
        if missing and (re.search(r"manifest unknown", result.stderr, re.I)
                        or re.search(re.escape(reference) + r": not found(?:\s|$)", result.stderr)):
            return None
        raise RuntimeError("registry_inspect_failed: " + result.stderr.strip())
    digest = result.stdout.strip()
    require(re.fullmatch(DIGEST, digest) is not None, "registry_manifest_digest")
    manifest = json.loads(command("docker", "buildx", "imagetools", "inspect", "--raw",
                                  f"ghcr.io/{REPOSITORY}@{digest}"))
    return {"digest": digest, "config": image_manifest(manifest)}


def verify_promotion(plan):
    candidate = registry(f"ghcr.io/{REPOSITORY}:candidate-{plan['commit']}")
    require(plan["source"] == f"ghcr.io/{REPOSITORY}@{candidate['digest']}"
            and plan["config"] == candidate["config"], "tested_candidate_identity_mismatch")


def check_local(commit):
    [image] = json.loads(command("docker", "image", "inspect", LOCAL_IMAGE))
    labels = image["Config"].get("Labels") or {}
    require((image["Os"], image["Architecture"]) == ("linux", "amd64"), "image_platform")
    require(labels.get("org.opencontainers.image.revision") == commit, "image_source_revision")
    require(labels.get("org.opencontainers.image.source", "").lower()
            == f"https://github.com/{REPOSITORY}", "image_source_repository")


def local_config():
    # Docker's local Id can identify an index; the saved config is the content tested by the jobs.
    with TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temporary:
        archive = Path(temporary) / "image.tar"
        subprocess.run(["docker", "image", "save", "--output", str(archive), LOCAL_IMAGE], check=True)
        with tarfile.open(archive) as saved:
            entries = json.load(saved.extractfile("manifest.json"))
            require(len(entries) == 1, "one_tested_image_required")
            with saved.extractfile(entries[0]["Config"]) as config:
                return "sha256:" + hashlib.file_digest(config, "sha256").hexdigest()


def prepare(plan):
    if plan["mode"] == "promote":
        verify_promotion(plan)
        subprocess.run(["docker", "pull", "--platform", "linux/amd64", plan["source"]], check=True)
        subprocess.run(["docker", "tag", plan["source"], LOCAL_IMAGE], check=True)
        check_local(plan["commit"])
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write(f"mode={plan['mode']}\n")
    (Path(os.environ["RUNNER_TEMP"]) / "image-release.json").write_text(json.dumps(plan))


def publish(plan):
    require(plan["mode"] != "test", "test_event_cannot_publish")
    require(json.loads((Path(os.environ["RUNNER_TEMP"]) / "image-release.json").read_text()) == plan,
            "release_inputs_changed")
    check_local(plan["commit"])
    tested = local_config()
    if plan["mode"] == "promote":
        verify_promotion(plan)
        require(tested == plan["config"], "local_image_is_not_the_tested_candidate")
    target = registry(plan["target"], missing=True)
    if target is None:
        if plan["mode"] == "promote":
            subprocess.run(["docker", "buildx", "imagetools", "create", "--prefer-index=false",
                            "--tag", plan["target"], plan["source"]], check=True)
        else:
            subprocess.run(["docker", "tag", LOCAL_IMAGE, plan["target"]], check=True)
            subprocess.run(["docker", "push", "--platform", "linux/amd64", plan["target"]], check=True)
        target = registry(plan["target"])
    require(target["config"] == tested, "published_tag_has_different_content")
    if plan["mode"] == "promote":
        require(plan["source"] == f"ghcr.io/{REPOSITORY}@{target['digest']}",
                "promoted_manifest_changed")
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as summary:
        summary.write(f"Commit: `{plan['commit']}`\n\n"
                      f"Image: `ghcr.io/{REPOSITORY}@{target['digest']}`\n\n"
                      f"Platform: `linux/amd64`\n\nTested config: `{tested}`\n")


if __name__ == "__main__":
    require(sys.argv[1:] in (["prepare"], ["publish"]), "expected_prepare_or_publish")
    plan = release_plan()
    (prepare if sys.argv[1] == "prepare" else publish)(plan)
