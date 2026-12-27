# SPDX-License-Identifier: Apache-2.0
"""Offline update package: build, signed manifest and target-side installer.

Docker and the distribution's install.sh are stubs on PATH or inside a fake,
really signed distribution archive; signatures are real Ed25519 (OpenSSL).
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = ROOT / "scripts"
OPENSSL = shutil.which("openssl")
VERSION = "9.8.7"
TAG = f"bhf:{VERSION}"
TRIPLE = "x86_64-unknown-linux-gnu"
DIST_NAME = f"bhf-dist-v{VERSION}-{TRIPLE}"
PACK_ID = f"bhf-content-v{VERSION}"
DIST_DOMAIN = b"BHF.DIST.TARBALL.ED25519.V1\0"
GIT = ["git", "-c", "user.name=Local Test", "-c", "user.email=test@example.invalid",
       "-c", "core.hooksPath=/dev/null"]

DOCKER_STUB = r'''#!/usr/bin/env python3
import hashlib, io, json, os, sys, tarfile
from pathlib import Path

args = sys.argv[1:]
state_path = Path(os.environ["MOCK_DOCKER_STATE"])
state = json.loads(state_path.read_text()) if state_path.exists() else {}
with open(os.environ["MOCK_DOCKER_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
CONFIG = json.dumps({"config": {"Labels": {"org.opencontainers.image.revision": "x"}}}).encode()
CONFIG_DIGEST = hashlib.sha256(CONFIG).hexdigest()


def save():
    state_path.write_text(json.dumps(state))


if args[:2] == ["image", "inspect"]:
    tag = args[-1]
    if tag not in state:
        print(f"Error: No such image: {tag}", file=sys.stderr)
        sys.exit(1)
    fmt = args[args.index("--format") + 1] if "--format" in args else ""
    if fmt == "{{.Id}}":
        print(state[tag])
    elif "image.revision" in fmt:
        print(os.environ.get("MOCK_REVISION", ""))
    elif "image.version" in fmt:
        print(os.environ.get("MOCK_LABEL_VERSION", ""))
    elif "Architecture" in fmt:
        print("linux/amd64")
    else:
        print("[]")
elif args[:2] == ["image", "ls"]:
    for tag, image_id in sorted(state.items()):
        print(f"{tag} {image_id[7:19]}")
elif args[0] == "save":
    tag, out = args[1], args[args.index("-o") + 1]
    manifest = [{"Config": f"blobs/sha256/{CONFIG_DIGEST}", "RepoTags": [tag], "Layers": []}]
    index = {"schemaVersion": 2, "manifests": [{
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": "sha256:" + "ab" * 32, "size": 1,
        "annotations": {"io.containerd.image.name": "docker.io/library/" + tag}}]}
    with tarfile.open(out, "w") as archive:
        for name, data in (("manifest.json", json.dumps(manifest).encode()),
                           ("index.json", json.dumps(index).encode()),
                           (f"blobs/sha256/{CONFIG_DIGEST}", CONFIG)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
elif args[0] == "load":
    with tarfile.open(args[args.index("-i") + 1]) as archive:
        manifest = json.load(archive.extractfile("manifest.json"))
    for entry in manifest:
        for tag in entry["RepoTags"]:
            state[tag] = os.environ.get("MOCK_LOAD_ID") or "sha256:" + entry["Config"].rsplit("/", 1)[1]
            print(f"Loaded image: {tag}")
    save()
elif args[0] == "run":
    print(os.environ["MOCK_RUN_VERSION"])
else:
    print("unexpected docker call: " + " ".join(args), file=sys.stderr)
    sys.exit(97)
'''

# Stands in for the dist's install.sh: it records its arguments, keeps
# <prefix>/packs/ as the real installer does, and refuses an existing pack ID.
INSTALL_STUB = r'''#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$MOCK_INSTALL_LOG"
here="$(cd "$(dirname "$0")" && pwd)"
prefix=/opt/bhf; content=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) prefix="$2"; shift 2 ;;
    --no-content) content=0; shift ;;
    *) shift ;;
  esac
done
new="$prefix.new.$$"
mkdir -p "$new"
cp "$here/tool/bhf" "$new/bhf"
cp "$here/VERSION" "$new/VERSION"
[[ ! -d "$prefix/packs" ]] || cp -a "$prefix/packs" "$new/packs"
if [[ "$content" -eq 1 ]]; then
  pack_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pack_id"])' "$here/content/packs/current/update-pack.json")"
  if [[ -e "$new/packs/$pack_id" ]]; then
    echo "update-pack destination '$prefix/packs/$pack_id' already exists" >&2
    exit 1
  fi
  mkdir -p "$new/packs/$pack_id"
  cp -a "$here/content/packs/current/." "$new/packs/$pack_id/"
  mv "$new/packs/$pack_id/update-pack.json" "$new/packs/$pack_id/pack.json"
fi
if [[ -e "$prefix" ]]; then
  mv -T "$prefix" "$prefix.backup.test"
  printf 'Previous install moved to %s\n' "$prefix.backup.test"
fi
mv -T "$new" "$prefix"
'''


def run_ok(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, timeout=30, **kwargs)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Keys:
    """A throwaway Ed25519 key as OpenSSL (PKCS#8 v1) and bhf (v2) DER."""

    def __init__(self, root, name):
        pem = root / f"{name}.pem"
        run_ok(OPENSSL, "genpkey", "-algorithm", "Ed25519", "-out", str(pem))
        self.pem = pem
        self.v1 = root / f"{name}-v1.der"
        self.v1.write_bytes(run_ok(OPENSSL, "pkey", "-in", str(pem), "-outform", "DER").stdout)
        public = run_ok(OPENSSL, "pkey", "-in", str(pem), "-pubout", "-outform", "DER").stdout[-32:]
        seed = self.v1.read_bytes()[-32:]
        # The RFC 5958 v2 encoding `bhf pack keygen` writes: version 1 and an
        # implicit [1] public key, which OpenSSL 3.0 cannot read directly.
        self.v2 = root / f"{name}-v2.der"
        self.v2.write_bytes(bytes.fromhex("3051020101300506032b657004220420") + seed
                            + bytes.fromhex("812100") + public)
        self.public = root / f"{name}.pub"
        self.public.write_text(public.hex() + "\n")

    def sign_dist(self, archive, out):
        message = out.with_suffix(".msg")
        message.write_bytes(DIST_DOMAIN + hashlib.sha256(archive.read_bytes()).digest())
        run_ok(OPENSSL, "pkeyutl", "-sign", "-inkey", str(self.pem), "-rawin",
               "-in", str(message), "-out", str(out))
        message.unlink()


class OfflineUpdateFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if OPENSSL is None:
            raise RuntimeError("OpenSSL is required; signature tests must not silently skip")
        cls.shared = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.shared.cleanup)
        cls.root = Path(cls.shared.name)
        cls.keys = Keys(cls.root, "publisher")
        cls.other_keys = Keys(cls.root, "other")
        cls.repo = cls.root / "repo"
        (cls.repo / "scripts").mkdir(parents=True)
        for name in ("package-offline-update.sh", "install-offline-update.sh", "verify-offline-dist.sh"):
            shutil.copy(SCRIPTS / name, cls.repo / "scripts" / name)
        for name in ("package-offline-dist.sh", "build-container-release.sh"):
            (cls.repo / "scripts" / name).write_text("#!/bin/sh\necho stub must not run >&2\nexit 99\n")
        (cls.repo / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{VERSION}"\n')
        run_ok("git", "init", "-q", str(cls.repo))
        run_ok("git", "add", ".", cwd=cls.repo)
        run_ok(*GIT, "commit", "-qm", "fixture", cwd=cls.repo)
        cls.commit = run_ok("git", "rev-parse", "HEAD", cwd=cls.repo).stdout.decode().strip()
        cls.version_output = f"bhf v{VERSION}\ncommit: {cls.commit}"
        cls.bin = cls.root / "bin"
        cls.bin.mkdir()
        (cls.bin / "docker").write_text(DOCKER_STUB)
        (cls.bin / "docker").chmod(0o755)
        cls.dist_dir = cls.make_dist(cls.root / "dist-good", commit=cls.commit)
        cls.package = cls.root / "package-out" / f"bhf-offline-update-{VERSION}"
        result = cls.run_packager_cls(cls.root / "package-out", cls.dist_dir, cls.keys.v2, cls.keys.public)
        if result.returncode != 0:
            raise AssertionError(result.stdout + result.stderr)

    @classmethod
    def make_dist(cls, out, commit, version_line=None, items=None):
        stage = out / "stage" / DIST_NAME
        (stage / "tool").mkdir(parents=True)
        (stage / "content/packs/current/rules").mkdir(parents=True)
        version_line = version_line or f"bhf v{VERSION}"
        (stage / "tool/bhf").write_text(f"#!/bin/sh\nprintf '%s\\n' '{version_line}' 'commit: {commit}'\n")
        (stage / "tool/bhf").chmod(0o755)
        (stage / "VERSION").write_text(f"name={DIST_NAME}\nversion=v{VERSION}\ncommit={commit}\n")
        (stage / "install.sh").write_text(INSTALL_STUB)
        (stage / "install.sh").chmod(0o755)
        rules = stage / "content/packs/current/rules/static.json"
        rules.write_text(items or '{"rules": []}\n')
        pack = {"schema_version": "bhf.update_pack.v1", "pack_id": PACK_ID, "version": f"v{VERSION}",
                "items": [{"kind": "rules", "path": "rules/static.json", "sha256": sha256(rules)}]}
        (stage / "content/packs/current/update-pack.json").write_text(json.dumps(pack))
        archive = out / f"{DIST_NAME}.tar.gz"
        with tarfile.open(archive, "w:gz") as handle:
            handle.add(stage, arcname=DIST_NAME)
        shutil.rmtree(out / "stage")
        cls.keys.sign_dist(archive, Path(f"{archive}.sig"))
        Path(f"{archive}.sha256").write_text(f"{sha256(archive)}  {archive.name}\n")
        Path(f"{archive}.sig.sha256").write_text(f"{sha256(f'{archive}.sig')}  {archive.name}.sig\n")
        return out

    @classmethod
    def env_for(cls, root, **extra):
        state = root / "docker-state.json"
        if not state.exists():
            state.write_text(json.dumps({TAG: "sha256:" + "cd" * 32}))
        env = dict(os.environ, PATH=f"{cls.bin}:{os.environ['PATH']}", TMPDIR=str(root),
                   MOCK_DOCKER_STATE=str(state), MOCK_DOCKER_LOG=str(root / "docker.log"),
                   MOCK_INSTALL_LOG=str(root / "install.log"), MOCK_REVISION=cls.commit,
                   MOCK_LABEL_VERSION=VERSION, MOCK_RUN_VERSION=cls.version_output)
        env.update(extra)
        return env

    @classmethod
    def run_packager_cls(cls, out, dist_dir, key, public, *extra, env_root=None, **env):
        env_root = env_root or out.parent
        return subprocess.run(
            ["bash", str(cls.repo / "scripts/package-offline-update.sh"), "--signing-key", str(key),
             "--key-id", "test-v1", "--trusted-public-key", str(public), "--out", str(out),
             "--dist-dir", str(dist_dir), "--reuse-image", *extra],
            cwd=cls.repo, env=cls.env_for(env_root, **env), capture_output=True, text=True, timeout=60)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def docker_calls(self):
        log = self.work / "docker.log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def verify_manifest(self, package, public):
        return subprocess.run(["bash", str(SCRIPTS / "verify-offline-dist.sh"), "--manifest",
                               str(package / "manifest.json"), "--signature", str(package / "manifest.json.sig"),
                               "--trusted-public-key", str(public)], capture_output=True, text=True, timeout=20)


class PackagerTests(OfflineUpdateFixture):
    def packager(self, *extra, dist_dir=None, key=None, public=None, **env):
        return self.run_packager_cls(self.work / "out", dist_dir or self.dist_dir, key or self.keys.v2,
                                     public or self.keys.public, *extra, env_root=self.work, **env)

    def test_package_layout_and_manifest(self):
        names = sorted(path.name for path in self.package.iterdir())
        self.assertEqual(names, sorted([
            f"{DIST_NAME}.tar.gz", f"{DIST_NAME}.tar.gz.sha256", f"{DIST_NAME}.tar.gz.sig",
            f"{DIST_NAME}.tar.gz.sig.sha256", f"bhf-image-{VERSION}.tar", "install-offline-update.sh",
            "verify-offline-dist.sh", "manifest.json", "manifest.json.sig", "SHA256SUMS"]))
        manifest = json.loads((self.package / "manifest.json").read_text())
        self.assertEqual(manifest["version"], VERSION)
        self.assertEqual(manifest["commit"], self.commit)
        self.assertEqual(manifest["image_tag"], TAG)
        self.assertEqual(manifest["image_id"], "sha256:" + "cd" * 32)
        self.assertEqual(manifest["image_archive_sha256"], sha256(self.package / f"bhf-image-{VERSION}.tar"))
        self.assertEqual(manifest["dist_archive_sha256"], sha256(self.package / f"{DIST_NAME}.tar.gz"))
        self.assertEqual(manifest["bhf_version_output"], self.version_output)
        self.assertEqual(manifest["content_pack_id"], PACK_ID)
        self.assertRegex(manifest["created_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIn(manifest["image_config_digest"], manifest["image_accepted_ids"])
        self.assertEqual(manifest["files"]["install-offline-update.sh"], sha256(SCRIPTS / "install-offline-update.sh"))
        self.assertNotIn("manifest.json", manifest["files"])
        tarball = self.package.parent / f"bhf-offline-update-{VERSION}.tar"
        self.assertTrue(tarball.is_file())
        self.assertEqual((self.package.parent / f"{tarball.name}.sha256").read_text().split()[0], sha256(tarball))

    def test_sha256sums_cover_every_file(self):
        listed = [line.split("  ", 1)[1] for line in (self.package / "SHA256SUMS").read_text().splitlines()]
        self.assertEqual(sorted(listed), sorted(p.name for p in self.package.iterdir() if p.name != "SHA256SUMS"))
        result = subprocess.run(["sha256sum", "--check", "--strict", "SHA256SUMS"], cwd=self.package,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_manifest_signature_verifies_and_is_domain_separated(self):
        result = self.verify_manifest(self.package, self.keys.public)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Verified update manifest signature", result.stdout)
        self.assertNotEqual(self.verify_manifest(self.package, self.other_keys.public).returncode, 0)
        # A manifest signature is not a distribution-archive signature.
        as_archive = subprocess.run(["bash", str(SCRIPTS / "verify-offline-dist.sh"), "--archive",
                                     str(self.package / "manifest.json"), "--signature",
                                     str(self.package / "manifest.json.sig"), "--trusted-public-key",
                                     str(self.keys.public)], capture_output=True, text=True)
        self.assertNotEqual(as_archive.returncode, 0)
        both = subprocess.run(["bash", str(SCRIPTS / "verify-offline-dist.sh"), "--archive", "a", "--manifest", "b",
                               "--signature", "c", "--trusted-public-key", "d"], capture_output=True, text=True)
        self.assertIn("mutually exclusive", both.stderr)

    def test_openssl_v1_key_also_signs(self):
        result = self.packager("--no-tar", key=self.keys.v1)
        self.assertEqual(result.returncode, 0, result.stderr)
        package = self.work / "out" / f"bhf-offline-update-{VERSION}"
        self.assertEqual(self.verify_manifest(package, self.keys.public).returncode, 0)
        self.assertFalse((self.work / "out" / f"bhf-offline-update-{VERSION}.tar").exists())

    def test_key_that_does_not_match_the_public_key_is_refused(self):
        result = self.packager(key=self.other_keys.v2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match --trusted-public-key", result.stderr)
        self.assertFalse((self.work / "out" / f"bhf-offline-update-{VERSION}").exists())

    def test_required_arguments_and_unknown_options(self):
        script = str(self.repo / "scripts/package-offline-update.sh")
        missing = subprocess.run(["bash", script, "--key-id", "k"], capture_output=True, text=True)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("are required", missing.stderr)
        unknown = subprocess.run(["bash", script, "--bogus"], capture_output=True, text=True)
        self.assertEqual(unknown.returncode, 2)
        self.assertIn("unknown option", unknown.stderr)

    def test_dirty_checkout_is_refused(self):
        dirty = self.repo / "untracked.txt"
        dirty.write_text("x")
        self.addCleanup(dirty.unlink)
        result = self.packager()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clean source checkout", result.stderr)

    def test_reused_image_must_come_from_head(self):
        result = self.packager(MOCK_REVISION="0" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not HEAD", result.stderr)
        self.assertFalse(any(call[0] == "save" for call in self.docker_calls()))

    def test_dist_from_another_commit_is_refused(self):
        dist = self.make_dist(self.work / "dist", commit="1" * 40)
        result = self.packager(dist_dir=dist)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not HEAD", result.stderr)

    def test_dev_versioned_dist_is_refused(self):
        dist = self.make_dist(self.work / "dist", commit=self.commit, version_line=f"bhf v{VERSION}-dev+abc")
        result = self.packager(dist_dir=dist)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("BHF_RELEASE_VERSION=1", result.stderr)

    def test_image_and_native_versions_must_agree(self):
        result = self.packager(MOCK_RUN_VERSION=f"bhf v{VERSION}\ncommit: {'2' * 40}")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("image and native bhf --version differ", result.stderr)

    def test_source_root_packages_a_release_checkout_with_newer_tooling(self):
        tool = self.work / "tool"
        subprocess.run(["git", "clone", "-q", str(self.repo), str(tool)], check=True, timeout=30)
        subprocess.run(["git", "-C", str(tool), "-c", "user.name=t", "-c", "user.email=t@t",
                        "commit", "-q", "--allow-empty", "-m", "newer tooling"], check=True, timeout=30)
        base = ["bash", str(tool / "scripts/package-offline-update.sh"), "--signing-key", str(self.keys.v2),
                "--key-id", "test-v1", "--trusted-public-key", str(self.keys.public),
                "--dist-dir", str(self.dist_dir), "--reuse-image"]
        env = self.env_for(self.work)
        # Without --source-root the tooling checkout's own HEAD is packaged: it does not match.
        mismatch = subprocess.run([*base, "--out", str(self.work / "out1")], cwd=tool, env=env,
                                  capture_output=True, text=True, timeout=60)
        self.assertNotEqual(mismatch.returncode, 0)
        result = subprocess.run([*base, "--out", str(self.work / "out2"), "--source-root", str(self.repo)],
                                cwd=tool, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"commit:  {self.commit}", result.stdout)
        manifest = json.loads((self.work / "out2" / f"bhf-offline-update-{VERSION}" / "manifest.json").read_text())
        self.assertEqual(manifest["commit"], self.commit)

    def test_source_root_requires_an_existing_dist_and_image(self):
        result = subprocess.run(
            ["bash", str(self.repo / "scripts/package-offline-update.sh"), "--signing-key", str(self.keys.v2),
             "--key-id", "test-v1", "--trusted-public-key", str(self.keys.public), "--out",
             str(self.work / "out"), "--source-root", str(self.repo)],
            cwd=self.repo, env=self.env_for(self.work), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--source-root needs --dist-dir and --reuse-image", result.stderr)

    def test_dry_run_builds_with_release_version_stamp_and_writes_nothing(self):
        result = subprocess.run(
            ["bash", str(self.repo / "scripts/package-offline-update.sh"), "--signing-key", str(self.keys.v2),
             "--key-id", "test-v1", "--trusted-public-key", str(self.keys.public), "--out",
             str(self.work / "out"), "--dry-run"],
            cwd=self.repo, env=self.env_for(self.work), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("build-container-release.sh bhf:9.8.7", result.stdout)
        self.assertIn(f"BHF_RELEASE_VERSION=1 BHF_VCS_REF={self.commit}", result.stdout)
        self.assertIn("package-offline-dist.sh --out", result.stdout)
        self.assertIn(f"--version v{VERSION}", result.stdout)
        self.assertFalse((self.work / "out").exists())
        self.assertEqual(self.docker_calls(), [])


class InstallerTests(OfflineUpdateFixture):
    def setUp(self):
        super().setUp()
        self.pkg = self.work / "pkg"
        shutil.copytree(self.package, self.pkg)
        self.prefix = self.work / "opt-bhf"
        self.policy = self.work / "operator-policy.json"
        self.policy.write_text("{}\n")
        self.hook_log = self.work / "hook.log"
        self.hook = self.work / "activate"
        self.hook.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >>{self.hook_log}\nexit "${{HOOK_EXIT:-0}}"\n')
        self.hook.chmod(0o755)

    def install(self, *extra, hook=True, **env):
        args = ["bash", str(self.pkg / "install-offline-update.sh"), "--trusted-public-key", str(self.keys.public),
                "--trust-policy", str(self.policy), "--prefix", str(self.prefix)]
        args += ["--activate-hook", str(self.hook)] if hook else ["--no-activate-hook"]
        return subprocess.run([*args, *extra], env=self.env_for(self.work, **env), capture_output=True,
                              text=True, timeout=60)

    def install_calls(self):
        log = self.work / "install.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_fresh_install_runs_every_step_and_the_hook(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        [call] = self.install_calls()
        self.assertEqual(call.split(), ["--non-interactive", "--prefix", str(self.prefix), "--languages", "all",
                                        "--targets", "native", "--fuzzers", "builtin", "--extras", "archives",
                                        "--no-system-packages", "--no-rustup", "--trust-policy", str(self.policy)])
        self.assertTrue((self.prefix / "packs" / PACK_ID / "pack.json").is_file())
        calls = self.docker_calls()
        self.assertIn(["load", "-i", str(self.pkg / f"bhf-image-{VERSION}.tar")], calls)
        self.assertIn(["run", "--rm", "--network", "none", TAG, "bhf", "--version"], calls)
        self.assertFalse(any(call[0] == "tag" for call in calls))
        self.assertEqual(self.hook_log.read_text(), f"{TAG}\n")
        for step in ("Check SHA256SUMS", "Verify manifest signature", "Install native distribution",
                     "Load container image", "Activate image"):
            self.assertRegex(result.stdout, rf"\n\s+\d+s  {step}\n")
        self.assertRegex(result.stdout, r"\n\s+\d+s  total\n")

    def test_without_a_hook_the_consumer_is_told_to_activate(self):
        result = self.install(hook=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"The image is loaded as {TAG}; the consumer must switch to it.", result.stdout)
        self.assertFalse(self.hook_log.exists())

    def install_with_default_hooks(self, *extra, current=False, former=False):
        """Install without a hook option, with the script's default paths moved into the work dir."""
        script = self.pkg / "install-offline-update.sh"
        source = script.read_text()
        logs = {}
        for name, present in (("DEFAULT_ACTIVATE_HOOK", current), ("FORMER_ACTIVATE_HOOK", former)):
            path, log = self.work / name, self.work / f"{name}.log"
            source, count = re.subn(rf'^{name}="/usr/local/sbin/[a-z-]+"$', f'{name}="{path}"', source, flags=re.M)
            self.assertEqual(count, 1, name)
            if present:
                path.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >>{log}\n')
                path.chmod(0o755)
            logs[name] = log
        moved = self.work / "install-with-moved-hooks.sh"
        moved.write_text(source)
        result = subprocess.run(
            ["bash", str(moved), "--package-dir", str(self.pkg), "--trusted-public-key", str(self.keys.public),
             "--trust-policy", str(self.policy), "--prefix", str(self.prefix), *extra],
            env=self.env_for(self.work), capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        ran = {name for name, log in logs.items() if log.exists()}
        for name in ran:
            self.assertEqual(logs[name].read_text(), f"{TAG}\n")
        return ran, result

    def test_the_default_hook_runs_without_an_option(self):
        ran, result = self.install_with_default_hooks(current=True)
        self.assertEqual(ran, {"DEFAULT_ACTIVATE_HOOK"})
        self.assertNotIn("former default", result.stderr)

    def test_the_former_default_hook_still_runs_and_names_its_successor(self):
        ran, result = self.install_with_default_hooks(former=True)
        self.assertEqual(ran, {"FORMER_ACTIVATE_HOOK"})
        [notice] = [line for line in result.stderr.splitlines() if "former default" in line]
        self.assertIn(str(self.work / "FORMER_ACTIVATE_HOOK"), notice)
        self.assertIn(str(self.work / "DEFAULT_ACTIVATE_HOOK"), notice)

    def test_the_default_hook_wins_over_the_former_one(self):
        ran, result = self.install_with_default_hooks(current=True, former=True)
        self.assertEqual(ran, {"DEFAULT_ACTIVATE_HOOK"})
        self.assertNotIn("former default", result.stderr)

    def test_the_former_default_hook_obeys_the_hook_options(self):
        ran, result = self.install_with_default_hooks("--activate-hook", str(self.hook), former=True)
        self.assertEqual(ran, set())
        self.assertEqual(self.hook_log.read_text(), f"{TAG}\n")
        self.assertNotIn("former default", result.stderr)
        for option in ("--no-activate-hook", "--dry-run", "--no-image"):
            with self.subTest(option=option):
                prefix = str(self.work / f"opt{option}")
                ran, _ = self.install_with_default_hooks(option, "--prefix", prefix, former=True)
                self.assertEqual(ran, set())

    def test_no_default_hook_at_all_is_not_an_error(self):
        ran, result = self.install_with_default_hooks()
        self.assertEqual(ran, set())
        self.assertIn("No activation hook.", result.stdout)

    def test_same_version_with_identical_pack_skips_content(self):
        self.assertEqual(self.install().returncode, 0)
        (self.work / "install.log").unlink()
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        [call] = self.install_calls()
        self.assertIn("--no-content", call.split())
        self.assertNotIn("--trust-policy", call.split())
        self.assertIn("already installed with identical items", result.stdout)

    def test_same_version_with_changed_pack_fails_before_installing(self):
        self.assertEqual(self.install().returncode, 0)
        (self.work / "install.log").unlink()
        (self.prefix / "packs" / PACK_ID / "rules/static.json").write_text('{"rules": ["edited"]}\n')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"installed pack {PACK_ID} file rules/static.json has changed", result.stderr)
        self.assertEqual(self.install_calls(), [])

    def test_hook_failure_stops_and_prints_rollback(self):
        self.assertEqual(self.install().returncode, 0)
        result = self.install(HOOK_EXIT="3")
        self.assertEqual(result.returncode, 1)
        self.assertIn("activation hook", result.stderr)
        self.assertIn("failed with exit 3", result.stderr)
        self.assertIn("Rollback:", result.stderr)
        self.assertIn(f"{self.prefix}.backup.test", result.stderr)
        self.assertIn(f"{TAG} pointed at sha256:", result.stderr)

    def test_dry_run_verifies_but_changes_nothing(self):
        result = self.install("--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Dry run complete", result.stdout)
        self.assertIn(f"+ {self.hook} {TAG}\n", result.stdout)
        self.assertIn("+ bash " + str(self.work), result.stdout)
        self.assertEqual(self.install_calls(), [])
        self.assertFalse(self.prefix.exists())
        self.assertFalse(self.hook_log.exists())
        self.assertFalse(any(call[0] in ("load", "run") for call in self.docker_calls()))

    def test_checksum_mismatch_stops_before_anything_runs(self):
        with open(self.pkg / f"bhf-image-{VERSION}.tar", "ab") as handle:
            handle.write(b"x")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA256SUMS check failed", result.stderr)
        self.assertEqual(self.install_calls(), [])
        self.assertEqual(self.docker_calls(), [])

    def test_file_not_matching_signed_manifest_is_refused(self):
        image = self.pkg / f"bhf-image-{VERSION}.tar"
        with open(image, "ab") as handle:
            handle.write(b"x")
        sums = (self.pkg / "SHA256SUMS").read_text().splitlines()
        sums = [f"{sha256(image)}  {image.name}" if line.endswith(image.name) else line for line in sums]
        (self.pkg / "SHA256SUMS").write_text("\n".join(sums) + "\n")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match the signed", result.stderr)
        self.assertEqual(self.install_calls(), [])

    def test_untrusted_publisher_key_is_refused(self):
        result = subprocess.run(
            ["bash", str(self.pkg / "install-offline-update.sh"), "--trusted-public-key", str(self.other_keys.public),
             "--trust-policy", str(self.policy), "--prefix", str(self.prefix), "--no-activate-hook"],
            env=self.env_for(self.work), capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("manifest signature verification failed", result.stderr)
        self.assertEqual(self.install_calls(), [])

    def test_loaded_image_must_be_the_manifest_image(self):
        result = self.install(MOCK_LOAD_ID="sha256:" + "ee" * 32)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not the image in the signed manifest", result.stderr)
        self.assertFalse(self.hook_log.exists())

    def test_image_version_must_match_manifest(self):
        result = self.install(MOCK_RUN_VERSION=f"bhf v{VERSION}-dev+abc\ncommit: {self.commit}")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("image bhf --version reports", result.stderr)
        self.assertFalse(self.hook_log.exists())

    def test_no_image_skips_docker_and_hook(self):
        result = self.install("--no-image")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.docker_calls(), [])
        self.assertFalse(self.hook_log.exists())
        self.assertEqual(len(self.install_calls()), 1)

    def test_no_native_skips_install_sh(self):
        result = self.install("--no-native")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.install_calls(), [])
        self.assertEqual(self.hook_log.read_text(), f"{TAG}\n")

    def test_argument_errors(self):
        script = str(self.pkg / "install-offline-update.sh")
        cases = {
            ("--no-native", "--no-image"): "leave nothing to install",
            ("--bogus",): "unknown option",
            ("--activate-hook", str(self.work / "missing-hook")): "not an executable file",
            ("--activate-hook", str(self.hook), "--no-activate-hook"): "mutually exclusive",
            ("--prefix", "relative/path"): "absolute path",
        }
        for args, message in cases.items():
            with self.subTest(args=args):
                result = subprocess.run(["bash", script, "--trusted-public-key", str(self.keys.public), *args],
                                        env=self.env_for(self.work), capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
