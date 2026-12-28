#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Apply a BHF offline update package (scripts/package-offline-update.sh) on an
# air-gapped host: verify it, install the native distribution, load the
# container image and hand the image tag to the consumer's activation hook.

set -euo pipefail

PACKAGE_DIR=""
TRUSTED_PUBLIC_KEY="/etc/bhf/trust/publisher.pub"
TRUST_POLICY="/etc/bhf/trust/operator-policy.json"
PREFIX="/opt/bhf"
DEFAULT_ACTIVATE_HOOK="/usr/local/sbin/bhf-activate"
# The default up to 0.7.0. Used when nothing is at the new path; to be dropped in
# a later release.
FORMER_ACTIVATE_HOOK="/usr/local/sbin/vams-bhf-activate"
ACTIVATE_HOOK=""
ACTIVATE_HOOK_SET=0
NO_ACTIVATE_HOOK=0
VERIFIER=""
NO_NATIVE=0
NO_IMAGE=0
DRY_RUN=0

usage() {
  cat <<EOF
Usage: install-offline-update.sh [options]

Run as root from an extracted bhf-offline-update-<version> directory.

Options:
  --package-dir DIR          Package directory (default: this script's directory)
  --trusted-public-key FILE  Publisher public key, 64 hex characters
                             (default: /etc/bhf/trust/publisher.pub)
  --trust-policy FILE        Operator content-pack policy
                             (default: /etc/bhf/trust/operator-policy.json)
  --prefix DIR               Native install prefix (default: /opt/bhf)
  --no-native                Do not install the native distribution
  --no-image                 Do not load the container image
  --activate-hook PATH       Run PATH <image-tag> after the image checks pass
                             (default: $DEFAULT_ACTIVATE_HOOK if executable)
  --no-activate-hook         Do not run an activation hook
  --verifier FILE            verify-offline-dist.sh to use (default: the
                             package's copy, which the signed manifest covers)
  --dry-run                  Verify the package and print the install steps only
  -h, --help                 Show this help

The hook contract: the hook receives the loaded image tag (bhf:<version>) as
its only argument and exits 0 once the consumer uses that image. This script
does not tag or retag images itself.
EOF
}

die() {
  printf 'install-offline-update.sh: %s\n' "$*" >&2
  print_rollback >&2
  exit 1
}

usage_error() {
  printf 'install-offline-update.sh: %s\n' "$*" >&2
  usage >&2
  exit 2
}

say() {
  printf '%s\n' "$*"
}

quote_cmd() {
  local first=1 arg
  for arg in "$@"; do
    [[ "$first" -eq 1 ]] || printf ' '
    printf '%q' "$arg"
    first=0
  done
  printf '\n'
}

STARTED=$SECONDS
STEP_NAME=""
STEP_STARTED=0
TIMINGS=()

step() {
  STEP_NAME="$1"
  STEP_STARTED=$SECONDS
  say ""
  say "== $STEP_NAME"
}

step_done() {
  local elapsed=$((SECONDS - STEP_STARTED))
  TIMINGS+=("$(printf '%5ss  %s' "$elapsed" "$STEP_NAME")")
  say "-- $STEP_NAME: ${elapsed}s"
}

NATIVE_INSTALLED=0
NATIVE_BACKUP=""
PREVIOUS_NATIVE_VERSION=""
IMAGE_LOADED=0
PREVIOUS_TAG_ID=""
PREVIOUS_IMAGES=""

print_rollback() {
  if [[ "$NATIVE_INSTALLED" -eq 0 && "$IMAGE_LOADED" -eq 0 ]]; then
    return 0
  fi
  printf '\nRollback:\n'
  if [[ "$NATIVE_INSTALLED" -eq 1 ]]; then
    if [[ -n "$NATIVE_BACKUP" ]]; then
      printf '  native: previous install (%s) is at %s\n' "${PREVIOUS_NATIVE_VERSION:-unknown version}" "$NATIVE_BACKUP"
      printf '          mv -T %q %q && mv -T %q %q\n' "$PREFIX" "$PREFIX.failed" "$NATIVE_BACKUP" "$PREFIX"
    else
      printf '  native: there was no previous install at %s; remove it with rm -rf %q\n' "$PREFIX" "$PREFIX"
    fi
  fi
  if [[ "$IMAGE_LOADED" -eq 1 ]]; then
    if [[ -n "$PREVIOUS_TAG_ID" ]]; then
      printf '  image:  %s pointed at %s before this update\n' "$IMAGE_TAG" "$PREVIOUS_TAG_ID"
    fi
    if [[ -n "$PREVIOUS_IMAGES" ]]; then
      printf '  image:  bhf images present before this update:\n'
      printf '%s\n' "$PREVIOUS_IMAGES" | sed 's/^/            /'
      printf '          the consumer keeps its current image; to switch back run the hook with a previous tag\n'
    else
      printf '  image:  no bhf image was present before this update\n'
    fi
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --package-dir) [[ $# -ge 2 ]] || usage_error "--package-dir requires a directory"; PACKAGE_DIR="$2"; shift 2 ;;
    --trusted-public-key) [[ $# -ge 2 ]] || usage_error "--trusted-public-key requires a file"; TRUSTED_PUBLIC_KEY="$2"; shift 2 ;;
    --trust-policy) [[ $# -ge 2 ]] || usage_error "--trust-policy requires a file"; TRUST_POLICY="$2"; shift 2 ;;
    --prefix) [[ $# -ge 2 ]] || usage_error "--prefix requires a directory"; PREFIX="$2"; shift 2 ;;
    --no-native) NO_NATIVE=1; shift ;;
    --no-image) NO_IMAGE=1; shift ;;
    --activate-hook) [[ $# -ge 2 ]] || usage_error "--activate-hook requires a path"; ACTIVATE_HOOK="$2"; ACTIVATE_HOOK_SET=1; shift 2 ;;
    --no-activate-hook) NO_ACTIVATE_HOOK=1; shift ;;
    --verifier) [[ $# -ge 2 ]] || usage_error "--verifier requires a file"; VERIFIER="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage_error "unknown option '$1'" ;;
  esac
done

[[ "$NO_NATIVE" -eq 0 || "$NO_IMAGE" -eq 0 ]] || usage_error "--no-native and --no-image together leave nothing to install"
[[ "$ACTIVATE_HOOK_SET" -eq 0 || "$NO_ACTIVATE_HOOK" -eq 0 ]] || usage_error "--activate-hook and --no-activate-hook are mutually exclusive"
if [[ "$NO_ACTIVATE_HOOK" -eq 1 ]]; then
  ACTIVATE_HOOK=""
elif [[ "$ACTIVATE_HOOK_SET" -eq 1 ]]; then
  [[ -f "$ACTIVATE_HOOK" && -x "$ACTIVATE_HOOK" ]] || usage_error "--activate-hook is not an executable file: $ACTIVATE_HOOK"
elif [[ -f "$DEFAULT_ACTIVATE_HOOK" && -x "$DEFAULT_ACTIVATE_HOOK" ]]; then
  ACTIVATE_HOOK="$DEFAULT_ACTIVATE_HOOK"
elif [[ -f "$FORMER_ACTIVATE_HOOK" && -x "$FORMER_ACTIVATE_HOOK" ]]; then
  ACTIVATE_HOOK="$FORMER_ACTIVATE_HOOK"
fi

PACKAGE_DIR="$(cd "${PACKAGE_DIR:-$(dirname "${BASH_SOURCE[0]}")}" && pwd -P)"
VERIFIER="${VERIFIER:-$PACKAGE_DIR/verify-offline-dist.sh}"
[[ -f "$TRUSTED_PUBLIC_KEY" ]] || usage_error "trusted public key not found: $TRUSTED_PUBLIC_KEY (pass --trusted-public-key)"
[[ -f "$VERIFIER" ]] || usage_error "verifier not found: $VERIFIER"
while [[ "$PREFIX" == */ && "$PREFIX" != "/" ]]; do
  PREFIX="${PREFIX%/}"
done
[[ "$PREFIX" == /* && "$PREFIX" != "/" ]] || usage_error "--prefix must be an absolute path other than /"
required=(python3 sha256sum openssl tar)
[[ "$NO_IMAGE" -eq 1 ]] || required+=(docker)
for tool in "${required[@]}"; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done

WORK="$(mktemp -d "${TMPDIR:-/var/tmp}/bhf-offline-update.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT
chmod 700 "$WORK"

say "BHF offline update"
say "  package: $PACKAGE_DIR"
say "  prefix:  $PREFIX"
[[ "$DRY_RUN" -eq 0 ]] || say "  mode:    dry run (verification only; nothing is installed)"

# --- verification ------------------------------------------------------------
step "Check SHA256SUMS"
[[ -f "$PACKAGE_DIR/SHA256SUMS" ]] || die "package has no SHA256SUMS"
(cd "$PACKAGE_DIR" && sha256sum --check --strict SHA256SUMS) || die "SHA256SUMS check failed"
step_done

step "Verify manifest signature"
for name in manifest.json manifest.json.sig; do
  [[ -f "$PACKAGE_DIR/$name" && ! -L "$PACKAGE_DIR/$name" ]] || die "package has no $name"
done
bash "$VERIFIER" --manifest "$PACKAGE_DIR/manifest.json" --signature "$PACKAGE_DIR/manifest.json.sig" \
  --trusted-public-key "$TRUSTED_PUBLIC_KEY" || die "manifest signature verification failed"
mkdir "$WORK/manifest"
# Every listed file must match the signed hash; values are written one per
# file so multi-line values (bhf --version) survive intact.
python3 - "$PACKAGE_DIR" "$WORK/manifest" <<'PY' || die "package contents do not match the signed manifest"
import hashlib
import json
import os
import re
import sys

package, out = sys.argv[1:]
with open(os.path.join(package, "manifest.json"), encoding="utf-8") as handle:
    manifest = json.load(handle)


def fail(message):
    print(f"manifest: {message}", file=sys.stderr)
    sys.exit(1)


if manifest.get("schema_version") != "bhf.offline_update.v1":
    fail(f"unsupported schema_version {manifest.get('schema_version')!r}")
version = manifest.get("version", "")
if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", version):
    fail("invalid version")
if not re.fullmatch(r"[0-9a-f]{40}", manifest.get("commit", "")):
    fail("invalid commit")
if manifest.get("image_tag") != f"bhf:{version}":
    fail("image_tag does not match version")
files = manifest.get("files")
if not isinstance(files, dict) or not files:
    fail("no files list")
for name, expected in files.items():
    if not re.fullmatch(r"[A-Za-z0-9._+-]+", name) or name in ("manifest.json", "manifest.json.sig", "SHA256SUMS"):
        fail(f"invalid file name {name!r}")
    path = os.path.join(package, name)
    if os.path.islink(path) or not os.path.isfile(path):
        fail(f"missing file {name}")
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != expected:
        fail(f"{name}: sha256 {digest.hexdigest()} does not match the signed {expected}")
for key in ("image_archive", "dist_archive", "dist_signature"):
    if manifest.get(key) not in files:
        fail(f"{key} is not a listed file")
if files[manifest["image_archive"]] != manifest.get("image_archive_sha256"):
    fail("image_archive_sha256 does not match the files list")
if files[manifest["dist_archive"]] != manifest.get("dist_archive_sha256"):
    fail("dist_archive_sha256 does not match the files list")
if not manifest["dist_archive"].endswith(".tar.gz"):
    fail("dist_archive is not a .tar.gz")
ids = manifest.get("image_accepted_ids") or []
if not ids or not all(re.fullmatch(r"sha256:[0-9a-f]{64}", value) for value in ids):
    fail("invalid image_accepted_ids")
values = {
    "version": version,
    "commit": manifest["commit"],
    "image_tag": manifest["image_tag"],
    "image_archive": manifest["image_archive"],
    "image_accepted_ids": "\n".join(ids),
    "dist_archive": manifest["dist_archive"],
    "dist_signature": manifest["dist_signature"],
    "content_pack_id": manifest.get("content_pack_id", ""),
    "bhf_version_output": manifest.get("bhf_version_output", ""),
}
if not values["bhf_version_output"]:
    fail("no bhf_version_output")
for key, value in values.items():
    with open(os.path.join(out, key), "w", encoding="utf-8") as handle:
        handle.write(value)
print(f"Manifest files match: {len(files)} files")
PY
m() { cat -- "$WORK/manifest/$1"; }
VERSION="$(m version)"
COMMIT="$(m commit)"
IMAGE_TAG="$(m image_tag)"
IMAGE_ARCHIVE="$PACKAGE_DIR/$(m image_archive)"
DIST_ARCHIVE="$PACKAGE_DIR/$(m dist_archive)"
DIST_SIGNATURE="$PACKAGE_DIR/$(m dist_signature)"
EXPECTED_VERSION_OUTPUT="$(m bhf_version_output)"
say "Update: bhf $VERSION (commit $COMMIT), image $IMAGE_TAG"
step_done

# --- native distribution -----------------------------------------------------
if [[ "$NO_NATIVE" -eq 0 ]]; then
  step "Verify native distribution signature"
  bash "$VERIFIER" --archive "$DIST_ARCHIVE" --signature "$DIST_SIGNATURE" \
    --trusted-public-key "$TRUSTED_PUBLIC_KEY" || die "native distribution signature verification failed"
  step_done

  step "Install native distribution"
  DIST_NAME="$(basename -- "$DIST_ARCHIVE" .tar.gz)"
  mkdir "$WORK/dist"
  tar -xzf "$DIST_ARCHIVE" -C "$WORK/dist" || die "could not extract $DIST_ARCHIVE"
  DIST_ROOT="$WORK/dist/$DIST_NAME"
  [[ -f "$DIST_ROOT/install.sh" && -f "$DIST_ROOT/content/packs/current/update-pack.json" ]] \
    || die "$DIST_NAME lacks install.sh or its content pack"
  # install.sh keeps <prefix>/packs/ and refuses to install a content pack
  # whose ID is already there. Skip content only when that installed pack is
  # byte-for-byte the one this package carries.
  CONTENT_DECISION="$(python3 - "$DIST_ROOT/content/packs/current/update-pack.json" "$PREFIX/packs" "$(m content_pack_id)" <<'PY'
import hashlib
import json
import os
import sys

new_manifest, packs, expected_id = sys.argv[1:]
with open(new_manifest, encoding="utf-8") as handle:
    new = json.load(handle)
pack_id = new.get("pack_id", "")
if not pack_id or "/" in pack_id or pack_id in (".", ".."):
    print(f"conflict invalid pack id {pack_id!r}")
    sys.exit(0)
if expected_id and pack_id != expected_id:
    print(f"conflict pack id {pack_id} is not the manifest's {expected_id}")
    sys.exit(0)
installed_root = os.path.join(packs, pack_id)
if not os.path.lexists(installed_root):
    print(f"install {pack_id}")
    sys.exit(0)


def items(pack):
    return sorted((item.get("kind"), item.get("path"), item.get("sha256")) for item in pack.get("items", []))


try:
    with open(os.path.join(installed_root, "pack.json"), encoding="utf-8") as handle:
        installed = json.load(handle)
except (OSError, ValueError) as error:
    print(f"conflict installed pack {pack_id} has no readable pack.json ({error})")
    sys.exit(0)
if items(installed) != items(new) or not items(new):
    print(f"conflict installed pack {pack_id} lists different items")
    sys.exit(0)
for _, path, expected in items(new):
    target = os.path.join(installed_root, path)
    digest = hashlib.sha256()
    try:
        with open(target, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
    except OSError as error:
        print(f"conflict installed pack {pack_id} cannot read {path} ({error})")
        sys.exit(0)
    if digest.hexdigest() != expected:
        print(f"conflict installed pack {pack_id} file {path} has changed")
        sys.exit(0)
print(f"skip {pack_id}")
PY
)" || die "could not inspect the content pack"
  INSTALL_ARGS=(--non-interactive --prefix "$PREFIX" --languages all --targets native
    --fuzzers builtin --extras archives --no-system-packages --no-rustup)
  case "$CONTENT_DECISION" in
    "install "*)
      [[ -f "$TRUST_POLICY" ]] || die "trust policy not found: $TRUST_POLICY (pass --trust-policy)"
      say "Content pack ${CONTENT_DECISION#install }: new, installing with $TRUST_POLICY"
      INSTALL_ARGS+=(--trust-policy "$TRUST_POLICY") ;;
    "skip "*)
      say "Content pack ${CONTENT_DECISION#skip } is already installed with identical items; keeping it (--no-content)"
      INSTALL_ARGS+=(--no-content) ;;
    *)
      die "content pack: ${CONTENT_DECISION#conflict }; move $PREFIX/packs/<pack id> aside or remove it, then rerun" ;;
  esac
  if [[ -f "$PREFIX/VERSION" ]]; then
    PREVIOUS_NATIVE_VERSION="$(sed -n 's/^version=//p' "$PREFIX/VERSION" | head -1)"
  fi
  printf '+ '
  quote_cmd bash "$DIST_ROOT/install.sh" "${INSTALL_ARGS[@]}"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    set +e
    bash "$DIST_ROOT/install.sh" "${INSTALL_ARGS[@]}" 2>&1 | tee "$WORK/native-install.log"
    status=${PIPESTATUS[0]}
    set -e
    NATIVE_BACKUP="$(sed -n 's/^Previous install moved to //p' "$WORK/native-install.log" | tail -1)"
    [[ "$status" -eq 0 ]] || die "native install.sh failed with exit $status"
    NATIVE_INSTALLED=1
    native_output="$("$PREFIX/bhf" --version)" || die "$PREFIX/bhf --version failed"
    [[ "$native_output" == "$EXPECTED_VERSION_OUTPUT" ]] \
      || die "$PREFIX/bhf --version reports '$native_output', expected '$EXPECTED_VERSION_OUTPUT'"
    say "Native: $(printf '%s' "$native_output" | head -1) installed at $PREFIX"
    [[ -z "$NATIVE_BACKUP" ]] || say "Native: previous install kept at $NATIVE_BACKUP"
  fi
  step_done
fi

# --- container image ---------------------------------------------------------
if [[ "$NO_IMAGE" -eq 0 ]]; then
  step "Load container image"
  PREVIOUS_TAG_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE_TAG" 2>/dev/null || true)"
  PREVIOUS_IMAGES="$(docker image ls --filter reference=bhf --format '{{.Repository}}:{{.Tag}} {{.ID}}' 2>/dev/null || true)"
  printf '+ '
  quote_cmd docker load -i "$IMAGE_ARCHIVE"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    docker load -i "$IMAGE_ARCHIVE" || die "docker load failed"
    IMAGE_LOADED=1
    loaded_id="$(docker image inspect --format '{{.Id}}' "$IMAGE_TAG" 2>/dev/null)" \
      || die "docker load did not create $IMAGE_TAG"
    grep -qxF -- "$loaded_id" "$WORK/manifest/image_accepted_ids" \
      || die "$IMAGE_TAG is $loaded_id, which is not the image in the signed manifest"
    revision="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE_TAG")"
    [[ "$revision" == "$COMMIT" ]] || die "$IMAGE_TAG revision label is '$revision', expected $COMMIT"
    say "Image: $IMAGE_TAG is $loaded_id"
  fi
  step_done

  step "Check image bhf --version"
  printf '+ '
  quote_cmd docker run --rm --network none "$IMAGE_TAG" bhf --version
  if [[ "$DRY_RUN" -eq 0 ]]; then
    image_output="$(docker run --rm --network none "$IMAGE_TAG" bhf --version)" \
      || die "docker run $IMAGE_TAG bhf --version failed"
    [[ "$image_output" == "$EXPECTED_VERSION_OUTPUT" ]] \
      || die "image bhf --version reports '$image_output', expected '$EXPECTED_VERSION_OUTPUT'"
    say "Image: $(printf '%s' "$image_output" | head -1)"
  fi
  step_done

  step "Activate image"
  if [[ -n "$ACTIVATE_HOOK" ]]; then
    if [[ "$ACTIVATE_HOOK_SET" -eq 0 && "$ACTIVATE_HOOK" == "$FORMER_ACTIVATE_HOOK" ]]; then
      printf 'install-offline-update.sh: note: %s is the former default path of the hook, which a later release will not look for; install the hook as %s, or pass --activate-hook\n' \
        "$FORMER_ACTIVATE_HOOK" "$DEFAULT_ACTIVATE_HOOK" >&2
    fi
    printf '+ '
    quote_cmd "$ACTIVATE_HOOK" "$IMAGE_TAG"
    if [[ "$DRY_RUN" -eq 0 ]]; then
      set +e
      "$ACTIVATE_HOOK" "$IMAGE_TAG"
      status=$?
      set -e
      [[ "$status" -eq 0 ]] || die "activation hook $ACTIVATE_HOOK failed with exit $status; $IMAGE_TAG is loaded but not active"
      say "Activated: $ACTIVATE_HOOK accepted $IMAGE_TAG"
    fi
  else
    say "No activation hook. The image is loaded as $IMAGE_TAG; the consumer must switch to it."
  fi
  step_done
elif [[ -n "$ACTIVATE_HOOK" ]]; then
  say ""
  say "No image loaded (--no-image); not running $ACTIVATE_HOOK."
fi

say ""
say "Timing:"
for line in "${TIMINGS[@]}"; do
  say "$line"
done
say "$(printf '%5ss  total' "$((SECONDS - STARTED))")"
if [[ "$DRY_RUN" -eq 1 ]]; then
  say "Dry run complete: the package verified; nothing was installed."
else
  say "Update to bhf $VERSION complete."
fi
