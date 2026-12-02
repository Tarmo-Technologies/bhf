#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Build one offline update package that carries the signed native
# distribution and the container image of the same commit.

set -euo pipefail

SIGNING_KEY=""
KEY_ID=""
TRUSTED_PUBLIC_KEY=""
OUT_DIR=""
TARGET_TRIPLE=""
DIST_DIR=""
REUSE_IMAGE=0
SOURCE_ROOT=""
NO_TAR=0
DRY_RUN=0

MANIFEST_DOMAIN='BHF.OFFLINE.UPDATE.MANIFEST.ED25519.V1'

usage() {
  cat <<'EOF'
Usage: scripts/package-offline-update.sh --signing-key FILE --key-id ID --trusted-public-key FILE [options]

Build an offline update package from a clean checkout: the signed native
distribution and the container image of HEAD, a signed manifest.json and the
installer that applies both on an air-gapped host.

Options:
  --signing-key FILE         Ed25519 PKCS#8 private key (DER), kept outside --out
  --key-id ID                Publisher key ID for the content pack
  --trusted-public-key FILE  Raw 64-character public key hex of --signing-key
  --out DIR                  Output directory (default: dist/offline-update)
  --target-triple TRIPLE     Native target triple (default: rustc host triple)
  --dist-dir DIR             Use the signed native dist already built in DIR
                             (bhf-dist-v<version>-*.tar.gz with .sig and .sha256)
                             instead of running package-offline-dist.sh
  --reuse-image              Save the local bhf:<version> image instead of
                             rebuilding it; its revision label must equal HEAD
  --source-root DIR          Package the release checked out in DIR (a clean
                             checkout at the release commit) with this script's
                             tooling; needs --dist-dir and --reuse-image
  --no-tar                   Leave the package as a directory only
  --dry-run                  Check inputs and print the build steps only
  -h, --help                 Show this help

Output:
  <out>/bhf-offline-update-<version>/       the package directory
  <out>/bhf-offline-update-<version>.tar    the same, as one file (unless --no-tar)
  <out>/bhf-offline-update-<version>.tar.sha256
EOF
}

die() {
  printf 'package-offline-update.sh: %s\n' "$*" >&2
  exit 1
}

usage_error() {
  printf 'package-offline-update.sh: %s\n' "$*" >&2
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

run() {
  printf '+ '
  quote_cmd "$@"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --signing-key) [[ $# -ge 2 ]] || usage_error "--signing-key requires a file"; SIGNING_KEY="$2"; shift 2 ;;
    --key-id) [[ $# -ge 2 ]] || usage_error "--key-id requires a value"; KEY_ID="$2"; shift 2 ;;
    --trusted-public-key) [[ $# -ge 2 ]] || usage_error "--trusted-public-key requires a file"; TRUSTED_PUBLIC_KEY="$2"; shift 2 ;;
    --out) [[ $# -ge 2 ]] || usage_error "--out requires a directory"; OUT_DIR="$2"; shift 2 ;;
    --target-triple) [[ $# -ge 2 ]] || usage_error "--target-triple requires a value"; TARGET_TRIPLE="$2"; shift 2 ;;
    --dist-dir) [[ $# -ge 2 ]] || usage_error "--dist-dir requires a directory"; DIST_DIR="$2"; shift 2 ;;
    --reuse-image) REUSE_IMAGE=1; shift ;;
    --source-root) [[ $# -ge 2 ]] || usage_error "--source-root requires a directory"; SOURCE_ROOT="$2"; shift 2 ;;
    --no-tar) NO_TAR=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage_error "unknown option '$1'" ;;
  esac
done

[[ -n "$SIGNING_KEY" && -n "$KEY_ID" && -n "$TRUSTED_PUBLIC_KEY" ]] \
  || usage_error "--signing-key, --key-id and --trusted-public-key are required"
[[ "$KEY_ID" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid --key-id"
[[ -f "$SIGNING_KEY" && ! -L "$SIGNING_KEY" ]] || die "--signing-key must be a regular, non-symlink file: $SIGNING_KEY"
[[ -f "$TRUSTED_PUBLIC_KEY" ]] || die "--trusted-public-key file not found: $TRUSTED_PUBLIC_KEY"
[[ "$(wc -c <"$TRUSTED_PUBLIC_KEY")" -le 66 ]] || die "--trusted-public-key file exceeds 66 bytes"
PUBLIC_HEX="$(tr -d '\r\n' <"$TRUSTED_PUBLIC_KEY")"
[[ "$PUBLIC_HEX" =~ ^[0-9a-f]{64}$ ]] || die "--trusted-public-key must contain 64 lowercase hex characters"
if [[ -n "$DIST_DIR" ]]; then
  [[ -d "$DIST_DIR" ]] || die "--dist-dir is not a directory: $DIST_DIR"
fi
if [[ -n "$SOURCE_ROOT" ]]; then
  [[ -d "$SOURCE_ROOT" ]] || die "--source-root is not a directory: $SOURCE_ROOT"
  [[ -n "$DIST_DIR" && "$REUSE_IMAGE" -eq 1 ]] \
    || usage_error "--source-root needs --dist-dir and --reuse-image (nothing is built from it)"
fi
for tool in git python3 openssl sha256sum tar docker; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SOURCE_ROOT:-$SCRIPT_DIR/..}" && pwd -P)"
cd "$REPO_ROOT"

[[ -z "$(git status --porcelain)" ]] || die "release packaging requires a clean source checkout"
COMMIT="$(git rev-parse --verify HEAD)"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "could not resolve HEAD to a full commit"
VERSION="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)"
[[ "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z.+-]*$ ]] || die "could not read the workspace version from Cargo.toml"
IMAGE_TAG="bhf:$VERSION"
DIST_VERSION="v$VERSION"

OUT_ROOT="$(realpath -m -- "${OUT_DIR:-$REPO_ROOT/dist/offline-update}")"
SIGNING_KEY_CANONICAL="$(readlink -f -- "$SIGNING_KEY")"
case "$SIGNING_KEY_CANONICAL" in
  "$OUT_ROOT"|"$OUT_ROOT"/*) die "--signing-key must be outside the output directory" ;;
esac
PACKAGE_NAME="bhf-offline-update-$VERSION"
PACKAGE_DIR="$OUT_ROOT/$PACKAGE_NAME"
PACKAGE_TAR="$OUT_ROOT/$PACKAGE_NAME.tar"
IMAGE_ARCHIVE_NAME="bhf-image-$VERSION.tar"
for path in "$PACKAGE_DIR" "$PACKAGE_TAR" "$PACKAGE_TAR.sha256"; do
  [[ ! -e "$path" && ! -L "$path" ]] || die "output already exists: $path"
done

say "BHF offline update package"
say "  version: $VERSION"
say "  commit:  $COMMIT"
say "  image:   $IMAGE_TAG"
say "  output:  $PACKAGE_DIR"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bhf-offline-update.XXXXXX")"
cleanup() {
  rm -rf -- "$WORK"
}
trap cleanup EXIT
chmod 700 "$WORK"
STARTED=$SECONDS

# --- container image ---------------------------------------------------------
if [[ "$REUSE_IMAGE" -eq 0 ]]; then
  run bash "$SCRIPT_DIR/build-container-release.sh" "$IMAGE_TAG"
fi
if [[ "$DRY_RUN" -eq 0 ]]; then
  docker image inspect "$IMAGE_TAG" >/dev/null 2>&1 || die "image $IMAGE_TAG is not in the local Docker store"
  image_revision="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE_TAG")"
  image_label_version="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$IMAGE_TAG")"
  [[ "$image_revision" == "$COMMIT" ]] \
    || die "image $IMAGE_TAG was built from '${image_revision:-unknown}', not HEAD $COMMIT; rebuild without --reuse-image"
  [[ "$image_label_version" == "$VERSION" ]] \
    || die "image $IMAGE_TAG is labelled version '${image_label_version:-unknown}', expected $VERSION"
  IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE_TAG")"
  IMAGE_PLATFORM="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMAGE_TAG")"
  IMAGE_BHF_VERSION="$(docker run --rm --network none "$IMAGE_TAG" bhf --version)"
fi

# --- native distribution -----------------------------------------------------
if [[ -z "$DIST_DIR" ]]; then
  DIST_DIR="$OUT_ROOT/native"
  DIST_ARGS=(--out "$DIST_DIR" --version "$DIST_VERSION"
    --signing-key "$SIGNING_KEY" --key-id "$KEY_ID" --trusted-public-key "$TRUSTED_PUBLIC_KEY")
  [[ -z "$TARGET_TRIPLE" ]] || DIST_ARGS+=(--target-triple "$TARGET_TRIPLE")
  # Release builds stamp `bhf --version` as v<version> with the full commit
  # (crates/cli/build.rs); without these it reports a -dev build.
  run env BHF_RELEASE_VERSION=1 "BHF_VCS_REF=$COMMIT" \
    bash "$SCRIPT_DIR/package-offline-dist.sh" "${DIST_ARGS[@]}"
fi
DIST_DIR="$(realpath -m -- "$DIST_DIR")"

if [[ "$DRY_RUN" -eq 1 ]]; then
  say "+ docker save $IMAGE_TAG -o $PACKAGE_DIR/$IMAGE_ARCHIVE_NAME"
  say "+ write and sign $PACKAGE_DIR/manifest.json, SHA256SUMS"
  [[ "$NO_TAR" -eq 1 ]] || say "+ tar -cf $PACKAGE_TAR $PACKAGE_NAME"
  say "Dry run: nothing was built."
  exit 0
fi

shopt -s nullglob
if [[ -n "$TARGET_TRIPLE" ]]; then
  dist_candidates=("$DIST_DIR/bhf-dist-$DIST_VERSION-$TARGET_TRIPLE.tar.gz")
else
  dist_candidates=("$DIST_DIR"/bhf-dist-"$DIST_VERSION"-*.tar.gz)
fi
shopt -u nullglob
[[ ${#dist_candidates[@]} -eq 1 && -f "${dist_candidates[0]}" ]] \
  || die "expected exactly one bhf-dist-$DIST_VERSION-*.tar.gz in $DIST_DIR"
DIST_ARCHIVE="${dist_candidates[0]}"
DIST_FILE="$(basename -- "$DIST_ARCHIVE")"
DIST_NAME="${DIST_FILE%.tar.gz}"
for suffix in .sig .sha256 .sig.sha256; do
  [[ -f "$DIST_ARCHIVE$suffix" ]] || die "missing $DIST_FILE$suffix in $DIST_DIR"
done
bash "$SCRIPT_DIR/verify-offline-dist.sh" --archive "$DIST_ARCHIVE" \
  --signature "$DIST_ARCHIVE.sig" --trusted-public-key "$TRUSTED_PUBLIC_KEY"

# The dist must come from HEAD with a release version stamp.
mkdir "$WORK/dist"
tar -xzf "$DIST_ARCHIVE" -C "$WORK/dist" "$DIST_NAME/VERSION" "$DIST_NAME/tool/bhf" \
  "$DIST_NAME/content/packs/current/update-pack.json" \
  || die "$DIST_FILE lacks VERSION, tool/bhf or the content pack manifest"
dist_commit="$(sed -n 's/^commit=//p' "$WORK/dist/$DIST_NAME/VERSION" | head -1)"
[[ "$dist_commit" == "$COMMIT" ]] || die "$DIST_FILE was built from '${dist_commit:-unknown}', not HEAD $COMMIT"
NATIVE_BHF_VERSION="$("$WORK/dist/$DIST_NAME/tool/bhf" --version)"
[[ "$(printf '%s\n' "$NATIVE_BHF_VERSION" | head -1)" == "bhf v$VERSION" ]] \
  || die "native bhf reports '$(printf '%s' "$NATIVE_BHF_VERSION" | head -1)', expected 'bhf v$VERSION' (build with BHF_RELEASE_VERSION=1)"
printf '%s\n' "$NATIVE_BHF_VERSION" | grep -qx "commit: $COMMIT" \
  || die "native bhf --version does not report commit $COMMIT (build with BHF_VCS_REF=$COMMIT)"
[[ "$IMAGE_BHF_VERSION" == "$NATIVE_BHF_VERSION" ]] \
  || die "image and native bhf --version differ: '$IMAGE_BHF_VERSION' vs '$NATIVE_BHF_VERSION'"
PACK_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pack_id"])' \
  "$WORK/dist/$DIST_NAME/content/packs/current/update-pack.json")"

# --- package directory -------------------------------------------------------
mkdir -p "$OUT_ROOT"
mkdir "$PACKAGE_DIR.partial"
trap 'cleanup; rm -rf -- "$PACKAGE_DIR.partial"' EXIT
STAGE="$PACKAGE_DIR.partial"
for suffix in "" .sha256 .sig .sig.sha256; do
  cp -- "$DIST_ARCHIVE$suffix" "$STAGE/"
done
if [[ -f "$DIST_DIR/$DIST_NAME.publisher-check-policy.json" ]]; then
  cp -- "$DIST_DIR/$DIST_NAME.publisher-check-policy.json" "$STAGE/"
fi
install -m 0755 "$SCRIPT_DIR/install-offline-update.sh" "$STAGE/install-offline-update.sh"
install -m 0755 "$SCRIPT_DIR/verify-offline-dist.sh" "$STAGE/verify-offline-dist.sh"

say "+ docker save $IMAGE_TAG -o $STAGE/$IMAGE_ARCHIVE_NAME"
# `docker save` writes an archive with both an OCI index.json and the
# manifest.json that `docker load` needs on the classic image store; a
# buildx OCI-only archive does not load there.
docker save "$IMAGE_TAG" -o "$STAGE/$IMAGE_ARCHIVE_NAME"

python3 - "$STAGE" "$IMAGE_ARCHIVE_NAME" "$IMAGE_TAG" "$IMAGE_ID" "$IMAGE_PLATFORM" "$VERSION" "$COMMIT" \
  "$DIST_FILE" "$PACK_ID" "$KEY_ID" "$NATIVE_BHF_VERSION" <<'PY'
import datetime
import hashlib
import json
import os
import sys
import tarfile

(stage, image_archive, image_tag, image_id, platform, version, commit,
 dist_file, pack_id, key_id, bhf_version) = sys.argv[1:]


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def read_json(archive, name):
    member = archive.extractfile(name)
    if member is None:
        raise SystemExit(f"image archive lacks {name}")
    return json.load(member)


with tarfile.open(os.path.join(stage, image_archive)) as archive:
    legacy = read_json(archive, "manifest.json")
    index = read_json(archive, "index.json")
    entries = [entry for entry in legacy if image_tag in (entry.get("RepoTags") or [])]
    if len(entries) != 1:
        raise SystemExit(f"image archive does not carry the tag {image_tag}")
    config_digest = "sha256:" + entries[0]["Config"].rsplit("/", 1)[-1]
    # IDs `docker image inspect` may report after `docker load`: the config
    # digest on the classic store, the index or manifest digest on the
    # containerd store.
    accepted = {image_id, config_digest}
    for descriptor in index.get("manifests", []):
        accepted.add(descriptor["digest"])
        if descriptor.get("mediaType", "").endswith("image.index.v1+json"):
            nested = read_json(archive, "blobs/sha256/" + descriptor["digest"].split(":", 1)[1])
            for child in nested.get("manifests", []):
                if (child.get("platform") or {}).get("os") != "unknown":
                    accepted.add(child["digest"])

files = {}
for name in sorted(os.listdir(stage)):
    files[name] = sha256(os.path.join(stage, name))

manifest = {
    "schema_version": "bhf.offline_update.v1",
    "version": version,
    "commit": commit,
    "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "bhf_version_output": bhf_version,
    "image_tag": image_tag,
    "image_id": image_id,
    "image_config_digest": config_digest,
    "image_accepted_ids": sorted(accepted),
    "image_platform": platform,
    "image_archive": image_archive,
    "image_archive_format": "docker-save",
    "image_archive_sha256": files[image_archive],
    "dist_archive": dist_file,
    "dist_archive_sha256": files[dist_file],
    "dist_signature": dist_file + ".sig",
    "content_pack_id": pack_id,
    "publisher_key_id": key_id,
    "files": files,
}
with open(os.path.join(stage, "manifest.json"), "w", encoding="utf-8") as handle:
    json.dump(manifest, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY

# --- manifest signature ------------------------------------------------------
# OpenSSL 3.0 does not read the PKCS#8 v2 (RFC 5958) keys `bhf pack keygen`
# writes, so re-encode the seed as a v1 key in the private work directory.
python3 - "$SIGNING_KEY" "$WORK/signing-v1.der" <<'PY'
import os
import sys


def tlv(data, offset):
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count not in (1, 2):
            raise SystemExit("signing key: unsupported DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise SystemExit("signing key: truncated DER")
    return tag, data[offset:end], end


with open(sys.argv[1], "rb") as handle:
    data = handle.read(4096)
tag, body, end = tlv(data, 0)
if tag != 0x30 or end != len(data):
    raise SystemExit("signing key is not a DER PKCS#8 structure")
tag, version, offset = tlv(body, 0)
if tag != 0x02 or version not in (b"\x00", b"\x01"):
    raise SystemExit("signing key: unsupported PKCS#8 version")
tag, algorithm, offset = tlv(body, offset)
if tag != 0x30 or algorithm != bytes.fromhex("06032b6570"):
    raise SystemExit("signing key is not an Ed25519 key")
tag, private, offset = tlv(body, offset)
if tag != 0x04 or len(private) != 34 or private[:2] != b"\x04\x20":
    raise SystemExit("signing key: malformed Ed25519 private key")
while offset < len(body):
    tag, _, offset = tlv(body, offset)
    if tag not in (0xA0, 0x81, 0xA1):
        raise SystemExit("signing key: unexpected PKCS#8 field")
descriptor = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "wb") as handle:
    handle.write(bytes.fromhex("302e020100300506032b657004220420") + private[2:])
PY
derived_hex="$(openssl pkey -inform DER -in "$WORK/signing-v1.der" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
[[ "$derived_hex" == "$PUBLIC_HEX" ]] || die "--signing-key does not match --trusted-public-key"
{
  printf '%s\0' "$MANIFEST_DOMAIN"
  openssl dgst -sha256 -binary "$STAGE/manifest.json"
} >"$WORK/manifest-message.bin"
openssl pkeyutl -sign -inkey "$WORK/signing-v1.der" -keyform DER -rawin \
  -in "$WORK/manifest-message.bin" -out "$STAGE/manifest.json.sig"
rm -f -- "$WORK/signing-v1.der"
bash "$SCRIPT_DIR/verify-offline-dist.sh" --manifest "$STAGE/manifest.json" \
  --signature "$STAGE/manifest.json.sig" --trusted-public-key "$TRUSTED_PUBLIC_KEY"

(
  cd "$STAGE"
  find . -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort | xargs -d '\n' sha256sum -- >"$WORK/SHA256SUMS"
  mv -- "$WORK/SHA256SUMS" SHA256SUMS
)
mv -T -- "$STAGE" "$PACKAGE_DIR"
trap cleanup EXIT

if [[ "$NO_TAR" -eq 0 ]]; then
  tar -C "$OUT_ROOT" -cf "$PACKAGE_TAR" "$PACKAGE_NAME"
  (cd "$OUT_ROOT" && sha256sum -- "$PACKAGE_NAME.tar" >"$PACKAGE_NAME.tar.sha256")
fi

say "Package:  $PACKAGE_DIR"
if [[ "$NO_TAR" -eq 0 ]]; then
  say "Archive:  $PACKAGE_TAR"
  say "Checksum: $PACKAGE_TAR.sha256"
fi
say "Elapsed:  $((SECONDS - STARTED))s"
