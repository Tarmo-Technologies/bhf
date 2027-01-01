<!-- SPDX-License-Identifier: Apache-2.0 -->

# Content packs

A content pack carries rules, CVE databases or seeds to a host without a network. It is a directory with a manifest, which lists each file with its SHA-256 and has the publisher's signature. The code is in `crates/governance/src/lib.rs`.

## Make and install a pack

On the publisher's machine:

```sh
bhf pack keygen --private-key keys/publisher.der --public-key keys/publisher.pub
bhf pack create --root packs/current --pack-id rules-1 --version 1 \
  --item rules:rules.json \
  --signing-key keys/publisher.der --key-id publisher-v1 \
  --out packs/current/pack.json
```

The receiving host needs a policy with the public key. Bring it there separately from the pack:

```json
{
  "schema_version": "bhf.policy.v1",
  "policy_id": "site",
  "update_packs": {
    "require_signature": true,
    "trusted_public_keys": { "publisher-v1": "<the 64 characters of keys/publisher.pub>" },
    "revoked_keys": []
  }
}
```

```sh
bhf pack verify packs/current/pack.json --root packs/current --policy policy.json
bhf pack install packs/current/pack.json --root packs/current --policy policy.json --install-dir installed-packs
```

The pack is then in `installed-packs/rules-1/`. Its `install.json` records which key signed it. Both commands exit with 1 if a file was changed, the key is unknown or revoked, or the signature is missing.

Without `--policy`, add `--require-authenticated` if an unsigned pack must fail.

## The manifest

```json
{
  "schema_version": "bhf.update_pack.v1",
  "pack_id": "rules-1",
  "version": "1",
  "root": "packs/current",
  "items": [
    { "kind": "rules", "path": "rules.json", "sha256": "5a5b52a3…" }
  ],
  "signature": {
    "algorithm": "ed25519-json-v1",
    "key_id": "publisher-v1",
    "signature": "a77914bc…"
  }
}
```

The signature is Ed25519 over these bytes:

1. `BHF.UPDATE_PACK.ED25519.V1` and a zero byte
2. the manifest without `signature.signature`, as compact UTF-8 JSON, with the keys of every object sorted and the order of arrays kept

So it covers every other field, the key ID included. An unknown or repeated field makes the manifest invalid.

The algorithm `sha256-items-v1` is older and has no signature. It shows only that the files match the manifest. A policy that requires signatures or names any key rejects it. `--sign-key` makes such a pack and is deprecated.

| Limit | Value |
|---|---|
| Manifest | 64 MiB |
| Items | 10,000 |
| One file | 2 GiB |
| All files | 20 GiB |

## How a pack is installed

bhf copies the pack into a directory of its own, checks the copy again, and then renames it into place. A file that changes during the copy is rejected. An existing pack of the same name is never overwritten.

An item path that leads out of the pack is rejected, and so is a symbolic link or anything else that is not a regular file.

Install into a directory that only trusted users can write. bhf cannot detect that somebody swaps a parent directory while it works.

## Replace a key

1. Add the new ID and key to the policy on each host, beside the old one.
2. Sign new packs with the new key.
3. Put the old ID in `revoked_keys`, or remove it.

A key that is both trusted and revoked counts as revoked.

## The signature of a release bundle

The pack's signature is checked by the `bhf` in the same bundle, so it cannot show that the bundle itself is genuine. The bundle has a signature of its own for that.

`<archive>.sig` has the 64 bytes of an Ed25519 signature over `BHF.DIST.TARBALL.ED25519.V1`, a zero byte, and the 32-byte SHA-256 of the archive. To make one:

```sh
bhf pack sign-archive --archive bhf-dist.tar.gz --signing-key keys/publisher.der --out bhf-dist.tar.gz.sig
```

`scripts/verify-offline-dist.py` checks it with OpenSSL, before anything is unpacked. The script and the public key must come from somewhere other than the archive. [INSTALL.md](../../INSTALL.md) has the commands for a release.

`scripts/package-offline-dist.sh` builds a bundle with both signatures. [Hosts without a network](../offline.md) explains how to use it for your own content.
