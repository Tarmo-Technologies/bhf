<!-- SPDX-License-Identifier: Apache-2.0 -->

# Accreditation notes

For the security officer who prepares an authorization package (NIST SP 800-37) for bhf in a container. The table says what bhf provides for a control and what you have to check in your own deployment.

| Area | Controls | What bhf provides | What you check |
|---|---|---|---|
| Network | SC-7, SC-7(4) | Runs with `--network none`. No telemetry and no updater | That the container is started that way. Target build scripts and optional model providers can open connections |
| Least privilege | AC-6, SC-2, SC-3 | Runs as user `fuzzer` (UID 10001). No port is open | |
| Least functionality | CM-7 | Smaller images: `core` (C and C++) and `ada`. No LLM code | Which image you need |
| Container hardening | SP 800-190 §4 | `docker/compose.yaml` with `docker/compose.hardened.yaml`: no capabilities except `SYS_PTRACE`, no new privileges, no network, read-only root. The base image is pinned by digest | That you use both files |
| Supply chain | SR-3, SR-4, SR-11, SA-15 | A package list in the image at `/usr/share/bhf/sbom/os.cyclonedx.json`, pinned tool versions, labels with the revision and version | Your own scan of the image you deploy |
| Flaw remediation | RA-5, SI-2 | `bhf sbom --emit vulnerabilities` works offline with a CVE database you supply | The matches, and a decision for each |
| Integrity | SI-7 | Signed release bundles and SHA-256 files | The signature, as [INSTALL.md](../INSTALL.md#verify-the-download) shows |
| Cryptography | SC-13 | Hashes and Ed25519 signatures, for integrity only | bhf has no FIPS validation |
| Audit | AU-2, AU-3, AU-12 | `bhf audit` writes a JSONL log | |
| Configuration | CM-2, CM-6 | Options and `.bhf.toml` define a run. The `Dockerfile` is the baseline | |

## Run without a network

```sh
docker run --rm --network none --shm-size=2g --cap-add=SYS_PTRACE \
  -v "$PWD":/src:ro -v bhf_work:/work \
  bhf:local auto /src --work-dir /work/run
```

bhf's own dependencies are in the image. Bring your project's packages along as the [Docker guide](docker.md) describes.

## Vulnerability scans

Scan the exact image that you deploy, and keep the scan, the version of its database and your decisions. The package list in the image covers the Debian packages only. A full scan also finds the compilers' own caches. See [SBOM](sbom.md) for how to record decisions.

Your team completes the security plan, the STIG checklists and the authorization itself.
