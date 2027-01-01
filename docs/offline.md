<!-- SPDX-License-Identifier: Apache-2.0 -->

# Hosts without a network

bhf needs no network, never updates itself and sends nothing anywhere. You have to bring everything that it would otherwise find or download.

## What to bring

| Bring | Needed for |
|---|---|
| The signed bhf bundle, its signature, the verifier, the key and the trust policy | Installing bhf |
| The compilers of your languages | Building and running harnesses |
| The packages your project depends on | Building your project's code |
| bhf's own packages for [Java, C# and TypeScript](#language-packages) | Fuzzing those languages |
| CVE data | `bhf sbom --vuln-db` |
| Real input files of your program | Faster, deeper fuzzing |

With Docker you can bring [one image](docker.md) that has bhf and all compilers.

## Install bhf

Download and verify the bundle as [INSTALL.md](../INSTALL.md) shows, and carry all the files over. Verify the signature again on the other side if Python and OpenSSL are there.

[Install the compilers](#compilers) first, because the installer fuzzes a small C program as a test. Then run it without downloads:

```sh
./install.sh --non-interactive --trust-policy ../operator-policy.json \
  --languages c,cpp --no-system-packages --no-rustup
```

On a host without `clang` and `make`, add `--no-smoke` to skip the test, and leave C, C++ and Rust out of `--languages`.

The bundle is for x86-64 Linux. For ARM64 and Windows, carry the single archives over.

## Compilers

Download the packages on a connected host with the same system and version. A fresh container works well, since only packages that are not installed there are downloaded. [Toolchains](toolchains.md) has the package names.

Debian and Ubuntu:

```sh
mkdir -p debs/partial
sudo apt-get install -y --download-only \
  -o Dir::Cache::archives="$PWD/debs" clang llvm lld make

# On the offline host:
sudo apt-get install -y ./debs/*.deb
```

RHEL, AlmaLinux and Rocky Linux:

```sh
sudo dnf install -y --downloadonly --downloaddir=rpms clang llvm lld make

# On the offline host:
sudo dnf install -y --disablerepo='*' rpms/*.rpm
```

For Rust, copy `~/.rustup` and `~/.cargo/bin` from a host that has the nightly toolchain.

## Language packages

Fetch these on the connected host and copy them to the same place on the offline one.

| Language | What to do |
|---|---|
| Java | Fuzz any Java code once, then copy `~/.cache/bhf/jvm`. Without it, the first run tries to download two ASM jars. |
| Java with Maven | Run `mvn compile dependency:build-classpath` in the project, then copy `~/.m2` |
| C# | Copy the .NET 8 SDK, `~/.dotnet/tools` with its hidden `.store`, and `~/.nuget/packages` with SharpFuzz 2.3.0 |
| TypeScript | Put the `esbuild` program on `PATH`, or keep it in the project's `node_modules` |
| Rust | Run `cargo fetch` in the project, then copy `~/.cargo/registry` |
| Go | Run `go mod vendor` in the project, and set `GOPROXY=off` on the offline host |

If you use `cargo vendor` for Rust, put its settings in `~/.cargo/config.toml` with an absolute `directory`. bhf builds outside your project, so it does not see the project's own `.cargo/config.toml`.

## Find out what the project needs

On the offline host, list everything that is missing in one run:

```sh
bhf auto path/to/src --work-dir bhf_work --deps-only
```

Read `bhf_work/auto/missing-deps.txt`. It names compilers, headers, libraries, generated files and submodules, and says which of them still block a build. `missing-deps.json` has the same for scripts.

`--install-deps` needs the network, so it is of use only on a connected host that has the same source. There it tries to install headers and libraries with `apt-get` and Ada units with `alr`.

Then point bhf at what you brought:

```sh
bhf auto path/to/src --work-dir bhf_work \
  --extra-include /opt/deps/include \
  --extra-source /opt/deps/src/helper.c \
  --ada-deps /opt/deps/ada \
  --seed-dir /opt/deps/seeds
```

| Option | Use it for |
|---|---|
| `--extra-include DIR` | C and C++ headers from outside the tree |
| `--extra-source FILE` | A C or C++ file that the target calls into |
| `--ada-deps DIR` | Ada units that the project `with`s |
| `--seed-dir DIR`, `--seed-file FILE` | Real inputs to start from |

All of them can be repeated.

## Fuzz an incomplete Ada, C or C++ tree

Real code gives better results than stand-ins. So run twice: first with the project's own build, and then with guesses for what is left.

### Known build command

```sh
bhf auto path/to/src --work-dir bhf_work \
  --run-untrusted --build-command "./build.sh" --static
```

bhf watches the compilers that the command starts and takes their flags. `--run-untrusted` also lets it run `alr` or `gprbuild` for Ada. CMake, Meson and Make projects need no `--build-command`.

### Unknown build command

```sh
bhf auto path/to/src --work-dir bhf_work \
  --unsafe-search-and-run-build-commands --static
```

bhf looks for a build script in the tree and runs it. Both commands execute code from the tree, so use a virtual machine or a container if you do not trust it.

### IDL and generated source

bhf reads `.idl` files in the tree and writes stand-ins for the Ada units that a CORBA compiler would generate. They have the right types but do nothing. For C and C++ code from IDL, or any other generated code, bring the generator and let the project's build run it.

### Force what is left

Use a different work directory for the guesses, so that they stay apart from the real results:

```sh
bhf auto path/to/src --work-dir bhf_forced \
  --run-untrusted --build-command "./build.sh" --force
```

bhf makes up parameter values and stubs missing functions. A crash there is a lead to check, because a made-up value may have caused it.

### Check what was really fuzzed

In `bhf_work/auto/run.json`, a target counts when its outcome is `built_and_fuzzed`, it has positive coverage, and it is not marked `fuzzed_stub_only`. No findings in a stub-only target means nothing.

## Bring CVE data

The published bundle has an empty CVE database. Download OSV or NVD records on the connected host, build a database, and carry that one file over:

```sh
bhf pack import-osv osv/ --out cve-db.json
```

On the offline host:

```sh
bhf sbom path/to/src --vuln-db cve-db.json --work-dir bhf_work
```

Repeat this when you want newer data. [SBOM](sbom.md) says where the records come from. The static-analysis rules are part of bhf and change only with a new version.

### Sign the data

A signed pack shows the offline host who made the file and that nobody changed it. Make a key once, then a pack for each update:

```sh
mkdir -m 700 keys && mkdir -p pack/cve
bhf pack keygen --private-key keys/publisher.der --public-key keys/publisher.pub

cp cve-db.json pack/cve/
bhf pack create --root pack --pack-id cve-2027-01 --version 2027.01 \
  --item cve:cve/cve-db.json \
  --signing-key keys/publisher.der --key-id publisher-v1 \
  --out pack/update-pack.json
```

Add your key to the trust policy on the offline host, and get it there separately from the pack:

```json
{
  "schema_version": "bhf.policy.v1",
  "policy_id": "local-install",
  "update_packs": {
    "require_signature": true,
    "trusted_public_keys": {
      "publisher-v1": "<contents of keys/publisher.pub>"
    }
  }
}
```

Install the pack:

```sh
sudo bhf pack install pack/update-pack.json --root pack \
  --policy operator-policy.json --install-dir /opt/bhf/packs
```

The file is then `/opt/bhf/packs/cve-2027-01/cve/cve-db.json`. A changed file or an unknown key stops the install.

## Update bhf

Carry the newer bundle over, verify it, and run its `install.sh` with the same options as before. Your packs and seeds stay, and so do your work directories. The old install moves to `/opt/bhf.backup.<timestamp>`. [INSTALL.md](../INSTALL.md) shows how to go back to it.

## Build your own signed bundle

Do this to ship CVE data and seeds with bhf, or to install a commit that has no release. You need a clone of the repository, Rust, and a key from `bhf pack keygen`.

```sh
scripts/package-offline-dist.sh \
  --signing-key keys/publisher.der --key-id publisher-v1 \
  --trusted-public-key keys/publisher.pub \
  --sbom-cve-db cve-db.json --binary-cve-db cve-db.json --seed-dir seeds/
```

The archive and its `.sig` are in `dist/`. Verify and install it as you would the published one, with your key and a policy that names it.

If you leave the data options out, the script writes empty databases to `dist/content-inputs/sbom-cves.json` and `dist/content-inputs/binary-cves.json`, and sample seeds to `dist/content-inputs/seeds`. `install.sh --install-seeds` unpacks the seeds to `/opt/bhf/corpora/seeds`.

Build on a system that is no newer than the offline host. Otherwise bhf stops there with `GLIBC_2.xx not found`.

### Include the container image

This makes one signed package with the bundle and the Docker image of the same commit. Run it in a clean clone:

```sh
scripts/package-offline-update.sh \
  --signing-key keys/publisher.der --key-id publisher-v1 \
  --trusted-public-key keys/publisher.pub
```

Carry `dist/offline-update/bhf-offline-update-<version>.tar` over. On the offline host, put your key and policy in `/etc/bhf/trust/`, as `publisher.pub` and `operator-policy.json`. Bring `verify-offline-dist.sh` from your clone separately, and check the package with it before you run anything from it:

```sh
tar xf bhf-offline-update-<version>.tar && cd bhf-offline-update-<version>
bash ../verify-offline-dist.sh --manifest manifest.json \
  --signature manifest.json.sig \
  --trusted-public-key /etc/bhf/trust/publisher.pub
sha256sum install-offline-update.sh verify-offline-dist.sh
```

Compare the two checksums with the ones in `manifest.json`. Then install as root:

```sh
sudo ./install-offline-update.sh
```

It installs bhf and loads the image as `bhf:<version>`. If a service uses the image, put a script at `/usr/local/sbin/bhf-activate` that switches it over. The installer runs it with the new tag as its argument. `--no-native` and `--no-image` install only one of the two.

## Send a bug report

When bhf itself fails, or no harness builds, make a report that holds none of your code:

```sh
bhf bug-report bhf_work --preview
bhf bug-report bhf_work --bundle bhf-bug-report.tar.gz
```

The first command prints what the archive would hold. Paths, file names, functions, types and macros are replaced with placeholders, and there is no source or input data. bhf refuses to write the archive if it still finds your user name, host name or work directory in it.

It also works while a run is going on. If you can only copy text, take `support-report.txt` from `bhf_work/auto/`, which `bhf bug-report bhf_work` writes. Do not send `run.json` or the files in `harnesses/`, which have your names and code.

If bhf panics, run again with `--debug` first, so that the report has a backtrace.
