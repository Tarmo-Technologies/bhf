<!-- SPDX-License-Identifier: Apache-2.0 -->

# Installing bhf

| You want | Use |
|---|---|
| bhf on a Linux host that can reach GitHub | [The installer scripts](#linux-installer-scripts) |
| A signed package with everything in it, or a host without a network (x86-64 Linux) | [The full bundle](#linux-full-bundle) |
| bhf on Windows | [The PowerShell installers](#windows) |
| All compilers in one image, and the target's build kept off your host | [Docker](docs/docker.md) |
| To choose where each file goes | [The single archives](#place-the-files-yourself) |
| To build bhf | [From source](#from-source) |

bhf runs on RHEL 7 to 10, Ubuntu 22.04 to 26.04, other 64-bit Linux systems with glibc 2.17 or newer, Windows 11 and Windows Server 2019 to 2025. You also need the compiler or interpreter of each language you fuzz. [Toolchains](docs/toolchains.md) lists them, with the extra steps for RHEL 7.

## Linux: installer scripts

These install for the current user, into `~/.cargo/bin`. They need `curl`, `tar` and `xz`.

```sh
VERSION=0.7.1
BASE="https://github.com/Tarmo-Technologies/bhf/releases/download/${VERSION}"

curl --proto '=https' --tlsv1.2 -LsSf "$BASE/bhf-installer.sh" | sh
curl --proto '=https' --tlsv1.2 -LsSf "$BASE/bhf_runtrace_shim-installer.sh" | sh
curl --proto '=https' --tlsv1.2 -LsSf "$BASE/bhf_cc_intercept-installer.sh" | sh
bhf --version
```

The second script adds the [runtime checks](docs/runtime-checks.md). The third lets bhf read compiler flags from a C or C++ project's own build. For an editor or an MCP client, add `bhf-daemon-installer.sh` in the same way.

To update, run the scripts of the newer version.

## Linux: full bundle

The all-in-one `install.sh` bundle has bhf, the daemon, both shims, the documentation and a signed content pack with the static-analysis rules. `install.sh` can also install the compilers for your languages.

### Verify the download

The bundle is signed. Get the verifier, the public key and the trust policy from the repository, and the bundle from the release:

```sh
VERSION=0.7.1
REPO=https://raw.githubusercontent.com/Tarmo-Technologies/bhf/main
BASE="https://github.com/Tarmo-Technologies/bhf/releases/download/${VERSION}"
ARCHIVE="bhf-dist-${VERSION}-x86_64-unknown-linux-gnu.tar.gz"

curl --proto '=https' --tlsv1.2 -fLO "$REPO/scripts/verify-offline-dist.py"
curl --proto '=https' --tlsv1.2 -fLO "$REPO/release-key/bhf-release-v2.pub"
curl --proto '=https' --tlsv1.2 -fLO "$REPO/release-key/operator-policy.json"
curl --proto '=https' --tlsv1.2 -fLO "$BASE/$ARCHIVE"
curl --proto '=https' --tlsv1.2 -fLO "$BASE/$ARCHIVE.sig"

python3 verify-offline-dist.py \
  --archive "$ARCHIVE" --signature "$ARCHIVE.sig" \
  --trusted-public-key bhf-release-v2.pub \
  --verified-copy bhf-verified.tar.gz
```

The verifier needs Python 3.8 and an OpenSSL with Ed25519, which RHEL 7 does not have; verify on another host there. The key has the ID `bhf-release-v2` and is:

```text
de0fc5c9098879f9985a7ef8e10ccf607aaa2193b749b0b0c87b7a5028605571
```

The key and the bundle both come from GitHub here. If your rules ask for a second source, compare the key with a copy that reached you another way. Never take the key, the policy or the verifier from the bundle that you are checking.

### Install

```sh
tar xzf bhf-verified.tar.gz
cd "bhf-dist-${VERSION}-x86_64-unknown-linux-gnu"
./install.sh --trust-policy ../operator-policy.json
```

The installer asks which languages to set up, installs their compilers with `apt-get`, `dnf` or `yum`, fuzzes a small C program as a test, and then puts bhf in `/opt/bhf` with links in `/usr/local/bin`.

To run it without questions:

```sh
./install.sh --non-interactive --trust-policy ../operator-policy.json \
  --languages c,cpp,rust
```

| Option | Meaning |
|---|---|
| `--languages c,cpp` | Set up these languages only. The default is all sixteen |
| `--prefix DIR`, `--bin-dir DIR` | Install somewhere else, for example without root |
| `--fuzzers builtin,afl` | Install AFL++ too |
| `--no-system-packages --no-rustup` | Download nothing. Use both on a host without a network, and install the compilers from your own mirror first |
| `--dry-run` | Show what would happen |

`./install.sh --help` lists the rest. The language choice decides which compilers are installed; bhf itself always supports all sixteen languages. [Hosts without a network](docs/offline.md) explains what else to bring along.

### Update or roll back

Run `install.sh` of the newer bundle. It replaces the programs and the documentation, keeps your content packs and seeds, and moves the old install to `/opt/bhf.backup.<timestamp>`. To go back, move that directory to `/opt/bhf` again. Run the same bundle again to add a language.

## Windows

```powershell
$Base = "https://github.com/Tarmo-Technologies/bhf/releases/latest/download"
irm "$Base/bhf-installer.ps1" | iex
irm "$Base/bhf-daemon-installer.ps1" | iex   # only for editors and MCP clients
```

C and C++ also need LLVM, the Visual Studio Build Tools and GNU make. The [Windows guide](docs/windows.md) has the commands.

## Release files

| File | You need it for |
|---|---|
| `bhf-dist-<version>-x86_64-unknown-linux-gnu.tar.gz`, `.sig` | The full Linux bundle |
| `bhf-installer.sh`, `bhf-installer.ps1` | Installing the command-line tool |
| `bhf-<target>.tar.xz` or `.zip` | The same tool without an installer. It is the only file you need for basic use |
| `bhf_runtrace_shim-*` | Runtime checks and fake resources (Linux) |
| `bhf_cc_intercept-*` | Reading compiler flags from a C or C++ build (Linux) |
| `bhf-daemon-*` | Editors, JSON-RPC and MCP |
| `*.sha256`, `sha256.sum` | Checking a download for damage |
| `source.tar.gz` | The source of the release |

`<target>` is `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` or `x86_64-pc-windows-msvc`. Use files of one version together.

## Place the files yourself

To manually co-locate component archives, download the three `.tar.xz` files and their `.sha256` files. Use `aarch64` in place of `x86_64` on ARM64.

```sh
T=x86_64-unknown-linux-gnu
for name in bhf bhf_runtrace_shim bhf_cc_intercept; do
  sha256sum -c "$name-$T.tar.xz.sha256" && tar xf "$name-$T.tar.xz"
done

PREFIX="$HOME/.local/share/bhf"
mkdir -p "$PREFIX" "$HOME/.local/bin"
cp -a "bhf-$T/." "$PREFIX/"
cp "bhf_runtrace_shim-$T/libbhf_runtrace_shim.so" "$PREFIX/"
cp "bhf_cc_intercept-$T/libbhf_cc_intercept.so" "$PREFIX/"
ln -sfn "$PREFIX/bhf" "$HOME/.local/bin/bhf"
```

bhf looks for both libraries beside its own program file. To keep them elsewhere, set `BHF_RUNTRACE_SHIM` and `BHF_CC_INTERCEPT` to their absolute paths.

The `bhf` archive also has `bhf-bug-report.sh`, the same collector as `bhf bug-report`. `bhf-daemon` comes in its own archive; copy it into the same directory.

## From source

You need [rustup](https://rustup.rs), which installs the right Rust version on the first build, and `lld` on ARM64 Linux.

```sh
git clone https://github.com/Tarmo-Technologies/bhf.git && cd bhf
cargo build --locked --release -p bhf -p bhf-daemon -p bhf_runtrace_shim -p bhf_cc_intercept
./target/release/bhf --version
```

On an Apple Silicon Mac, see [macOS](docs/toolchains.md#macos). For the optional LLM features, see [LLM assistance](docs/llm.md).
