<!-- SPDX-License-Identifier: Apache-2.0 -->

# Toolchains

Install the tools of the languages you fuzz. bhf checks for them when a run starts, and skips the targets whose tools are missing. [Docker](docker.md) has all of them in one image.

For C and C++ you need `clang` and `make`:

```sh
sudo apt-get install -y clang llvm lld make   # Debian, Ubuntu
sudo dnf install -y clang llvm lld make       # RHEL, AlmaLinux, Rocky Linux
```

## Supported systems

| System | Versions |
|---|---|
| Ubuntu | 22.04, 24.04, 26.04 |
| RHEL, AlmaLinux, Rocky Linux | 7, 8, 9, 10 |
| Other Linux, x86-64 or ARM64 | glibc 2.17 or newer |
| Windows | Windows 11 and Windows Server 2019 to 2025. See [Windows](windows.md). |
| macOS | Apple Silicon, [built from source](#macos) |

## Packages for each language

| Language | Needs | Debian and Ubuntu | RHEL family |
|---|---|---|---|
| C, C++ | clang, make | `clang llvm lld make` | `clang llvm lld make` |
| Ada | GNAT, GPRbuild | `gnat gprbuild` | [Use Docker](#rhel-8-to-10) |
| Rust | Nightly Rust, clang | `clang`, and [rustup](#rust) | `clang`, and [rustup](#rust) |
| Go | Go | `golang-go` | `golang` |
| Java | JDK 11 or newer | `default-jdk` | `java-21-openjdk-devel` |
| C# | .NET SDK 8 or newer, SharpFuzz | `dotnet-sdk-8.0`, and [SharpFuzz](#c) | `dotnet-sdk-8.0`, and [SharpFuzz](#c) |
| Python | Python 3, best 3.12 or newer | `python3` | `python3` |
| JavaScript | Node.js 14 or newer | `nodejs` | `nodejs` |
| TypeScript | Node.js and esbuild | `nodejs esbuild` | `nodejs npm`, and [esbuild](#typescript) |
| Perl | Perl | `perl` | `perl` |
| Ruby | Ruby 2.0 or newer | `ruby` | `ruby` |
| Lua | Lua 5.3 or newer | `lua5.4` | `lua` |
| PHP | PHP 8.0 or newer, pcov | `php-cli php-pcov` | `php-cli php-pecl-pcov`, [from EPEL](#rhel-8-to-10) |
| COBOL | GnuCOBOL, clang, make | `gnucobol clang make` | `gnucobol clang make`, [from EPEL](#rhel-8-to-10) |
| Fortran | gfortran, clang, make | `gfortran clang make` | `gcc-gfortran clang make` |

The RHEL entries for Rust, C# and TypeScript are not tested. Maven projects also need the package `maven`. For the optional AFL++ engine, install `afl++` on Debian or Ubuntu. RHEL has no package for it.

On Ubuntu 22.04, `nodejs` is version 12, which is too old. Install a newer one from [nodejs.org](https://nodejs.org). Ubuntu 26.04 has no `dotnet-sdk-8.0` package, so get .NET 8 from Microsoft.

### Rust

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup toolchain install nightly
```

To use a fixed nightly, set `BHF_RUST_NIGHTLY`, for example to `nightly-2026-06-10`.

### C#

```sh
dotnet tool install --global SharpFuzz.CommandLine
```

bhf finds the tool in `~/.dotnet/tools`, even if that is not on your `PATH`. Harnesses also need the SharpFuzz package in the NuGet cache. [Other languages](languages.md) shows how to put it there.

### TypeScript

Where there is no `esbuild` package, install it with npm:

```sh
sudo npm install -g esbuild
```

bhf also uses the esbuild in your project's `node_modules`.

## RHEL 8 to 10

COBOL needs EPEL, which has GnuCOBOL for RHEL 8 and RHEL 9 but not for RHEL 10:

```sh
sudo dnf install -y epel-release
sudo dnf install -y gnucobol clang make
```

`epel-release` is in the repositories of AlmaLinux and Rocky Linux. On RHEL itself, enable EPEL as your organization allows.

The PHP package for coverage, `php-pecl-pcov`, is in EPEL for RHEL 9 and 10. RHEL 8 has none, and bhf fuzzes PHP there without coverage.

On RHEL 8, the default Node.js and PHP are too old. Choose newer ones before you install them:

```sh
sudo dnf module enable -y nodejs:22 php:8.2
```

For Ada, use the [Docker image](docker.md), Ubuntu or Fedora. RHEL 8 and 10 have no GPRbuild package. On RHEL 9, dnf does not install the GNAT of EPEL, because the system's newer `gcc` replaces it.

Fedora has the packages for Ada, COBOL and PHP coverage in its own repositories.

## RHEL 7

The `clang` of RHEL 7 is too old. Install LLVM 7 from Software Collections:

```sh
sudo subscription-manager repos --enable rhel-server-rhscl-7-rpms
sudo yum install -y curl tar xz gcc gcc-c++ make \
  llvm-toolset-7.0-clang llvm-toolset-7.0-compiler-rt
```

bhf finds it in `/opt/rh`, so you need no `scl enable`. CentOS 7 needs a mirror of the archived repositories.

Install bhf from a [release](../INSTALL.md). The linker of RHEL 7 is too old to build the runtime checks from source.

## Build bhf from source

[INSTALL.md](../INSTALL.md) has the commands. You need rustup, a C compiler as the linker, and `lld` on ARM64 Linux. The first build downloads the Rust version that bhf uses.

A program that you build needs the glibc of your system or a newer one. Use a release if it has to run on older systems.

## macOS

There are no macOS downloads. On Apple Silicon, install the Xcode Command Line Tools and [rustup](https://rustup.rs), then build:

```sh
xcode-select --install
git clone https://github.com/Tarmo-Technologies/bhf.git && cd bhf
cargo build --locked --release -p bhf
./target/release/bhf auto path/to/src --work-dir bhf_work
```

Fuzzing, coverage and the sanitizers work as on Linux. Two things do not:

- There are no [runtime checks](runtime-checks.md) and no fake files or servers.
- `--rss-limit-mb` is not enforced.

For those, run the [Docker image](docker.md) on the Mac.
