# BHF (Build Harness Fuzz)

<div align="center">
  <a href="https://github.com/Tarmo-Technologies/bhf/security/code-scanning"><img src="https://github.com/Tarmo-Technologies/bhf/actions/workflows/github-code-scanning/codeql/badge.svg" alt="CodeQL"></a> <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/rust-1.88%2B-blue" alt="Rust 1.88+"></a> <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-green" alt="License: Apache-2.0"></a>
</div>

bhf is an automated fuzzer and harness generator. Point it at a source tree and it finds the functions that take input, writes and builds a harness for each one, and fuzzes them. Every crash comes with its input, the sanitizer report and a replay command.

It fuzzes Ada, C, C++, Rust, Java, Python, Perl, Go, COBOL, Fortran, C#, JavaScript, TypeScript, Ruby, Lua and PHP, and it works without a network.

## Install

**Linux** (x86-64 and ARM64):

```sh
BASE=https://github.com/Tarmo-Technologies/bhf/releases/latest/download
curl --proto '=https' -LsSf "$BASE/bhf-installer.sh" | sh
curl --proto '=https' -LsSf "$BASE/bhf_runtrace_shim-installer.sh" | sh
curl --proto '=https' -LsSf "$BASE/bhf_cc_intercept-installer.sh" | sh
```

**Windows** (PowerShell):

```powershell
irm https://github.com/Tarmo-Technologies/bhf/releases/latest/download/bhf-installer.ps1 | iex
```

**Docker**, with the compilers for all sixteen languages in the image:

```sh
git clone https://github.com/Tarmo-Technologies/bhf.git && cd bhf
docker build -t bhf:local .
```

Outside Docker, install the compiler or interpreter of each language you want to fuzz. C and C++ need `clang` and `make`, and on Windows the Visual Studio Build Tools too. [Toolchains](docs/toolchains.md) lists the others.

[INSTALL.md](INSTALL.md) covers the signed Linux bundle, hosts without a network, what each release file is for, and building from source.

## First run

Check the setup by fuzzing one function for ten seconds:

```sh
bhf auto path/to/source --work-dir bhf_work \
  --jobs 1 --max-targets 1 --per-target-time 10
```

Then run a full sweep:

```sh
bhf auto path/to/source \
  --work-dir bhf_work \
  --jobs 4 \
  --per-target-time 60 \
  --campaign-time 3600 \
  --max-targets 40 \
  --unsafe-search-and-run-build-commands \
  --force \
  --static \
  --sbom \
  --sloc sloc.txt \
  --debug
```

| Flag | What it does |
|---|---|
| `--jobs 4` | Fuzz four functions at once |
| `--per-target-time 60` | Fuzz each one for 60 seconds |
| `--campaign-time 3600` | Start nothing new after an hour |
| `--max-targets 40` | Stop after 40 functions have been fuzzed |
| `--unsafe-search-and-run-build-commands` | Run the project's own build to get its compiler flags. Use it only on code you trust |
| `--force` | Try again on functions that did not build, with made-up inputs and stubs. These findings are marked low-confidence |
| `--static` | Add static analysis |
| `--sbom` | Write an SBOM |
| `--sloc sloc.txt` | Count the lines of each language |
| `--debug` | Record a backtrace if bhf itself fails |

With Docker, mount the source and a volume for the results:

```sh
docker run --rm --shm-size=2g --cap-add=SYS_PTRACE \
  -v "$PWD":/src:ro -v bhf_work:/work \
  bhf:local auto /src --work-dir /work/run --per-target-time 60
```

[Getting started](docs/getting-started.md) explains how to size a run for your machine, follow it, and resume it.

## Read the results

Open `bhf_work/results/INDEX.md`. It lists the findings with their severity, source location and replay command. `bhf_work/auto/summary.txt` says what was fuzzed, what was not, and why.

To reproduce a finding:

```sh
bhf replay bhf_work/results/findings/<id>
```

It prints `MATCH` when the input causes the same failure again. The same findings are in `results/` as JSON, CSV and SARIF. [Results](docs/results.md) describes every file.

## What else it can do

- **Find bugs that do not crash.** bhf reports when fuzz input reaches a shell command, file path, SQL query or similar. See [runtime checks](docs/runtime-checks.md).
- **Static analysis.** `bhf static-scan` checks source and configuration files without building them. See [static analysis](docs/static-analysis.md).
- **SBOM and CVE matching.** `bhf sbom` lists components and matches them against a CVE database you supply. See [SBOM](docs/sbom.md).
- **Binaries and firmware.** `bhf binary` inspects and fuzzes programs you have no source for. See [binaries](docs/binaries.md).
- **Devices and kernels.** bhf fuzzes code on a board, in an emulator, or in a Linux kernel guest. See [embedded targets](docs/embedded.md) and [Linux kernel](docs/kernel.md).
- **Pull requests.** A GitHub action fuzzes the changed files. See [CI](docs/ci.md).
- **Legacy code.** bhf fuzzes K&R C, Ada 83 and Python 2. Sources from before the C++ standard (pre-C++98) get static analysis and are report-only.

## Documentation

| I want to | Read |
|---|---|
| Install bhf | [INSTALL.md](INSTALL.md), [toolchains](docs/toolchains.md), [Docker](docs/docker.md), [Windows](docs/windows.md), [hosts without a network](docs/offline.md) |
| Run it and read the results | [Getting started](docs/getting-started.md), [results](docs/results.md) |
| Get more of my project to build and fuzz | [`bhf auto`](docs/auto.md) |
| Know what it does with my language | [C and C++](docs/c-cpp.md), [Ada](docs/ada.md), [other languages](docs/languages.md) |
| Look up a command | [Commands](docs/cli.md), or `bhf <command> --help` |
| Find anything else | [All pages](docs/README.md) |

The same pages are in every release archive, so they can be read offline. [RELEASE_NOTES.md](RELEASE_NOTES.md) describes the current release and [CHANGELOG.md](CHANGELOG.md) lists every change.

## Get help

If bhf fails on your project, run `bhf bug-report bhf_work --bundle bhf-bug-report.tar.gz` and attach the archive to an [issue](https://github.com/Tarmo-Technologies/bhf/issues). It leaves out your source and inputs and replaces names and paths with placeholders. Do not send the work directory itself.

Report security problems in bhf privately, as [SECURITY.md](SECURITY.md) describes. To change bhf, start with [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. The binaries link only Apache-2.0, MIT and BSD code. GPL tools such as GNAT and AFL++ run as separate programs when you install them. See [licensing](docs/licensing.md) and [THIRD_PARTY.md](THIRD_PARTY.md).
