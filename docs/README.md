<!-- SPDX-License-Identifier: Apache-2.0 -->

# BHF documentation

New to bhf? Read the [README](../README.md), then [Getting started](getting-started.md). You need the other pages only when you have the question they answer.

## Install

| Page | Read it to |
|---|---|
| [INSTALL.md](../INSTALL.md) | Install a release, or build from source |
| [Toolchains](toolchains.md) | Install the compilers and interpreters for your languages |
| [Docker](docker.md) | Run bhf in a container |
| [Windows](windows.md) | Set up bhf on Windows, with Visual Studio or VS Code projects |
| [Hosts without a network](offline.md) | Bring everything along, and update it later |

## Run

| Page | Read it to |
|---|---|
| [Getting started](getting-started.md) | Do a first run, size a sweep, follow and resume it |
| [`bhf auto`](auto.md) | Get more targets to build, choose targets, look up an option |
| [Results](results.md) | Understand a finding, reproduce it, compare two runs |
| [CI](ci.md) | Fuzz pull requests |
| [Commands](cli.md) | See every command |

## Languages

| Page | Read it to |
|---|---|
| [C and C++](c-cpp.md) | Give bhf your build, and see which parameters it can fill |
| [Ada](ada.md) | Fuzz Ada code with GNAT |
| [Other languages](languages.md) | See what bhf does for each of the other thirteen |
| [Your own harness](custom-harness.md) | Use a C or C++ harness you wrote, such as a libFuzzer one |
| [For libFuzzer users](libfuzzer.md) | Find the bhf option for a libFuzzer option |

## Checks

| Page | Read it to |
|---|---|
| [Sanitizers](sanitizers.md) | Choose and tune sanitizers |
| [Runtime checks](runtime-checks.md) | Find injection and file-access bugs, and fake files and servers |
| [Static analysis](static-analysis.md) | Scan without building |
| [SBOM and CVEs](sbom.md) | List components and match them against known vulnerabilities |
| [Differential fuzzing](differential.md) | Find inputs on which two versions behave differently |

## Binaries and devices

| Page | Read it to |
|---|---|
| [Binaries and firmware](binaries.md) | Fuzz a program without its source |
| [Embedded targets](embedded.md) | Fuzz on a board or in an emulator |
| [Board bring-up](hil-bringup.md) | Connect a physical board step by step |
| [Cross-compilation](cross-compilation.md) | Build for another processor and replay under QEMU |
| [Linux kernel](kernel.md) | Fuzz drivers and system calls |

## Integrations

| Page | Read it to |
|---|---|
| [Editors](editors.md) | Use bhf from VS Code or GNAT Studio |
| [Daemon and MCP](daemon.md) | Drive bhf over JSON-RPC or MCP |
| [LLM assistance](llm.md) | Let a language model suggest harnesses and seeds |
| [Extensions](extensions.md) | Add your own resources, profiles or tools |

## Compliance

| Page | Read it to |
|---|---|
| [Licensing](licensing.md) | See what is linked and what runs as a separate program |
| [Accreditation notes](ato.md) | Answer security-review questions about bhf |

## For people who change bhf

[CONTRIBUTING.md](../CONTRIBUTING.md) has the build, the tests and the checks. The pages in `internals/` explain how bhf works: [architecture](internals/architecture.md), [instrumentation](internals/instrumentation.md), [target ranking](internals/target-ranking.md), [harness protocol](internals/harness-protocol.md), [daemon and scheduler](internals/services.md), [content packs](internals/pack-format.md), [releasing](internals/releasing.md) and [CI acceptance](internals/ci-acceptance.md).

## Studies

[Studies](studies/README.md) gives each result in one line.

| Page | Read it to |
|---|---|
| [Other fuzzers](studies/comparison.md) | Compare bhf with libFuzzer, AFL++, cargo-fuzz and Jazzer on planted bugs |
| [Engine benchmarks](studies/engine-comparison.md) | Compare the engines with the same harness |
| [Expert harnesses](studies/harness-parity.md) | Compare generated harnesses with hand-written ones |
| [500 projects](studies/sweep-500.md) | See how much builds without any setup |
| [Static analyzers](studies/sast-comparison.md) | Compare the static analysis with other tools |
