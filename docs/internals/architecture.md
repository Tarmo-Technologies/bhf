<!-- SPDX-License-Identifier: Apache-2.0 -->

# Architecture

bhf is a Rust workspace. `crates/cli` builds the `bhf` program and calls the other crates. The code that is compiled or loaded into a harness is in `c_runtime/`, `ada_runtime/` and the other `*_runtime/` directories.

## Follow a run

This is what `bhf auto` does, and where the code is:

1. It parses the sources and lists the functions it could fuzz: `crates/cli/src/auto/discovery.rs` and the `*_parser` crates.
2. It scores them: `crates/target_rank`. See [Target ranking](target-ranking.md).
3. It writes a harness for each: `crates/harness_gen`.
4. It builds the harness. When the compiler reports an error, bhf picks a repair, such as a stub for a missing header, and builds again: `auto/attempt.rs` and `auto/repair.rs`.
5. It fuzzes the harness: `crates/cli/src/fuzz.rs` runs the loop, and `crates/fuzz_engine/builtin` makes the inputs. See [Instrumentation](instrumentation.md) for the coverage.
6. It runs the saved inputs again under other sanitizers, and minimizes one crash for each root cause: `auto/replays.rs`, `auto/minimize_pass.rs` and `crates/replay_min`.
7. It writes the results: `crates/results` and `crates/report`.

Most steps are also commands of their own, such as `bhf generate-harness`, `bhf build` and `bhf fuzz`. They share the code.

## How the languages differ

Ada, C and C++ go through the repair loop in step 4. Rust and Java are built before it, and have no repairs that follow from compiler messages.

The other languages have one file each, `crates/cli/src/auto/<language>_build.rs`. It writes the harness, checks that it compiles or loads, and starts it. Python, Perl, JavaScript, TypeScript, Ruby, Lua, PHP and C# run in one warm interpreter or runtime. Go, COBOL and Fortran are native programs.

All of them speak the same [harness protocol](harness-protocol.md), so the engine does not know the language.

On Linux, bhf also loads `crates/bhf_runtrace_shim` into most harnesses with `LD_PRELOAD`. It provides missing files, sockets and libraries, and reports dangerous calls. Java, C#, JavaScript, TypeScript and cross-compiled harnesses run without it.

## Find the code

Paths are under `crates/`.

| To change | Look in |
|---|---|
| How a language is parsed | `ada_parser`, `c_parser`, `cpp_parser`, `go_parser`, `java_parser`, `perl_parser`, `python_parser`, `rust_parser`, `idl_parser` |
| Old language versions | `lang_profile` |
| Which values a C argument gets | `type_model`, `harness_gen` |
| How Ada source is instrumented | `instrumenter` |
| Stubs and Ada project files | `c_stub_gen`, `stub_gen`, `project_synth`, `fake_corba` |
| How compiler messages are read | `build_classifier` |
| How compilers are found and run | `compiler_adapter`, `probe_gnat_actions` |
| How a build's commands are recorded | `bhf_cc_intercept` |
| Mutation and scheduling | `fuzz_engine/builtin`, `cmplog` |
| Several workers on one target | `multicore_fuzz` |
| The saved inputs and the finding record | `corpus`, `event_log` |
| Runtime checks and the fakes | `bhf_runtrace_shim`, `runtrace_manifest`, `finding_rules` |
| Protocol sessions | `protocol_session`, `iiop` |
| Devices and emulators | `target_transport` |
| Firmware in bhf's own Cortex-M interpreter | `rehost` |
| Scans of a binary | `binary_analysis` |
| Runs of one input under several accounts | `relational` |
| `bhf static-scan` | `static_analysis` |
| `bhf sbom` | `sbom_ingest` |
| Confidence, and how actionable a finding is | `confidence_model`, `actionability` |
| Configuration files | `config`, `project_profile` |
| Policy, audit log and content packs | `governance`. See [Content packs](pack-format.md). |
| The daemon and its job queue | `daemon`, `continuous_daemon`. See [Daemon and scheduler](services.md). |
| Extensions and event collectors | `extension_host`, `runtime_collector`, `bhf_collector_win` |
| Licence checks | `license_policy`, `spdx_check` |

Two crates are left out of the default build and of the releases: `llm_harness_gen`, with the Cargo feature `llm`, and `fuzz_engine/libafl_adapter`, with `libafl-engine`.

## Keep to these rules

- bhf links no GPL or LGPL code. Tools with such a licence, GNAT for example, run as separate programs. `cargo deny` checks the dependencies.
- The same version and source give the same targets, in the same order.
- No model output decides what is a finding. The model commands are only in builds with the `llm` feature.

## Build the documentation site

```sh
python3 scripts/docs/build-site.py --out target/docs-site
```

This renders `docs/` to HTML. It fails on a link to a missing page or heading. A new page must be added to `NAVIGATION` in the script.

The `Docs Site` workflow does the same for each pull request. It publishes the site only if the repository variable `BHF_PAGES_ENABLED` is `true`.
