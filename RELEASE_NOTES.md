<!-- SPDX-License-Identifier: Apache-2.0 -->

# BHF v0.7.1

2026-12-28

- C and C++ functions in a source called `main.c` or `main.cpp` can be fuzzed (#499). A harness that has to include such a source, as for a `static` function, included itself instead and did not build.
- So can every function and method of a C++ file with a `main` of its own (#499). The file was linked beside the harness, which has a `main` too.
- Line coverage of C and C++ targets works with any LLVM release: bhf takes the `llvm-cov` and `llvm-profdata` of the clang that built the harness (#497). A target whose coverage could not be measured is reported with the reason.
- On Windows, a sanitizer report without symbols is resolved with `addr2line` when there is no `llvm-symbolizer` (#500).
- The example workflow for scheduled runs has the permission its SARIF upload needs, and the `coverage` mode of the `bhf-pr` action keeps to `campaign-time`.

### Upgrading

- To fuzz what #499 kept from building, run `bhf auto` with `--resume` on the same work directory: it keeps the targets that 0.7.0 fuzzed and attempts the others again.
- A copy of `bhf-scheduled.example.yml` needs `security-events: write`, and `persist-credentials: false` on its checkouts.
- `install-offline-update.sh` looks for the activation hook at `/usr/local/sbin/bhf-activate`. It still runs one at the earlier default path, with a note; a later release will not.

See the [changelog](CHANGELOG.md#071---2026-12-28) for the full list of changes.

## Previous release: v0.7.0

Released 2026-12-27.

- The builtin engine finds more in the same time. On six C and C++ libraries, with ASan and UBSan and 30 seconds of CPU time each, it reaches 6 to 64% more edges than 0.6.1 at 4 to 27 times as many executions a second, and a harness takes 19 to 66 MB of memory in place of 166 to 502. [The record](docs/validation/2026-12-25-engine-speed-and-coverage.md) has the tables, those against AFL++ and libFuzzer, what the measurements do not say, and what was left out.
- It finds what it missed before: leaks on inputs that reach nothing new, crashes that take more than one input (saved with the command that repeats them), and what lies behind a state that some input leaves the target in.
- Go targets are built with the counters and comparison calls that the Go compiler adds for a fuzzer. Python and JavaScript targets are searched by what they compare, and JavaScript, Python, Lua, Perl and Ruby targets run more inputs a second.
- `bhf auto` builds C and C++ projects from the settings and tasks of VS Code and from CMake presets, and the VS Code extension starts, stops and shows fuzz runs. [The Windows guide](docs/site/windows.md) goes from installing it to a finding.
- On Windows, a cJSON harness went from about 250 to about 48,000 executions a second. `--rss-limit-mb` and Ctrl-C work there.
- `bhf binary fuzz --sandbox auto|firejail|bubblewrap` runs the target in a sandbox (#447). `--sandbox firejail` and `--sandbox bubblewrap` of the other commands ran the harness without one before, while the run's record named it; they do what they say now.
- `bhf ci` with a changed-file scope no longer fails a pull request for stored findings of code that it does not touch (#473).
- The container images install from the 20261226 Ubuntu archive snapshot (#468).

### Upgrading

- `bhf fuzz` has a memory limit by default, a quarter of the available memory between 512 and 8192 MiB, as `bhf auto` has. `--rss-limit-mb 0` turns it off.
- A named sandbox that does not work ends the command. A script that passes `--sandbox firejail` or `--sandbox bubblewrap` on a host without it ran unprotected before and fails now.
- Undefined behaviour ends an input at the first UBSan report, except where a UBSan suppressions file is in use.
- The inputs that a given `--rng-seed` leads to are others than in 0.6.1. A run starts from what earlier runs on the harness saved; `--no-saved-corpus` leaves that out.
- A crashing harness dumps no core. `BHF_CORE_DUMPS=1` brings the dumps back.
- The VS Code extension runs nothing in a workspace that is not trusted, and looks for findings in `bhf_work/results/findings` by default.

See the [v0.7.0 changelog](CHANGELOG.md#070---2026-12-27) for the full list of changes.

## Previous release: v0.6.1

Released 2026-12-22.

This is the first published release of the 0.6 line. The 0.6.0 tag was not published: its container images did not pass the release's vulnerability scan.

- The builtin engine runs several times as many executions a second, with the same mutations and the same coverage feedback. On one core, with ASan and UBSan, a cJSON harness went from about 7,400 to about 58,000 and a zlib harness from about 21,000 to about 81,000, and the rate no longer falls as the corpus's inputs grow. A campaign of a set number of executions from one `--rng-seed` keeps the same queue as in 0.5.0.
- Ada, Python, Ruby, Perl, PHP and Lua harnesses run two to nine times as many executions a second, a Java harness a fifth more and a Go harness a quarter more. Harnesses pick up the faster drivers and coverage agents when they are next built.
- A long campaign holds on to less memory, and a campaign of an Ada harness no longer fills the disk with its event log.
- The `covered-lines.txt` of a Python, Ruby, Perl, PHP or Lua campaign lists every line the campaign ran; a re-run of one input used to overwrite it.
- Where the sandbox is firejail (bubblewrap cannot make a user namespace on Ubuntu 24.04 by default), a harness that crashes is seen to crash, a replay runs with the runtrace shim, and harnesses start under a debug build of the shim.
- `scripts/package-offline-update.sh` builds one signed package with the native distribution and the `bhf:<version>` image for an air-gapped host, with an installer that verifies and activates it (#471).
- `serde_json` is updated to 1.0.157 for RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659, and the container images install from the 20261222 Ubuntu archive snapshot, which carries the fixed glibc, binutils, GCC, git, Python and expat packages, with Go 1.27.5, Node 24.24.0 and Maven 3.10.3 in the all-language image (#468).

See the [v0.6.1 changelog](CHANGELOG.md#061---2026-12-22) for the full list of changes.

## Previous release: v0.5.0

Released 2026-11-23.

- Native Windows clang C/C++ harnesses run ASan and UBSan together by default. Explicit ASan and UBSan selections work, while sanitizer runtimes unavailable on Windows are refused before a campaign starts and are reported as unmeasured.
- Native Windows C/C++ harnesses no longer require a POSIX shell beside GNU make. The documented Chocolatey make setup now builds, fuzzes, packages, and reproduces ASan and UBSan findings from a regular PowerShell or cmd environment.

See the [v0.5.0 changelog](CHANGELOG.md#050---2026-11-23) for the full list of changes.

## Previous release: v0.4.0

Released 2026-11-20.

- Native Windows support now includes Rust, Fortran, COBOL, and interpreted language toolchains. BHF also builds natively from source on Apple Silicon Macs.
- The README links to the installation instructions and user guides. The component archives include the guides, examples, and schemas so the links work offline. Start with [INSTALL.md](INSTALL.md) and the [documentation index](docs/site/index.md).
- Short and long help wrap to the terminal width. Each command lists global options after its own, and `--profile` applies to each invocation and its workers.
- The VS Code and GNAT Studio integrations look for findings in `results/findings` by default. `bhf sloc` reports TypeScript and JavaScript separately.
- `bhf ci` combines an explicitly requested failure gate with the policy result. `bhf auto --resume --no-discovery-cache` still rechecks targets whose source files changed.
- `bhf binary fuzz` supports only `--sandbox none`. It rejects other sandbox modes before launching the target (#447).

See the [v0.4.0 changelog](CHANGELOG.md#040---2026-11-20) for the full list of changes.

## Previous release: v0.3.0

Released 2026-10-05.

- The default CLI and daemon builds leave out LLM connectivity; build with the `llm` feature to include it.
- Native and container installers share language names, aliases, and dependency selection. `all` selects sixteen languages; an empty language selection or combining `all` with named languages is rejected before installation.
- Windows C/C++ default runs locate Clang's ASan DLL automatically. The driver reports unhandled exceptions and lets exceptions handled by ASan or the target continue.
- When every attempted fuzz pass fails, `auto` keeps the runtime error in `auto/run.json`. A run with no successful target and no finding exits nonzero.
- Persistent-harness waits and RedQueen setup honor the fuzz-pass budget. Timeout cleanup terminates the harness process group, so a descendant cannot hold an output pipe open and stall the campaign after its deadline.
- README and CLI help show a one-target first run, compiler prerequisites, and the findings and blocked-target reports. Offline installation verifies the complete archive before extraction and needs an operator trust policy (`install.sh --trust-policy`, see [INSTALL.md](INSTALL.md)).
- `bhf auto` keeps at most 64 MiB of corpus per target (`--max-corpus-mb`) and stops starting targets when the work directory reaches 4 GiB (`--max-work-dir-mb`). `bhf clean <work-dir> --compact` keeps findings and replay evidence. `--resume` reuses completed targets when the source, build context, and harness options are unchanged.
- The default container includes all sixteen supported languages without LLM integration. `--languages` narrows a run; `--flavor core` or `--flavor ada` selects a smaller image. Validation sweeps start only under the `validation` Compose profile.
- Each container profile passes its acceptance run as non-root, on a read-only filesystem, with no network. The Java coverage agent ships prebuilt; Maven, Gradle, Cargo and MSBuild project builds need `--run-untrusted` and use staged dependency caches.
- One release path produces the binary, source and image identity records, a compiler-backed Cargo inventory, a whole-image scan, the corresponding sources, and an authenticated offline handoff. Packaging stops when acceptance evidence has failed or is stale.
- The release campaign over 100 projects measured 98 on the original release candidate; the two that timed out were measured by reruns after the fix. [`evidence/v0.3.0/README.md`](evidence/v0.3.0/README.md) describes the evidence archive.
- [Running bhf in Docker](docs/site/docker.md) lists the deployment profiles and the tested limits of Windows collectors, private Rust, RTOS emulation, and physical hardware.

## Previous release: v0.2.34

Released 2026-10-01.

This release teaches `bhf binary scan` to look inside Debian packages, makes the `afl-qemu` binary-fuzz engine honor its timeout and expose a memory limit, and adds AFL++ binary-only (QEMU/Frida) modes to `bhf fuzz`. Existing invocations behave as before.

### `binary scan` recurses into `.deb` packages and tar archives

A Debian `.deb` is an `ar` archive whose payload lives in a compressed `data.tar.*` member. `bhf binary scan` recognized the outer `ar` container but never decoded that member, so scanning a `.deb` that contained one ELF reported `0 files inventoried`.

The scan now decompresses `data.tar.*` / `control.tar.*` members (gzip, xz, and zstd), walks the tar, and inventories each contained binary with nested-container provenance recorded in its path, for example `pkg.deb!data.tar.zst!usr/bin/foo` (the containing archive is its `container_path`, the in-tar path its `member_name`). The decoders are pure Rust (`flate2`'s `rust_backend`, `lzma-rs`, `ruzstd`), so no external `tar` / `dpkg` is required and the RHEL 7, Windows MSVC, and cross build matrices stay free of a C toolchain. Decompression is size-capped (`--max-bytes`, otherwise 1 GiB) and nesting is depth-bounded, so a decompression or recursion bomb is skipped instead of exhausting memory. Tar entry paths are used only as in-memory labels; nothing is written to disk.

### `binary fuzz --engine afl-qemu`: real timeout, child memory limit

`bhf binary fuzz --engine afl-qemu` documented `--timeout-ms` as the per-execution timeout but never passed it to `afl-fuzz`, so the mutation campaign auto-calibrated its own timeout while only the crash-replay oracle honored the flag. `--timeout-ms` is now threaded to `afl-fuzz` as `-t`, so the campaign and the replay oracle share one policy.

A new `--mem-mb <MiB|none>` flag sets the AFL child memory limit (`afl-fuzz -m`). It defaults to `none` because QEMU mode maps a large virtual address space and a tight cap aborts the campaign before a testcase is preserved. Both effective limits are recorded in the run-provenance JSON.

### `bhf fuzz --engine afl++`: QEMU/Frida binary-only modes

`bhf fuzz --engine afl++` could only drive a compile-time-instrumented harness, so a stripped, source-less library the harness `dlopen`s got no coverage. Three new flags expose AFL++'s binary-only execution:

- `--afl-mode native|qemu|frida` — `native` (default) keeps compile-time instrumentation byte-for-byte; `qemu` runs the target under AFL++ QEMU mode (`afl-fuzz -Q`) and `frida` under Frida mode (`-O`), adding coverage inside the dependency without rebuilding it.
- `--afl-path DIR` — point at an AFL++ install that is not on `PATH`; sets `AFL_PATH` and locates `afl-fuzz`, so QEMU/Frida mode finds `afl-qemu-trace` / `afl-frida-trace.so`.
- `--afl-inst-range RANGE` (repeatable) — scope binary-only instrumentation to a module or address range, joined into `AFL_QEMU_INST_RANGES` / `AFL_FRIDA_INST_RANGES`.

The effective mode, path, and ranges are recorded in `run.json`. The [CLI reference](docs/site/cli.md) lists the new flags of all three commands.

### Maintenance

- The `bhf_runtrace_shim` LD_PRELOAD interposer compiles under rustc 1.99, which made `invalid_runtime_symbol_definitions` deny-by-default and flagged the shim's standard fixed-arity `open(path, flags, mode_t)` override.
- The `bhf PR` dogfood workflow passes when a change has no auto-harnessable targets. A build, link or runtime failure, a panic, or a confirmed finding still fails it.
- The `cargo-minor-and-patch` dependency group was bumped (including `thiserror` 2.0.21).

### Upgrading

No configuration change is required.
