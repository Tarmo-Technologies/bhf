<!-- SPDX-License-Identifier: Apache-2.0 -->

# bhf auto

`bhf auto` finds the functions in a source tree that take input, writes a harness for each, builds and fuzzes them, and writes a report.

```sh
bhf auto path/to/src --work-dir bhf_work --per-target-time 60
```

Findings are in `bhf_work/results/INDEX.md`. What was fuzzed and what was not is in `bhf_work/auto/summary.txt`. For a full sweep with sizing advice, see [Getting started](getting-started.md).

## Common tasks

```sh
# See what would be fuzzed, best candidates first
bhf auto path/to/src --list-targets

# Check the plan, the toolchains and the config without building
bhf auto path/to/src --work-dir bhf_work --dry-run

# Fuzz one function, or the functions of one file
bhf auto path/to/src --work-dir bhf_work --target parse_header
bhf auto path/to/src --work-dir bhf_work --target-file src/parser.c

# Only some languages
bhf auto path/to/src --work-dir bhf_work --languages c,cpp

# Start from real input files
bhf auto path/to/src --work-dir bhf_work --seed-dir path/to/samples

# Continue a stopped run
bhf auto path/to/src --work-dir bhf_work --resume
```

Each target is fuzzed in up to three passes that share `--per-target-time`. They differ in what the target gets when it opens a file, a device or a socket that bhf fakes:

| Pass | A fake file or socket returns |
|---|---|
| `empty` | End of file |
| `rng` | Random bytes |
| `fuzz_driven` | Bytes of the fuzz input |

`--single-pass` runs only the last one and gives it the whole time. Faked resources are Linux only. [Runtime checks](runtime-checks.md) has the details.

## Limit a run on a large tree

By default bhf fuzzes every candidate it finds, and a large tree can have thousands. These flags bound the run:

| To limit | Use |
|---|---|
| How many targets are fuzzed | `--max-targets N` |
| How many candidates are tried, built or not | `--max-attempts N` |
| The time of the whole sweep | `--campaign-time SECONDS` |
| The time per target | `--per-target-time SECONDS`, `--per-target-finding-count N` |
| Time spent on builds that keep failing | `--max-repair-rounds 3` |
| Memory | `--jobs`, `--rss-limit-mb` |
| Disk | `--max-work-dir-mb`, `--max-corpus-mb` |

A triage sweep over a very large tree:

```sh
bhf auto path/to/src --work-dir bhf_work \
  --max-targets 500 --campaign-time 3600 \
  --single-pass --max-repair-rounds 3 --jobs 2
```

With `--campaign-time` alone, the best-ranked targets run first until the time is spent. Add `--min-target-time` to divide the budget evenly. For example, with 100 candidates, `--campaign-time 600 --min-target-time 30` gives each of the 20 best targets 30 seconds.

Some limits are environment variables. bhf prints a warning that names the variable when it reaches one of them.

| Variable | Limits |
|---|---|
| `BHF_MAX_SOURCE_FILE_BYTES` | The largest source file discovery reads |
| `BHF_MAX_FILE_BYTES` | The largest source file static analysis reads |
| `BHF_MAX_CORPUS_ENTRIES` | Corpus entries per target |
| `BHF_MAX_MEMORY_KB` | Memory of static analysis |
| `BHF_STATIC_JOBS` | Threads of static analysis |

## Discovery

`--list-targets` prints the candidates with their file, line and language. If a function you want is missing, its directory was probably skipped.

### Directories bhf skips

bhf skips code that is usually not the project's library, and prints what it left out. To keep a directory, name it with `--include-dir`. To skip another, use `--exclude-dir`:

```sh
bhf auto path/to/src --work-dir bhf_work --include-dir tools --exclude-dir legacy
```

Skipped by default, in any letter case:

- tests: `t`, `test`, `tests`, `testing`, `testsuite`, `test-suite`, `unittest`, `unittests`, `gtest`, `googletest`, `spec`, `specs`, `regress`, and names that contain `test`
- fuzzing code: `fuzz`, `fuzzing`, `fuzzer`, `fuzzers`, `ossfuzz`, `oss-fuzz`, and names that contain `fuzz`
- examples: `example`, `examples`, `sample`, `samples`, `demo`, `demos`, `snippet`, `snippets`, `playground`, `sandbox`
- benchmarks and research: `benchmark`, `benchmarks`, `bench`, `benches`, `perf`, `research`, `experimental`, `experiments`
- programs and tools: `tool`, `tools`, `dev-tools`, `devtools`, `dev_tools`, `program`, `programs`, `bin`, `cli`, `app`, `apps`, `script`, `scripts`
- third-party code: `contrib`, `third_party`, `thirdparty`, `third-party`, `3rdparty`, `3rd_party`, `vendor`, `vendored`, `extern`, `external`, `deps`, `dependencies`, `subprojects`
- documentation: `doc`, `docs`, `documentation`
- source files named like a test, such as `test_foo.c` or `foo_test.cc`

These names are not skipped inside `src/main/java`, `src/main/kotlin`, `include/<name>/` and `inc/<name>/`, where they are package names.

bhf never looks in `.git`, `target`, `build`, `node_modules`, `bhf_work`, `harnesses`, `generated_harnesses` or the work directory.

### Languages and file extensions

| Extension | Language | Candidates |
|---|---|---|
| `.ads`, `.adb` | Ada | subprograms |
| `.c` | C | functions |
| `.h` | C or C++, by content | functions |
| `.cpp`, `.cc`, `.cxx`, `.C`, `.hpp`, `.hh`, `.hxx` | C++ | functions and methods |
| `.rs` | Rust | functions and methods |
| `.java` | Java | methods |
| `.py` | Python | functions and methods |
| `.pl`, `.pm` | Perl | subs |
| `.go` | Go | functions and methods |
| `.cob`, `.cbl`, `.cobol`, `.cble` | COBOL | programs with a byte-buffer `USING` parameter |
| `.f`, `.for`, `.f77`, `.f90`, `.f95`, `.f03`, `.f08` | Fortran | procedures with a character argument |
| `.cs` | C# | public methods that take bytes, a string or a stream |
| `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts` | JavaScript, TypeScript | exported functions, and public methods of exported classes |
| `.rb` | Ruby | methods that take input |
| `.lua` | Lua | functions that take input |
| `.php` | PHP | functions and public methods that take input |

### Harnesses your project ships

bhf also fuzzes harnesses the project already has, before the generated ones and with their own seeds. It looks for them in test and `fuzz` directories too.

| Harness | Found as |
|---|---|
| Go fuzz test | `func FuzzXxx(f *testing.F)` in a `_test.go` file |
| Atheris | The function passed to `atheris.Setup`. Atheris itself is not needed |
| OSS-Fuzz | The fuzzers of a `bhf project import-ossfuzz` in the same work directory |

A C or C++ `LLVMFuzzerTestOneInput` is fuzzed only when you ask for it, or when the tree has no other target. If it is in a skipped directory such as `fuzz/`, keep that directory too:

```sh
bhf auto path/to/src --work-dir bhf_work --include-dir fuzz --target LLVMFuzzerTestOneInput
```

To write your own, see [Custom harnesses](custom-harness.md).

## When targets do not build

Most C, C++ and Ada trees need some help. Try these steps in order, and add `--resume` to each new run to keep what already worked.

### Read the reason

The run ends with a list of next steps. Two files have the rest:

- `auto/summary.txt` counts the outcomes.
- `auto/missing-deps.txt` lists the missing headers, libraries, packages and tools, with a hint on how to get each one.

`auto/run.json` has the full reason for each target in `targets[].outcome.reason`.

| Outcome | What to do |
|---|---|
| `failed_build` | Give bhf the compile flags and dependencies, as shown below |
| `skipped: could not auto-harness` | bhf has no way to make an argument. Use `--force` or write a [custom harness](custom-harness.md) |
| `skipped: toolchain not installed` | Install the tool that the reason names |
| `needs --run-untrusted` | Allow the build to run project code |
| `refused: a path or flag cannot be quoted safely` | Rename the path that holds a character such as `$` or `#` |
| `unrecoverable_link` | Install the missing library |
| `not fuzzed: sanitizer runtime cannot start here` | Use another compiler, or `--sanitizers none` |
| `built, NOT entered` | The harness runs but never calls the target. The reason says what stopped it |
| `built+fuzzed (STUB-ONLY)` | Add the real dependency sources. The run tested empty stand-ins |

### Give bhf the compile flags

bhf reads these by itself and runs nothing to do so:

- a `compile_commands.json` in the source root, or in a build directory such as `build/` or `out/`
- a Visual Studio solution
- the VS Code C/C++ settings and CMake presets

If your tree has none of them, let bhf run the project's build and record the compiler calls. These flags execute code from the tree.

```sh
# CMake, Meson, Make, autotools, Ninja, Bazel or SCons
bhf auto path/to/src --work-dir bhf_work --probe-build

# Any other build
bhf auto path/to/src --work-dir bhf_work --build-command "./build.sh --target lib"

# Let bhf find the build script
bhf auto path/to/src --work-dir bhf_work --unsafe-search-and-run-build-commands
```

The build runs in a copy or a separate build directory under `bhf_work/probe/`, so the tree is not changed. It runs under `bwrap` or `firejail` if one is installed.

### Add headers, sources and packages

Point bhf at headers and sources outside the tree:

```sh
bhf auto path/to/src --work-dir bhf_work \
  --extra-include /opt/libfoo/include \
  --extra-source /opt/libfoo/src/foo.c
```

To collect everything that is missing in one run without fuzzing, use `--deps-only` and read `auto/missing-deps.txt`. `--install-deps` then tries to install it with `apt-get` and `alr`. [Offline use](offline.md) shows how to stage dependencies on a host without a network.

### Let builds run project code

Cargo build scripts, MSBuild targets, Maven and Gradle all execute code from the project. bhf does not start such a build unless you allow it:

```sh
bhf auto path/to/src --work-dir bhf_work --run-untrusted
```

Without the flag, Rust and C# targets are not fuzzed, and Java is built with plain `javac`. Builds run as your user, so use a container for code you do not trust.

### Change the compiler or the C++ standard

bhf uses `clang` and `clang++`. Use `--cc gcc --cxx g++` for code that needs GCC.

On a C++ dialect error, bhf retries with older standards down to `gnu++11`. Use `--cxx-std` for anything else, such as `--cxx-std c++03`.

### Know what bhf made up

If a header, type, macro or symbol is missing, bhf writes a stand-in so that the target can build. This happens without `--force`. The run prints how many targets were built that way, and their findings get low confidence. Supply the real files listed in `auto/missing-deps.txt` and run again.

A target marked `STUB-ONLY` called almost nothing but stand-ins. Do not read "no findings" there as a good result.

`--no-stubs` turns the stand-ins off.

### Force the rest

`--force` adds a second phase for the targets that did not fuzz. bhf then passes invented values for opaque pointers, callbacks and unknown types, and stubs every undefined symbol.

```sh
bhf auto path/to/src --work-dir bhf_work --resume --force
```

Treat a crash in such a target as a lead, because the invented value may have caused it. bhf marks the findings of a target with an invented argument as `forced`, with low severity and confidence.

The second phase does not start when you pressed `q`, when `--max-targets` is already met, or when the time or disk limit is used up.

## Seeds

Give bhf real input files to start from:

```sh
bhf auto path/to/src --work-dir bhf_work \
  --seed-dir path/to/samples --seed-file crash-from-the-field.bin
```

Without these flags, bhf takes up to 64 files of at most 256 KiB from the tree's own test, example and corpus directories. `auto/seeds.json` lists every seed a run used.

Each target keeps the inputs that reached new code in `corpus/<id>/queue/`. The next run in the same work directory starts from them.

For a structured text format, give a grammar. Each rule maps a name to its alternatives, `{NAME}` refers to another rule, and generation starts at `START`:

```json
{
  "START": ["{PAIR}", "{PAIR};{START}"],
  "PAIR": ["{KEY}={VALUE}"],
  "KEY": ["id", "name"],
  "VALUE": ["0", "-1", "aaaa"]
}
```

```sh
bhf auto path/to/src --work-dir bhf_work --grammar grammar.json
```

## Outputs

```
<work>/
├── auto/
│   ├── run.md                      # every target: outcome, speed, coverage
│   ├── run.json                    # the same for scripts
│   ├── summary.txt                 # the summary printed at the end
│   ├── seeds.json                  # the seeds the run used
│   ├── missing-deps.json           # missing dependencies for scripts
│   ├── missing-deps.txt            # missing dependencies to read
│   ├── blockers.json               # (when targets were not fuzzed) causes, with counts
│   ├── bug-report.md               # (when bhf could not handle a target)
│   └── bug-report.json             # (when bhf could not handle a target)
├── harnesses/<id>/                 # harness source, Makefile, binary, result.json
├── corpus/<id>/queue/              # inputs that reached new code
├── fuzz_runs/<id>-latest.json      # statistics of the last fuzz pass
├── discovery-cache.json            # the target list a re-run reuses
├── sbom/                           # (when --sbom is given)
└── results/
    ├── INDEX.md                    # start here
    ├── findings.json
    ├── findings.csv
    ├── findings.sarif
    ├── manifest.json               # the commands and tools that wrote results/
    ├── attestation.json            # SHA-256 digests of the files in results/
    ├── coverage/<id>/              # lcov.info, html/, functions.txt, blockers.txt
    └── findings/<finding-id>/      # one finding: input, log, replay script
```

[Results](results.md) explains the files in `results/`. Useful fields of `auto/run.json`:

| Field | Holds |
|---|---|
| `summary` | Counts of all outcomes |
| `targets[].outcome.outcome` | The outcome, such as `built_and_fuzzed` or `failed_build` |
| `targets[].outcome.reason` | Why a target was not fuzzed |
| `targets[].outcome.passes[]` | Executions, coverage edges and findings of each pass |
| `targets[].stub_execution.stub_only` | `true` when the target ran almost only stubs |
| `targets[].fidelity` | The sanitizers that checked the target |
| `needed_for_build` | What bhf made up or could not find |

## Corpus replays after the sweep

After fuzzing, bhf runs each target's corpus again in other builds. It looks for reads of uninitialized memory with MSan, data races with TSan, high memory use, and use of files, processes or the network. It also measures line coverage.

To look at the coverage of a C or C++ target, open `results/coverage/<id>/html/index.html`. `blockers.txt` beside it lists the comparisons that no input passed, with the value each one wants. Add those values to a seed to get further. The report needs `llvm-cov` and `llvm-profdata` of the same LLVM version as your clang.

With `--campaign-time`, the replays get up to a quarter of that budget, between 10 seconds and 2 minutes. bhf prints what it could not replay. Run again with `--resume` to replay the rest.

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | At least one target built and ran, or there is a finding. Also `--dry-run` and `--list-targets` |
| 1 | Candidates were found but none built and ran, or bhf stopped on an error |
| 2 | No candidates discovered, the path does not exist, or a flag or config value was refused |
| 3 | Harnesses built, but the sanitizer runtime does not start on this host. Use `--sanitizers none` or another compiler |

Findings do not change the exit code. To fail a build on findings, use [`bhf ci`](ci.md).

## Run again in the same work directory

| You want to | Do |
|---|---|
| Continue a stopped run | Add `--resume` |
| Fuzz everything again with the saved corpus | Run the same command |
| Retry only what failed, with guesses | Add `--resume --force` |
| Free disk space and keep the results | `bhf clean bhf_work --compact` |
| Delete all of bhf's output | `bhf clean --all bhf_work` |

`--resume` fuzzes a target again when its source file changed. It retries every target when the build settings changed. Targets that lacked a toolchain or `--run-untrusted` are always retried.

A work directory belongs to one source tree. If you use it with another tree, bhf first moves the old contents to `bhf_work/archived/`.

## Config file

Put options you always use in a TOML file. bhf loads `.bhf.toml` from the source root, or the file you pass with `--config`. Flags on the command line win. Relative paths start at the config file.

```toml
per-target-time = 120
max-targets = 40
languages = ["c", "cpp"]
exclude-path = ["src/legacy"]
extra-include = ["../deps/include"]
```

Only these keys exist, and each is spelled like its flag:

- Limits: `per-target-time`, `max-targets`, `jobs`, `rss-limit-mb`, `max-work-dir-mb`, `max-corpus-mb`, `max-len`, `timeout`, `deadline`
- Build: `cxx-std`, `extra-include`, `extra-source`, `project`, `ada-deps`, `vscode-config`, `vscode-import = false`
- Selection and fuzzing: `languages`, `exclude-path`, `passes`, `force`, `rust-private`, `engine`, `sanitizers`, `nonblocking`, `cxx-expected-exception`, `grammar`, `seed-file`, `seed-dir`, `seed-mining = false`
- Only with `--config`: `build-command`, `run-untrusted`, `unsafe-search-and-run-build-commands`, `probe-build`, `msbuild-evaluate`, `winafl-path`, `dynamorio-path`, and the tables `[toolchain]`, `[toolchain.ada]` and `[cross.<guard>]`

The other flags have no key. An unknown key is an error.

The keys of the last group start programs. bhf ignores them in a `.bhf.toml` that it found in the tree, and says so.

The toolchain tables set the compilers for every harness. `bhf build --config` reads them too.

```toml
[toolchain]
cc = "aarch64-linux-gnu-gcc"
cxx = "aarch64-linux-gnu-g++"
sysroot = "/opt/sdk/sysroot"
defines = ["BOARD=3"]
runner = "qemu-aarch64"
runner-args = ["-L", "/opt/sdk/sysroot"]

[toolchain.ada]
prefix = "aarch64-linux-gnu"
runtime = "light"
switches = ["-O1"]
```

| Table | Keys | Flags with the same meaning |
|---|---|---|
| `[toolchain]` | `cc`, `cxx`, `cflags`, `cxxflags`, `ldflags`, `sysroot`, `runner` | The same names |
| `[toolchain]` | `defines`, `include-dirs`, `target`, `runner-args` | `--define`, `--toolchain-include`, `--target-triple`, `--runner-arg` |
| `[toolchain.ada]` | `prefix`, `target`, `runtime`, `gprbuild`, `gnat`, `switches` | `--ada-prefix`, `--ada-target`, `--ada-runtime`, `--ada-gprbuild`, `--ada-gnat`, `--ada-switch` |
| `[toolchain.ada]` | `probe-backend` | `--probe-backend` |

A `runner` is required when the host cannot run what the compiler builds. [Cross-compilation](cross-compilation.md) explains the runner and the `[cross.<guard>]` tables.

## Flags

### Output

| Flag | Default | Purpose |
|---|---|---|
| `--work-dir <DIR>` | `bhf_work` | Where everything is written. Keep it outside the source tree |
| `--config <PATH>` | `.bhf.toml` in the tree | Read options from this [config file](#config-file) |
| `--dry-run` | off | Print the plan, the toolchain check and the build advice, then exit |
| `--list-targets` | off | Print the ranked targets, then exit |
| `--verbose`, `-v` | off | Print why each target failed and what was repaired |
| `--debug` | off | Record backtraces when bhf itself fails, and always write `auto/bug-report.md` |
| `--sbom` | off | Write an SBOM and VEX files to `<work>/sbom/`. See [SBOM](sbom.md) |
| `--sloc <FILE>` | none | Write line counts per language. A relative path is placed in `<work>/auto/`, and `.json` selects JSON |
| `--mode <reporting\|attacking>` | `reporting` | `attacking` fuzzes attacker-reachable code and dangerous sinks first |
| `--profile <PROFILE>` | `strict-permissive` | License profile that decides which external tools may run. See [Licensing](licensing.md) |
| `--list-fakes` | off | Print the resources bhf can fake, then exit |

### Time and resources

| Flag | Default | Purpose |
|---|---|---|
| `--per-target-time <SECS>` | `60` | Fuzz time of each target, shared by its passes |
| `--campaign-time <SECS>` | none | Start no new target after this time. Discovery is not counted. It stops after half of this time, or 30 seconds if that is longer |
| `--min-target-time <SECS>` | none | With `--campaign-time`: divide the budget evenly, but give no target less than this |
| `--max-targets <N>` | none | Stop once N targets reached the fuzz phase. Targets that do not build are skipped and others take their places |
| `--max-attempts <N>` | none | Stop after N candidates were inspected, fuzzed or not |
| `--per-target-finding-count <N>` | none | Leave a target once it has N different findings |
| `--iterations <N>` | none | Limit each pass to N executions |
| `--passes <SET>` | `empty,rng,fuzz` | The passes to run, in this order |
| `--single-pass` | off | Same as `--passes fuzz` |
| `--jobs <N>`, `-j` | half the host's cores, at most 8 | Targets built and fuzzed at once |
| `--workers-per-target <N>` | `1` | Fuzz processes per target. They share their corpus |
| `--rss-limit-mb <MB>` | a quarter of free memory, 512 to 8192 | Memory of one fuzzed process. An input that needs more is a finding. `0` removes the limit |
| `--timeout <DUR>` | `10s` | Stop an execution after this time. If the input hangs again on a retry, it is a finding |
| `--deadline <DUR>` | off | Report inputs that take longer than this, such as `50ms`. Must be below `--timeout` |
| `--max-work-dir-mb <MiB>` | `4096` | Start no new target once the work directory is this large. `0` removes the limit |
| `--max-corpus-mb <MiB>` | `64` | Corpus size per target |
| `--total-time <SECS>` | none | Deprecated name of `--per-target-time` |

### Which targets

| Flag | Default | Purpose |
|---|---|---|
| `--languages <LIST>`, `--lang` | all found | `ada`, `c`, `cpp`, `rust`, `java`, `python`, `perl`, `go`, `cobol`, `fortran`, `csharp`, `javascript`, `typescript`, `ruby`, `lua`, `php` |
| `--target <NAME>` | all | A function by its full name, bare name or suffix such as `Class::method`. Repeatable |
| `--target-file <PATH>` | all | Only the functions in this file. Repeatable |
| `--harness-id <ID>` | all | Only the target with this ID from an earlier report. Repeatable |
| `--exclude <LIST>` | none | Leave out `tests`, `tools` or `examples` |
| `--exclude-path <TEXT>` | none | Leave out paths that contain this text. Repeatable |
| `--exclude-dir <NAME>` | none | Skip directories with this name. Repeatable |
| `--include-dir <NAME>` | none | Keep directories with this name that bhf [skips by default](#directories-bhf-skips). Repeatable |
| `--preprocess <auto\|always\|never>` | `auto` | Resolve `#if` in C and C++ before looking for functions. `auto` does it for files with many conditionals |
| `--rust-private` | off | Also fuzz private Rust functions, in a copy of the crate. Needs `--run-untrusted` |

### Resume and caching

| Flag | Default | Purpose |
|---|---|---|
| `--resume` | off | Keep finished targets and run the rest |
| `--discovery-cache <PATH>` | `<work>/discovery-cache.json` | Keep the target list in this file |
| `--fresh-discovery` | off | Search for targets again even if the sources did not change |
| `--no-discovery-cache` | off | Neither read nor write the cache |
| `--reuse-legacy-corpus` | off | Keep using a corpus written by an old bhf release. By default it is moved to `corpus-legacy/` |
| `--reuse-discovery` | off | Deprecated, no effect |

### Build recovery

| Flag | Default | Purpose |
|---|---|---|
| `--probe-build` | off | Run the project's own build to learn its flags. Executes project code |
| `--build-command <CMD>` | none | Run this build command to learn the flags. Executes it through the shell |
| `--unsafe-search-and-run-build-commands` | off | Find the build script and run it. Also turns on `--run-untrusted`. Only for sources you trust |
| `--run-untrusted` | off | Allow builds that run project code: Rust, C#, Maven, Gradle, Ada. Without it such targets are `consent_required`, shown as "needs --run-untrusted". Turns on `--probe-build` |
| `--extra-include <DIR>` | none | More C/C++ include directories. Repeatable |
| `--extra-source <FILE>` | none | More C/C++ files to link into every harness. Repeatable |
| `--cxx-std <STD>` | auto | C++ standard, such as `gnu++14` |
| `--force`, `--force-fuzz` | off | Retry what did not fuzz with invented values and stubs |
| `--no-stubs` | off | Do not write stand-ins for missing code |
| `--max-repair-rounds <N>` | `16` | Build attempts per target |
| `--deps-only` | off | Build, list what is missing, do not fuzz |
| `--install-deps` | off | After the run, install what is missing with `apt-get` and `alr` |
| `--no-fuzzing-build-mode` | off | Do not define `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`, so code the project disables for fuzzing runs |
| `--msbuild-solution <PATH>` | nearest solution | The Visual Studio solution to read |
| `--msbuild-config <CONFIG\|PLATFORM>` | first for x64 | The solution configuration, such as `Release\|x64` |
| `--no-msbuild-import` | off | Do not read Visual Studio solutions |
| `--msbuild-evaluate` | off | Let MSBuild evaluate the projects. Executes project code |
| `--vscode-config <NAME>` | the one for this system | The VS Code configuration or CMake preset to use |
| `--no-vscode-import` | off | Do not read VS Code settings or CMake presets |
| `--project <PATH>` | the one that owns the source | The Ada `.gpr` project to use |
| `--ada-deps <DIR>` | none | Ada source directories to add to the build. Repeatable |

### Compilers and cross builds

| Flag | Default | Purpose |
|---|---|---|
| `--cc <PROGRAM>`, `--cxx <PROGRAM>` | `clang`, `clang++` | C and C++ compilers |
| `--cflags`, `--cxxflags`, `--ldflags` | none | Flags added after bhf's own. Repeatable |
| `--define <NAME[=VALUE]>` | none | Preprocessor definition for every harness. Repeatable |
| `--toolchain-include <DIR>` | none | Include directory for every harness. Repeatable |
| `--sysroot <DIR>` | none | Sysroot of the compiler and of qemu |
| `--target-triple <TRIPLE>` | host | Build C and C++ for this target, such as `aarch64-linux-gnu` |
| `--runner <PROGRAM>` | none | Runs the harnesses of a foreign target, such as `qemu-aarch64` |
| `--runner-arg <ARG>` | none | Argument for the runner. Repeatable |
| `--ada-prefix <PREFIX>` | none | Prefix of the GNAT tools, for `<prefix>-gnat` |
| `--ada-target <TRIPLE>` | `--target-triple` | Target of the Ada build |
| `--ada-runtime <RUNTIME>` | none | Ada runtime library, such as `light` |
| `--ada-gprbuild <PROGRAM>`, `--ada-gnat <PROGRAM>` | from `PATH` | The `gprbuild` and `gnat` programs |
| `--ada-switch <SWITCH>` | none | Extra Ada compiler switch. Repeatable |
| `--probe-backend <BACKEND>` | `host_file` | How an Ada harness reports events: `host_file`, `memory_buffer`, `semihosting` or `stub`. See [Cross-compilation](cross-compilation.md) |

### Fuzzing

| Flag | Default | Purpose |
|---|---|---|
| `--engine <LIST>` | `builtin` | `builtin`, `afl++` or `winafl`. `builtin,afl++` runs both and splits the time. `winafl` needs Windows |
| `--sanitizers <LIST>` | `address,undefined` | For C and C++, comma-separated: `asan`, `ubsan`, `lsan`, `msan`, `tsan`, `hwasan`, `cfi`, `realtime`, or `none`. See [Sanitizers](sanitizers.md) |
| `--nonblocking <NAME>` | `entry-points` | With `realtime`: the functions that must not block. `all` or a target name. Repeatable |
| `--seed-file <PATH>` | none | Add a file to every target's starting corpus. Repeatable |
| `--seed-dir <DIR>` | none | Add every file of a directory. Repeatable |
| `--no-seed-mining` | off | Do not take seeds from the tree |
| `--grammar <PATH>` | none | Generate inputs from a JSON [grammar](#seeds) |
| `--max-len <N\|auto>` | `auto` | Largest input in bytes. `auto` starts with a limit of about 1 MiB and grows while longer inputs reach new code |
| `--comparison-progress`, `--cmp-progress` | off | Reward partial matches of magic values in C and C++ |
| `--symcc` | off | Solve hard comparisons with SymCC, which must be installed. It is GPL-3.0 and runs as a separate program |
| `--differential <A:B>` | none | Compare two C/C++ compilers on the corpus, such as `clang:gcc`. See [Differential testing](differential.md) |
| `--cxx-expected-exception <TYPE>` | none | A C++ exception the API throws on bad input, so it is not a finding. `*` for all. Repeatable |
| `--collector <SPEC>` | `none` | Watch the target's system activity while its inputs are replayed. `auto`, or the path of a collector |
| `--collector-window-ms <MS>` | `250` | How long the collector watches child processes after the input ends |
| `--no-minimize` | off | Do not shrink the crashing inputs |
| `--max-array-elems <N>` | `64` | C: elements filled in a fixed array |
| `--max-decode-depth <N>` | `4` | C: nesting depth of filled structs |
| `--max-decl-bytes <BYTES>` | `65536` | C: largest generated decoder for one parameter |
| `--container-size-max <N>` | `16` | C++: elements in a `vector`, `map` or similar |
| `--array-max-size <N>` | `4096` | C++: largest `std::array` |
| `--bitset-max-size <N>` | `4096` | C++: largest `std::bitset` |

### WinAFL

These apply to `--engine winafl`. [Windows](windows.md) shows how to install WinAFL and DynamoRIO.

| Flag | Default | Purpose |
|---|---|---|
| `--winafl-path <DIR>` | `BHF_WINAFL_PATH`, then `PATH` | Directory with `afl-fuzz.exe` and `winafl.dll` |
| `--dynamorio-path <DIR>` | `BHF_DYNAMORIO_PATH`, `DYNAMORIO_HOME`, then `PATH` | DynamoRIO's install directory |
| `--winafl-instrumentation <MODE>` | `dynamorio` | `dynamorio`, or `intel-pt` on an Intel CPU |
| `--winafl-iterations <N>` | `5000` | Inputs per process |
| `--winafl-coverage-module <MODULE>` | none | Another DLL to measure coverage in. Repeatable |
| `--winafl-page-heap` | off | Use PageHeap to catch heap overflows. Needs an elevated shell |

### Static analysis

| Flag | Default | Purpose |
|---|---|---|
| `--static` | off | Analyze the whole tree. Without it, only targets that were not fuzzed are analyzed. See [Static analysis](static-analysis.md) |
| `--external-tools` | off | Also run gosec, Bandit, semgrep and GNATcheck if installed. Turns on `--static` |
| `--static-dynamic` | off | Deprecated, no effect |

## Run a harness under another fuzzer

Every C, C++, Rust and Ada harness directory has a `PORTABILITY.md` with the commands for AFL++, libFuzzer, honggfuzz and Mayhem, and a `Mayhemfile`. For a C or C++ harness:

```sh
cd bhf_work/harnesses/H-C0006-834551D3
mkdir -p corpus
make libfuzzer && ./main_libfuzzer corpus/
make afl && afl-fuzz -i ../../corpus/H-C0006-834551D3/queue -o out -- ./main_afl
```

Set `BHF_CRASH_ON_FINDING=1` when you fuzz an Ada harness with another engine. Without it, an unhandled Ada exception does not crash the process and the other engine misses it.

Harnesses of interpreted languages, Java and C# run only under bhf.

## Limits

- bhf cannot call every function. Opaque types, framework hosts and multi-step protocols often need a [custom harness](custom-harness.md).
- Faked files and sockets, and the checks for dangerous file, process and network use, work only on Linux. They do not cover Java, C#, JavaScript, TypeScript, statically linked programs or cross-built targets.
- Cross-built C and C++ targets run without AddressSanitizer, so only hard crashes are found.
- Ada targets are built one at a time, whatever `--jobs` says.
- AFL++ works for C, C++, COBOL, Fortran, Rust and Ada. Other targets use the built-in engine.
