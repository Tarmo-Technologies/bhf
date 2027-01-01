<!-- SPDX-License-Identifier: Apache-2.0 -->

# Getting started

You need bhf installed ([INSTALL.md](../INSTALL.md)) and the compiler or interpreter of the language you fuzz ([toolchains](toolchains.md)). C and C++ need `clang` and `make`.

## Check the setup with one target

```sh
bhf auto path/to/src --work-dir bhf_work \
  --jobs 1 --max-targets 1 --per-target-time 10
```

This stops after one function has been fuzzed for 10 seconds. bhf writes everything to the work directory, `bhf_work` here. Keep it outside the source tree.

At the start, bhf prints a toolchain check with one line per language. A missing tool is listed with the command that installs it. At the end, open `bhf_work/results/INDEX.md` for the findings. If nothing was fuzzed, `bhf_work/auto/summary.txt` says why.

To see what bhf would fuzz without building anything, add `--dry-run`.

## Run the recommended sweep

For a source tree you trust:

```sh
bhf auto /path/to/source-tree \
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

`--unsafe-search-and-run-build-commands` runs the build scripts of the tree. Leave it out for code you do not trust.

| Flag | What it does | How to size it, or when to drop it |
|---|---|---|
| `--jobs 4` | Builds and fuzzes this many targets at once | Each needs up to `--rss-limit-mb` of memory. The default is half your cores, at most 8 |
| `--per-target-time 60` | Fuzzes each target for this many seconds | 60 finds shallow bugs. Use 600 or more for a real campaign |
| `--campaign-time 3600` | Starts no new target after this many seconds | Discovery does not count. Running targets finish, and final replays can take a few minutes more |
| `--max-targets 40` | Stops once 40 targets have been fuzzed | Targets that do not build do not count. Leave it out to fuzz everything |
| `--unsafe-search-and-run-build-commands` | Runs the tree's own build to learn its compiler flags | Most C and C++ trees need it, or `--build-command` |
| `--force` | Retries the targets that did not fuzz, with invented arguments and stubs | Their findings are marked `forced` and low, because an invented value can cause a crash |
| `--static` | Adds static analysis of the whole tree | Needs more memory on a very large tree. See [Memory](#memory) |
| `--sbom` | Writes an SBOM and VEX files to `bhf_work/sbom/` | Drop it if you only look for bugs |
| `--sloc sloc.txt` | Writes line counts per language to `bhf_work/auto/sloc.txt` | Name it `.json` for JSON |
| `--debug` | Records a backtrace if bhf itself crashes | Keep it while you try out bhf, so that you can report a problem |

Common changes:

- For a quick look, use `--per-target-time 5 --max-targets 10` and drop `--sbom`.
- For some languages only, add `--languages c,cpp`.
- For untrusted source, drop `--unsafe-search-and-run-build-commands`. Rust and C# targets are then skipped, because their builds run project code.
- To add AFL++ where it is installed, use `--engine builtin,afl++`. The two engines share the time of each target.

## Read the result

Open `bhf_work/results/INDEX.md`. It lists the findings, most severe first, with the source line, the evidence and a replay command. [Results](results.md) explains the terms.

Then read `bhf_work/auto/summary.txt`. It counts what was fuzzed, what was not, and why:

| Outcome | Meaning |
|---|---|
| `built+fuzzed` | The harness was built and called the target |
| `built+fuzzed (STUB-ONLY)` | The harness ran almost only stubs, so "no findings" means nothing |
| `built, NOT entered` | The harness ran but never reached the target |
| `static-only` | bhf could not fuzz the target and analyzed it statically |
| `skipped` | bhf cannot create an argument, or a tool is missing |
| `failed_build` | The build failed. [When targets do not build](auto.md#when-targets-do-not-build) has the fixes |

## Steer a running sweep

On Linux and macOS, these keys work in the terminal while the sweep runs:

| Key | Effect |
|---|---|
| `q` | Start no new targets, let the running ones finish, then write the report |
| `p` | Pause or resume starting new targets |
| `+` `-` | More or fewer jobs, up to the number of CPU cores |
| `]` `[` | Raise or lower `--max-targets` by 10% |
| `>` `<` | Raise or lower `--per-target-time` by 25%, from the next target on |
| `f` | Turn the `--force` retry on or off |
| `v` | Show or hide details for each target |
| `?` | Explain the keys |

Ctrl-C stops at once and writes no report. After the sweep, bhf replays the corpora under other sanitizers. `q`, `p`, `+` and `-` work there too.

When the output is piped, bhf prints one line per target. `--verbose` adds a progress line every 30 seconds.

## Stop and resume

Run the same command again with `--resume`:

```sh
bhf auto path/to/src --work-dir bhf_work --per-target-time 60 --resume
```

bhf keeps the targets that finished, with their findings and corpora, and runs the rest. It fuzzes a target again when its source file has changed. It retries all of them when the build settings have changed.

After a run without `--force`, `--resume --force` keeps what was fuzzed and forces only the rest.

## Memory

| Workload | RAM | Settings to start with |
|---|---|---|
| Small repository, or only the changed files | 4 GiB | `--jobs 1` |
| Whole run on a large repository | 8 GiB | `--jobs 1 --rss-limit-mb 1536` |
| 10 million lines with `--static` | 16 GiB | `--jobs 2` |
| Parallel campaigns | 32 GiB or more | Measure one target, then raise `--jobs` |

`--rss-limit-mb` limits each fuzzed process, not the run. Plan for `jobs × rss-limit-mb`, plus room for bhf, the compilers and the system. Its default is a quarter of the free memory, between 512 and 8192 MiB.

On an 8 GiB machine with a very large tree, limit the static analyzer as well:

```sh
BHF_STATIC_JOBS=2 BHF_MAX_MEMORY_KB=4194304 \
  bhf auto path/to/src --work-dir bhf_work --static \
  --jobs 1 --rss-limit-mb 1536 --max-targets 500 \
  --single-pass --campaign-time 3600
```

## Disk

bhf starts no new targets once the work directory takes 4 GiB, and it keeps at most 64 MiB of corpus per target. Change the limits with `--max-work-dir-mb` and `--max-corpus-mb`. Findings are never deleted to save space.

To free compiler caches and scratch files, and keep findings, corpora and reports:

```sh
bhf clean bhf_work --compact
```

## Next

- [Results](results.md): replay a finding, judge it, compare two runs
- [bhf auto](auto.md): all flags, the config file, and fixes for builds that fail
- [CI](ci.md): fuzz every pull request
- [C and C++](c-cpp.md), [Ada](ada.md) and [the other languages](languages.md): what each one supports
