<!-- SPDX-License-Identifier: Apache-2.0 -->

# Command reference

`bhf <command> --help` lists every option of a command with its default. This page gives each command's purpose, a command line that runs, and the options and exit codes you are most likely to need.

If you are new to bhf, start with [Getting started](getting-started.md). Most users need only [`bhf auto`](#auto).

## Commands

| Command | What it does |
|---|---|
| [`auto`](#auto) | Finds targets, generates and builds harnesses, fuzzes them and writes reports |
| [`snippet`](#snippet) | Fuzzes one pasted function |
| [`scan`](#scan) | Indexes an Ada, C or C++ tree |
| [`list`](#list) | Lists fuzzable targets, or bhf's bug oracles |
| [`generate-harness`](#generate-harness) | Writes a harness for one Ada, C or C++ function |
| [`build`](#build) | Compiles a harness, natively or for another architecture |
| [`fuzz`](#fuzz) | Fuzzes a built harness |
| [`report`](#report) | Writes findings as Markdown, SARIF, JUnit XML or CSV |
| [`model`](#model) | Trains a confidence model from findings you labeled |
| [`stub`](#stub) | Generates Ada stubs until a harness compiles |
| [`instrument`](#instrument) | Adds trace points to an Ada source file |
| [`fake-corba`](#fake-corba) | Generates fake CORBA packages for Ada |
| [`replay`](#replay) | Runs a finding's input again and compares the crash |
| [`minimize`](#minimize) | Shrinks a finding's input |
| [`explain`](#explain) | Explains why a crash fired |
| [`cartography`](#cartography) | Shows which input bytes control a C or C++ crash |
| [`decode-args`](#decode-args) | Shows the argument values an input decodes to |
| [`capsule`](#capsule) | Packages a crash so that it rebuilds offline |
| [`verify-poc`](#verify-poc) | Rebuilds a capsule and checks its crash |
| [`env-capsule`](#env-capsule) | Packages a crash that depends on faked resources |
| [`corpus`](#corpus) | Imports, exports, merges and minimizes corpora |
| [`differential`](#differential) | Compares two harnesses on the same inputs |
| [`relational`](#relational) | Compares one target's behavior under several roles |
| [`cmplog`](#cmplog) | Turns logged comparisons into dictionary tokens |
| [`binary`](#binary) | Scans, analyzes and fuzzes binaries and firmware |
| [`kernel`](#kernel) | Fuzzes Linux kernel drivers in QEMU |
| [`project`](#project) | Runs the targets a project manifest lists, or imports an OSS-Fuzz build |
| [`extension`](#extension) | Runs your own oracle as a separate process |
| [`static-scan`](#static-scan) | Runs static-analysis rules over source |
| [`sbom`](#sbom) | Writes an SBOM and matches it against a CVE database |
| [`license-audit`](#license-audit) | Checks the licenses of bhf's own dependencies |
| [`sloc`](#sloc) | Counts source lines per language |
| [`extract-state-machines`](#extract-state-machines) | Prints the state machines of Ada tasks and protected types |
| [`rules`](#rules) | Shows the rule catalog |
| [`policy`](#policy) | Checks a policy file |
| [`audit`](#audit) | Writes and reads an audit log |
| [`pack`](#pack) | Builds, signs and installs content packs |
| [`export`](#export) | Lists and copies results for handoff, or writes a regression suite |
| [`ci`](#ci) | Runs bhf as a CI gate |
| [`runners`](#runners) | Assigns jobs to runners |
| [`clean`](#clean) | Frees space in a work directory |
| [`introspect`](#introspect) | Shows what stopped each target from being fuzzed well |
| [`bug-report`](#bug-report) | Writes a scrubbed support report |
| [`llm`](#llm) | Asks a model for help, in a build with the `llm` feature |

## Global options

| Option | Effect |
|---|---|
| `--profile <NAME>` | Which external tools bhf may run: `strict-permissive`, `external-tools` or `research-lab`. See [Licensing](licensing.md) |
| `--debug` | Prints a backtrace when bhf itself fails, and adds detail to its error log |
| `--version` | Prints the version |

## Common Flow

To fuzz one Ada subprogram step by step, name it and work through the pipeline. `<finding-id>` is a directory name that `bhf fuzz` created under `results/findings/`.

```sh
bhf list targets path/to/pkg.adb --top 20
bhf instrument path/to/pkg.adb --output bhf_work/src_instrumented
bhf generate-harness bhf_work/src_instrumented/pkg.adb --target Pkg.Parse --id H-PKG-PARSE --output bhf_work/generated_harnesses
bhf build bhf_work --harness H-PKG-PARSE
bhf fuzz bhf_work --harness H-PKG-PARSE --iterations 1000 --seed-input smoke
bhf replay --finding bhf_work/results/findings/<finding-id>
bhf minimize --finding bhf_work/results/findings/<finding-id>
bhf report --findings bhf_work/results/findings --out bhf_work/reports
```

These commands work on a tree or a binary without that flow. The `binary adapter` line needs Rizin on `PATH`.

```sh
bhf scan path/to/src --work-dir bhf_work
bhf static-scan path/to/src --out bhf_work/static --sarif
bhf introspect path/to/src --work-dir bhf_work
bhf binary scan path/to/bin-or-firmware --out bhf_work/binary
bhf --profile external-tools binary adapter path/to/bin --adapter rizin --out bhf_work/binary-adapter
bhf binary fuzz path/to/bin --work-dir bhf_work --input-mode stdin --seed-input smoke
bhf binary rehost path/to/firmware.elf --work-dir bhf_work --input-buffer rx_buf --inject-at main
bhf clean bhf_work --build --corpus --reports
```

## Pipeline

### auto

Runs the whole pipeline on a source tree in any of the sixteen [supported languages](languages.md).

```sh
bhf auto path/to/src --work-dir bhf_work --per-target-time 60
```

Read `bhf_work/results/INDEX.md` for the findings and `bhf_work/auto/summary.txt` for what happened to each target. [Automatic fuzzing](auto.md) explains the options.

Exit codes: `0` at least one target built and ran, with or without findings. `1` no target built and ran, or an error stopped the run. `2` bhf found nothing to fuzz, the source path does not exist, or an option was refused. `3` harnesses built, but their sanitizer runtime does not start on this host, so try `--sanitizers none`.

### snippet

Wraps one function in a project and runs `bhf auto` on it. Give a file, or paste the function on standard input.

```sh
bhf snippet path/to/function.c
cat function.c | bhf snippet --lang c --per-target-time 30
```

It fuzzes for 15 seconds by default and keeps its files in `./bhf_snippet`.

### scan

Writes `scan_index.json`, an index of the units, targets and exception handlers of an Ada, C or C++ tree.

```sh
bhf scan path/to/src --work-dir bhf_work
```

### list

`bhf list targets` ranks the functions bhf can fuzz. `bhf list oracles` prints the bug oracles with the rule and the APIs each one watches.

```sh
bhf list targets path/to/src --top 20
bhf list targets path/to/src --changed-since origin/main --format json
```

Select targets with `--target`, `--target-file`, `--harness-id`, `--exclude` or `--changed-since`. The command exits with `2` when the selection leaves no target.

### generate-harness

Writes a harness for one Ada, C or C++ function. `bhf auto` writes the harnesses for the other languages.

```sh
bhf generate-harness src/parser.cpp --target Parser::parse --id H-PARSER --output bhf_work/harnesses
```

Use `--id` to choose the name that `build` and `fuzz` take. Without it bhf makes one up and prints it, and it is not the id that `list targets` shows. Without `--output` the harness goes to `./generated_harnesses`.

To fuzz a sequence of calls in place of one call, pass `--kind sequence`. To write the harness yourself, see [Custom harnesses](custom-harness.md).

### build

Compiles a generated harness with clang or gcc for C and C++, or GPRbuild for Ada.

```sh
bhf build bhf_work --harness H-PARSER
bhf build bhf_work --harness H-PARSER --c-engine afl++
```

| Option | Effect |
|---|---|
| `--c-engine` | The engine to build for. The default is called `libfuzzer` but builds for bhf's own engine. The others are `afl++` and `winafl` |
| `--cc`, `--cxx` | Choose the compilers |
| `--cflags`, `--define` | Add compiler flags and macros |
| `--target`, `--sysroot` | Build for another architecture. See [Cross-compilation](cross-compilation.md) |

### fuzz

Fuzzes a built harness until `--time` or `--iterations` runs out. With neither, it stops after 256 runs.

```sh
bhf fuzz bhf_work --harness H-PARSER --time 5m --seed-file path/to/sample.bin
```

Findings go to `bhf_work/results/findings/`, and `bhf_work/results/INDEX.md` lists them.

bhf saves inputs that reach new code in `bhf_work/corpus/<harness>/queue/`, and the next run continues from there. Pass `--no-saved-corpus` to start from your seeds alone.

Options that change a run most:

| Option | Effect |
|---|---|
| `--time`, `--iterations` | How long to fuzz |
| `--seed-file`, `--seed-input`, `--dict` | Give a seed file, a literal seed, or a dictionary in AFL++ and libFuzzer format |
| `--timeout` | Kills an input that runs too long and reports it as a hang if it hangs again. Default 10s |
| `--max-len` | Longest input. Default 4096 bytes, or the length of your longest seed, up to 1 MiB |
| `--rss-limit-mb` | Reports an input that uses more memory. Default: a quarter of available memory, 512 to 8192 MiB |
| `--deadline` | Reports an input that takes longer than this. Off by default |
| `--sanitizers` | `asan`, `ubsan`, `msan`, `tsan`, `lsan`, or `none`. See [Sanitizers](sanitizers.md) |
| `--workers` | Number of parallel workers, or `auto`. `builtin` and `afl++` only |
| `--no-fork-server` | Starts a new process for each input, for a target that keeps state |
| `--runtime-oracles auto` | Also reports commands, paths and queries that the input controls. See [Runtime checks](runtime-checks.md) |
| `--sandbox` | `auto` (default) uses bubblewrap or firejail, and runs without a sandbox if neither works. Add `--sandbox-strict` to fail instead |

`--collector auto` records what the target does to processes, files and libraries while it runs. On Windows it uses `bhf-collector-win`. On Linux it uses the `LD_PRELOAD` runtrace adapter, which arms the runtrace shim for the run, and it records nothing when the shim is unavailable.

Exit codes:

| Code | Meaning |
|---|---|
| `0` | The run finished, with or without findings |
| `1` | An error stopped the run |
| `2` | Options conflict, or a profile or service could not be used |
| `3` | Nothing could run: the harness is not built, or the engine is missing or does not support the options |

#### Engines

Pick an engine with `--engine`.

| Engine | What it needs |
|---|---|
| `builtin` | Nothing more. This is the default |
| `afl++` | `afl-fuzz` and `afl-clang-fast` on `PATH`. `--afl-mode qemu` or `frida` also covers libraries you have no source for |
| `libfuzzer` | clang |
| `honggfuzz` | honggfuzz on `PATH`, or its path in `BHF_HONGGFUZZ_PATH` |
| `winafl` | Native Windows, WinAFL and DynamoRIO. See [Windows](windows.md) |
| `libafl` | A bhf built with the `libafl-engine` feature |

#### Structured inputs

The built-in engine recognizes common formats such as JSON, XML, INI and CSV, and mutates their fields. Name one with `--structured-inputs json`, or turn this off with `--structured-inputs off`.

For your own text format, pass `--grammar` a JSON grammar. Each rule lists its alternatives, `{NAME}` refers to another rule, and generation starts at `START`.

```json
{"START": ["{EXPR}"], "EXPR": ["1", "({EXPR}+{EXPR})"]}
```

For a binary frame with lengths or checksums, pass `--frame` a protocol profile with one message. bhf recomputes those fields after each mutation, so inputs pass the target's checks. The next section shows the format.

#### Protocol sessions

Use `--protocol-profile` to fuzz a service that needs several messages in order. Each test is a sequence of messages. A later message can carry a value from an earlier reply, and bhf fixes lengths and checksums before it sends each one.

Save this profile as `echo.toml`. It describes a service with one message: an operation byte, a length and data.

```toml
schema = "bhf.protocol.v1"
start = "start"

[framing]
kind = "length_prefix"

[[message]]
name = "ECHO"

[[message.field]]
name = "op"
type = "u8"
value = 1

[[message.field]]
name = "len"
type = "u16"
endian = "big"
computed = "length(data)"

[[message.field]]
name = "data"
type = "bytes"
max = 64
value = "payload"

[message.response]
[[message.response.capture]]
name = "status"
type = "u8"
at = 0

[[transition]]
from = "start"
send = "ECHO"
to = "start"
```

bhf's source tree has a service that speaks this protocol, with a planted overflow. Run these from the tree's root:

```sh
clang -fsanitize=address -fsanitize-coverage=trace-pc-guard tests/fixtures/session_server/echo_server.c c_runtime/bhf_service_cov.c -o echo_server
bhf fuzz bhf_work --harness H-ECHO --protocol-profile echo.toml --session-transport tcp:127.0.0.1:9000 --session-server-cmd './echo_server 9000' --iterations 400
```

`--harness` only names the findings here. Link `bhf_service_cov.c` into your service to give bhf its coverage. Without it bhf follows protocol states alone.

| Option | Effect |
|---|---|
| `--session-transport` | `tcp:HOST:PORT`, `udp:HOST:PORT`, `serial:PATH[,baud=N]`, or `transport:SPEC` for an [embedded target](embedded.md) |
| `--session-server-cmd` | Starts the service, and restarts it after a crash. Leave it out for a service that already runs |
| `--session-reply-timeout` | How long to wait for a reply. Default 5s, and 1s for UDP |
| `--session-reset` | `reconnect` (default) opens a new connection per test, and `none` keeps it |
| `--max-session-messages` | Longest sequence. Default 64 |

bhf reports a service that crashes, exits or drops the connection, and a reply that breaks an `[[oracle]]` of the profile. A service that does not open its port within 10 seconds ends the run with `2`. Three failed connections in a row end it with `1`.

`[framing]` tells bhf where a message ends:

| `kind` | Framing |
|---|---|
| `raw` | None. A reply ends after 50 ms of silence |
| `length_prefix` | A length before each message |
| `length_field` | A length inside the message's own header |
| `delimiter` | A byte sequence after each message, such as `"\r\n"` |
| `fixed` | Every message has the same size |

To send back a value, capture it in the reply of one message and give a field of a later message `ref = "OPEN.response.handle"`. `crates/protocol_session/tests/fixtures/toy-open-write.toml` in the source tree shows this, with an oracle.

#### Reference profiles

The source tree has profiles for four protocols in `profiles/protocols/`. The comment at the top of each says how to adapt it.

| File | Protocol | Usual transport |
|---|---|---|
| `modbus-tcp.toml` | Modbus/TCP | `tcp:HOST:502` |
| `mqtt-3.1.1.toml` | MQTT 3.1.1 | `tcp:HOST:1883` |
| `coap.toml` | CoAP | `udp:HOST:5683` |
| `rtps.toml` | RTPS, the DDS wire protocol | `udp:HOST:7410` |

#### GIOP profiles

For a CORBA server, set `kind = "giop"` in the profile. Each message is then a GIOP 1.2 request over TCP, and its fields are the operation's `in` parameters with their IDL types. Put the object to call in `[giop]` as `object_key`. Start from `crates/protocol_session/tests/fixtures/giop-warehouse.toml`.

### report

Rebuilds the reports of a work directory. `bhf auto` and `bhf fuzz` already write them, so you need this command for another format or a comparison.

```sh
bhf report --work-dir bhf_work --junit
bhf report --work-dir bhf_work --baseline path/to/old-report.json
```

`--baseline` shows which findings are new, still present or gone. `--gitlab-sast` writes a GitLab report. To report on a directory of findings outside a work directory, use `--findings` with `--out`. [Results](results.md) describes the files.

### model

Trains a model that scores how likely a finding is to be real, from findings you labeled.

```sh
bhf model train --labels labels.json --out model.json
bhf report --work-dir bhf_work --model model.json
```

`labels.json` is a list of records. Each has a `finding_path` and a `label`: `true_positive`, `false_positive` or `low_value`.

## Ada builds

### stub

Generates stubs for the Ada types and subprograms that a harness build reports as missing. It rebuilds until the harness compiles.

```sh
bhf stub bhf_work --harness H-PKG-PARSE
```

The work directory needs `src_instrumented/`, which [`instrument`](#instrument) writes. See [Ada](ada.md).

| Code | Meaning |
|---|---|
| `0` | The harness builds |
| `2` | The compiler was not found |
| `3` | The work directory lacks the expected layout |
| `4` | The build stopped making progress |
| `5` | bhf could not read a compiler message |

### instrument

Copies an Ada source file with trace points added, and writes `breadcrumbs.json`, which lists them.

```sh
bhf instrument path/to/pkg.adb --output bhf_work/src_instrumented
```

### fake-corba

Generates Ada packages that stand in for CORBA stubs and skeletons, from IDL or ROS interface files.

```sh
bhf fake-corba bhf_work --idl path/to/service.idl
```

See [Extensions](extensions.md).

## Crash triage

`--finding` takes a finding's directory, or its id if it is in `bhf_work/results/findings/`. `--finding-id` takes only the id, and looks in `--work-dir`. [Results](results.md) explains what a finding contains.

### replay

Runs a finding's input again and says whether the same crash happens.

```sh
bhf replay --finding bhf_work/results/findings/<finding-id>
```

| Verdict | Exit code | Meaning |
|---|---|---|
| `MATCH` | `0` | The same crash |
| `MISMATCH` | `3` | No crash, or a different one |
| `UNVERIFIED` | `4` | It crashed, but bhf could not compare where |
| | `1` | An error |

Add `--show-output` for the sanitizer report, `--show-args` for the decoded arguments, `--debugger` for a debugger backtrace, or `--json` for scripts. Each replay writes `replay.log` to the finding.

Findings named `F-KERNEL-*` need [`bhf kernel replay`](#kernel), and findings from an extension need [`bhf extension`](#extension).

### minimize

Shrinks a finding's input while the same crash still happens, and writes `min_testcase.bin` to the finding.

```sh
bhf minimize --finding bhf_work/results/findings/<finding-id>
```

`--strategy typed` simplifies each integer argument in place of removing bytes. `--strategy grammar` needs the `--grammar` file you fuzzed with, and keeps the input valid.

If the harness now crashes in another way, the command exits with `3`. Pass `--allow-other-crash` after a rebuild that moved the crash.

### explain

Says why a crash fired, from its input, comparisons, environment and reachability.

```sh
bhf explain --work-dir bhf_work --finding-id <finding-id>
```

Without `--finding-id` it explains each distinct crash once.

### cartography

Flips each input byte of a C or C++ crash and records which bytes control the address, offset or size of the bad access.

```sh
bhf cartography --work-dir bhf_work --finding-id <finding-id>
```

It writes `byte-control.json` to the finding.

### decode-args

Shows the value that each parameter of a C or C++ harness gets from an input.

```sh
bhf decode-args --finding bhf_work/results/findings/<finding-id>
bhf decode-args path/to/input.bin --harness bhf_work/harnesses/H-PARSER
```

### capsule

Packages a crash with its input, harness, sources and build, so that another person can rebuild it offline.

```sh
bhf capsule --work-dir bhf_work --finding-id <finding-id> --tar
```

Capsules go to `bhf_work/capsules/`. bhf rebuilds each one before it finishes. The output says `not portable` when a file in the capsule still names your work directory or source tree.

### verify-poc

Rebuilds a capsule and checks that it still shows the recorded crash. It takes a directory or a `.tar.gz`.

```sh
bhf verify-poc path/to/capsule.tar.gz
```

It needs the compiler or interpreter that the capsule's manifest lists.

### env-capsule

Packages a crash that depends on what bhf served in place of a file, socket or other resource. The input alone does not reproduce such a crash.

```sh
bhf env-capsule --work-dir bhf_work --finding-id <finding-id>
```

It works for C, C++, Ada, Rust, COBOL and Fortran harnesses, and writes to `bhf_work/env-capsules/`.

### corpus

Moves a corpus between fuzzers, merges corpora and drops inputs that add no coverage.

```sh
bhf corpus import --in path/to/afl-queue --out corpus
bhf corpus merge --out merged corpus path/to/other-corpus
bhf corpus minimize --harness bhf_work/build/H-PARSER/main --in merged --out small
bhf corpus export --to afl --in small --out afl-seeds
```

`import` detects the AFL++, libFuzzer, honggfuzz or bhf layout.

### differential

Runs each input through two harnesses, or through one harness with a changed copy of the input, and reports where the results differ.

```sh
bhf differential --harness-a build-gcc/main --harness-b build-clang/main --inputs path/to/corpus --work-dir bhf_work
```

It exits with `1` when it finds a difference. See [Differential fuzzing](differential.md).

### relational

Runs each input under several roles or sessions, and reports when they break a rule you wrote. Use it for authorization bugs, where no run crashes.

```sh
bhf relational run --config policy.toml --seeds path/to/corpus
bhf relational replay --finding F-REL-0000
bhf relational minimize --finding F-REL-0000
```

The policy lists the roles and the rules:

```toml
schema = "bhf.relational.v1"

[status_map]
allowed = [0]
denied = [77]

[[profiles]]
name = "administrator"
runner = "/bin/sh"
args = ["/path/to/launcher.sh", "administrator"]

[[profiles]]
name = "viewer"
runner = "/bin/sh"
args = ["/path/to/launcher.sh", "viewer"]
[profiles.env]
TOKEN = "lab:viewer-token"

[[predicates]]
rule = "viewer stays denied when administrator is allowed"
require = { kind = "status_relation", profile = "viewer", status = "denied" }
when = { kind = "status_is", profile = "administrator", status = "allowed" }
```

Your launcher gets the input on standard input, and its path in `BHF_RELATIONAL_INPUT`. It starts in a temporary directory, so use absolute paths. `[status_map]` says what its exit codes mean.

A value that starts with `lab:` is a secret. bhf reads `lab:viewer-token` from `BHF_SECRET_VIEWER_TOKEN` and keeps it out of findings.

| `kind` in `require` | The rule holds when |
|---|---|
| `status_relation` | A profile has the given status |
| `subset` | One set is inside another, such as `viewer.spawned` in `viewer.allowlist` |
| `equal`, `differ` | The values in `selectors` are equal, or differ |
| `external` | A comparator you wrote as an [extension](extensions.md) agrees |

`run` stops after 10,000 runs by default and writes to `findings_relational/`. It exits with `1` when it found a violation.

### cmplog

Reads a trace log recorded with `BHF_CMPLOG=1` and prints the values the target compared, for use as a dictionary.

```sh
bhf cmplog ingest --log runtrace.jsonl --format tokens
```

To fuzz with the log directly, pass it to `bhf fuzz --cmplog-log`. [Runtime checks](runtime-checks.md) covers trace logs.

## Binary targets

### binary

Works on executables and firmware without source. See [Binaries](binaries.md).

| Command | What it does |
|---|---|
| `bhf binary scan` | Lists binaries and components, and matches them with `--cve-db` |
| `bhf binary adapter` | Runs Rizin, Ghidra or angr and ranks functions to fuzz |
| `bhf binary fuzz` | Fuzzes an executable through standard input or a file |
| `bhf binary rehost` | Fuzzes a Cortex-M firmware image in an emulator |

```sh
bhf binary fuzz path/to/program --work-dir bhf_work --input-mode file --seed-file sample.bin --time 5m
```

`binary adapter` needs `--profile external-tools`, and exits with `1` when the tool is not installed.

## Linux kernel

### kernel

Fuzzes drivers in a QEMU guest and exchanges data with syzkaller. See [Kernel](kernel.md).

| Command | What it does | Exit codes |
|---|---|---|
| `bhf kernel syzlang` | Writes syzkaller descriptions of a driver's ioctls | `0` at least one described, else `1` |
| `bhf kernel import` | Imports syzkaller crashes as findings | `0` at least one imported, else `1` |
| `bhf kernel run` | Runs programs in the guest | `0` no kernel report, else `1` |
| `bhf kernel fuzz` | Fuzzes the guest's kernel | `0` the run used its budget, `1` the guest or a module did not start |
| `bhf kernel replay` | Replays a kernel finding | `0` same report, `1` not, `2` no guest or finding |

```sh
bhf kernel fuzz --kernel path/to/bzImage --module path/to/driver.ko --source path/to/driver --work-dir bhf_work --time 10m
```

## Projects and extensions

### project

Runs targets from a `bhf.project.v1` manifest, which keeps their seeds, dictionaries and settings in one file. It also imports OSS-Fuzz projects.

```sh
bhf project validate --manifest bhf-project.toml
bhf project run --manifest bhf-project.toml --target parser
bhf project import-ossfuzz path/to/ossfuzz-project --work-dir bhf_work
```

See [Extensions](extensions.md) for the manifest and the import.

### extension

Runs an oracle, mutator or service driver you wrote as a separate program.

```sh
bhf extension validate --manifest extension.toml
bhf extension evaluate --manifest extension.toml --input path/to/input.bin --work bhf_work
```

`evaluate` and `session` exit with `0` for a clean result, `1` for a finding, `2` for a bad manifest or option, and `4` when the extension fails. `session` exits with `3` when the target ends the session. See [Extensions](extensions.md).

## Supply chain

### static-scan

Checks source against bhf's static-analysis rules. Nothing is built or run.

```sh
bhf static-scan path/to/src --work-dir bhf_work --fail-on high
bhf static-scan path/to/src --since origin/main --sarif
```

`--fail-on` makes the command fail at that severity or above. `--suppressions` hides findings you have accepted. `--baseline` compares with an earlier report and does not change what `--fail-on` counts. See [Static analysis](static-analysis.md).

### sbom

Lists a tree's dependencies as CycloneDX and, on request, SPDX, and matches them against an offline CVE database.

```sh
bhf sbom path/to/src --work-dir bhf_work
bhf sbom path/to/src --work-dir bhf_work --vuln-db advisories.json --fail-on high
```

`--fail-on` needs `--vuln-db`, and exits with `2` without it. See [SBOM](sbom.md).

### license-audit

Checks the licenses of bhf's own Rust dependencies, from a bhf source checkout. For the licenses of your code's dependencies, use [`sbom`](#sbom).

```sh
bhf license-audit --root path/to/bhf
```

### sloc

Counts source, comment and blank lines per language. It skips dependency and build directories.

```sh
bhf sloc path/to/src --json
```

### extract-state-machines

Prints the states and transitions of Ada task types and protected types as JSON.

```sh
bhf extract-state-machines path/to/src
```

## Rules and governance

### rules

Shows bhf's rules with their CWE, CERT and MISRA mappings. Look up the `BHF-NNN` id of a finding here.

```sh
bhf rules list
bhf rules show BHF-201
```

### policy

Checks a policy file, which sets the rules, tools, runners and CI limits your organization allows.

```json
{
  "schema_version": "bhf.policy.v1",
  "policy_id": "release-gate",
  "rules": { "disabled": ["BHF-402"] },
  "external_tools": { "denied": ["ghidra"] },
  "runners": { "allowed": ["host"], "require_sandbox": false },
  "ci": {
    "fail_on_severity": "high",
    "waivers": [{ "id": "W-1", "finding_id": "F-0001-1a2b3c4d", "reason": "fixed in the next release" }]
  }
}
```

```sh
bhf policy validate policy.json
bhf policy explain policy.json
bhf policy dry-run policy.json --finding bhf_work/results/findings/<finding-id>/finding.json
```

`dry-run` shows what the policy decides about one finding. Pass the file to `bhf ci`, `static-scan` or `sbom` with `--policy` to apply it.

### audit

Appends events to a JSONL log and prints it.

```sh
bhf audit append --log audit.jsonl --event scan.complete --actor ci --role operator
bhf audit read --log audit.jsonl
```

### pack

Builds and installs packs of rules, CVE data and corpora for hosts without a network.

```sh
bhf pack keygen --private-key publisher.key --public-key publisher.pub
bhf pack create --root content --pack-id rules-1 --item rules:rules.json --signing-key publisher.key --key-id publisher-1 --out content/manifest.json
bhf pack inspect content/manifest.json
```

`verify` checks a pack and `install` copies it into place. Both take the policy that names the publishers you trust. `import-osv` and `import-nvd` build a CVE database for [`sbom`](#sbom), and `sign-archive` signs a release archive.

Sign with `--signing-key`. The older `--sign-key` only labels a pack and proves nothing about who made it.

See [Offline use](offline.md) and the [pack format](internals/pack-format.md).

### export

Writes a manifest of a work directory's results with the SHA-256 of each file.

```sh
bhf export --work-dir bhf_work --out export.json --bundle-dir handoff
```

`--bundle-dir` also copies the files. `--require-artifact` makes the command fail when a file is missing.

`bhf export regression` writes the harnesses, corpus and crash inputs of a `bhf auto` run as a suite that runs without bhf:

```sh
bhf export regression --work-dir bhf_work --out regression-suite
regression-suite/run.sh
```

`run.sh` builds the harnesses and exits with `1` when an input crashes. If the source tree moved, give its path in `SOURCE_ROOT`. The suite covers C and C++. For Ada, pass `--lang ada`.

## Operations and CI

### ci

Runs `bhf auto` and fails the job when the findings cross your limit.

```sh
bhf ci path/to/src --changed-since origin/main --pr-gate confirmed --sarif bhf.sarif
```

By default any finding fails the job. See [CI](ci.md) for the gates and a GitHub Action.

### runners

Assigns fuzzing jobs to machines. You describe the machines and the jobs in two JSON files, and your own scheduler starts the work.

```json
{
  "schema_version": "bhf.runners.v1",
  "runners": [
    { "id": "host", "kind": "host", "languages": ["c", "cpp"], "engines": ["builtin"], "capacity": { "max_jobs": 1, "max_seconds": 120 } }
  ]
}
```

```json
{
  "schema_version": "bhf.runner_queue.v1",
  "jobs": [
    { "id": "parser", "language": "cpp", "engine": "builtin", "estimated_seconds": 60 }
  ]
}
```

```sh
bhf runners validate runners.json
bhf runners plan runners.json --queue queue.json --out plan.json
```

`plan` fails when a job fits no runner. `list` and `select` show runners. `handoff`, `lease` and `complete` record who took a set of results and what came back.

### clean

Removes parts of a work directory. Without an option it removes nothing.

```sh
bhf clean bhf_work --compact
```

| Option | Removes |
|---|---|
| `--compact` | Compiler caches and scratch files. Findings can still be replayed |
| `--build`, `--corpus`, `--reports` | Build output, corpora, or reports |
| `--findings` | All of `results/`, with its findings and reports |
| `--all` | Everything bhf wrote |

### introspect

Compares the targets in a tree with the last `bhf auto` run in the work directory, and shows what blocked each one.

```sh
bhf introspect path/to/src --work-dir bhf_work --top 20
```

### bug-report

Summarizes a `bhf auto` run for a bug report about bhf itself, with your source and names removed.

```sh
bhf bug-report bhf_work --preview
bhf bug-report bhf_work --bundle bhf-bug-report.tar.gz
```

`--preview` prints what the archive would hold. Read it before you send anything.

### llm

Plans runs, drafts harnesses and explains findings with a model you choose. Only a bhf built with the `llm` feature has this command. See [LLM assistance](llm.md).
