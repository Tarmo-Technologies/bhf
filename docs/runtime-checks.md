<!-- SPDX-License-Identifier: Apache-2.0 -->

# Runtime checks

Many bugs do not crash. A program opens a path that an attacker chose, or passes input to a shell, and then exits normally. On Linux, bhf loads a small library into the harness that watches for such calls and reports them as findings. The library is called the runtrace shim, and these checks are called sink oracles.

The shim has a second job. When a target needs a file, a server or a device that your machine does not have, the shim provides a fake one filled with fuzz input.

`bhf auto` loads the shim on its own. For a single harness, ask for it:

```sh
bhf fuzz bhf_work --harness H-PARSE --runtime-oracles on --time 5m
```

## What is reported

These are reported when the fuzz input controls the argument:

| The target | Rule | CWE |
|---|---|---|
| Opens a file at a path from the input | BHF-405 | CWE-22 |
| Deletes, renames, links or truncates a file, or creates a directory, at such a path | BHF-440 | CWE-73 |
| Runs a command or program from the input | BHF-431 | CWE-78 |
| Passes shell syntax from the input to `system` or `popen` | BHF-304 | CWE-78 |
| Connects to, or resolves, a host from the input | BHF-433 | CWE-918 |
| Loads a library named by the input | BHF-435 | CWE-427 |
| Sends SQL text from the input to SQLite, PostgreSQL or MySQL | BHF-441 | CWE-89 |
| Uses the input as a `printf` format | BHF-408 | CWE-134 |

bhf looks for at least 4 bytes of the input in the argument. It drops a value that the target also uses when the input does not contain it, because that value is a constant of the program. A query with bound parameters is not reported, since the input is not in its text.

These are reported whatever the input is:

| The target | Rule |
|---|---|
| Opens a path that contains `..` | BHF-101 |
| Connects to a network address | BHF-303 |
| Reads an environment variable with a name like a secret, such as `DB_PASSWORD` | BHF-305 |
| Leaves a file descriptor open | BHF-306 |
| Loads a library by a bare or relative name, or from outside the system's library directories | BHF-413 |
| Deletes a path that contains `..` | BHF-414 |
| Fails an `assert` | BHF-415 |
| Makes a file or directory world-writable, setuid or setgid | BHF-416 |
| Creates a file in `/tmp`, `/var/tmp` or `/dev/shm` without `O_EXCL` | BHF-417 |
| Checks a path with `access` and then opens it | BHF-418 |

`bhf rules show BHF-405` explains a rule, and `bhf list oracles` lists all the checks.

A BHF-668 finding says that an input made the target open a file, run a program or use some other capability. It describes what an attacker can reach. It is not a bug by itself.

## Languages

bhf loads the shim into the harnesses of these languages: C, C++, Ada, Rust, Go, COBOL, Fortran, Python, Perl, Ruby, Lua and PHP.

| Language | What is checked |
|---|---|
| C, C++, Ada, Rust, Go, COBOL, Fortran | Everything above |
| Python, Perl, Ruby, Lua, PHP | The same, from the first call into the target. An open descriptor counts only if its path came from the input. |
| Java | Deserialization (BHF-421), process execution (BHF-404), code evaluation (BHF-420), dynamic SQL (BHF-419) and LDAP searches (BHF-432) |
| JavaScript, TypeScript | Command injection (BHF-431) and prototype pollution (BHF-509) |

The Java check reports that fuzzing reached the call. It does not show that the input controls it. C# has no sink oracles yet.

A cross-compiled harness that runs under an emulator has no shim.

## Look at a finding

`oracle` in `finding.json` names the call, its argument and the place in the input it came from:

```json
"oracle": {
  "api": "system",
  "name": "command-controlled-runtime",
  "evidence": [
    { "key": "taint_path", "value": "fuzz_input[0..] → system(command)" }
  ]
}
```

The findings where the input controls the argument, except BHF-408, are decided over the whole run. One input is not enough to show them again, so `bhf replay` prints `MISMATCH` and `bhf minimize` leaves them as they are. To check one, run the harness on the finding's `testcase.bin` under `strace` or a debugger and look at the call.

For Python, Perl, Ruby, Lua and PHP, `bhf replay` runs without the shim, so none of the findings on this page come back.

The full log of watched calls is `bhf_work/harnesses/<harness>/runtrace.jsonl`.

## Fake files, network and environment

`bhf auto` gives each target three passes. In the first, fakes are empty. In the second they hold random data, and in the third the fuzz input.

| The target needs | It gets |
|---|---|
| A file that does not exist, opened with `open` | A temporary file in memory. Files below `/proc`, `/sys` and `/dev` are not faked. |
| An environment variable that is not set | `/tmp/bhf/fake_env/NAME`, from the second pass on |
| A server that refuses the connection | A socket that is connected to nothing |
| A library that is missing | A library whose functions return zero |
| `/dev/mem`, `/dev/i2c-*`, `/dev/spidev*` and similar devices | A file whose registers hold fuzz input |
| Shared memory from another process | Private memory with fuzz input |
| A message from a POSIX queue, or a VxWorks, FreeRTOS or cFE one | The fuzz input as the message |

A missing file that is opened with `fopen` is listed in the report but not faked.

`bhf_work/auto/run.md` lists the files and variables each target missed. Provide the real ones when you can, since a real configuration file gets further than a fake one. A finding that needed a made-up environment variable has the verdict `lab_only`. Set that variable yourself when you run the harness by hand.

`bhf auto --list-fakes .` prints every function the shim replaces. To add a fake of your own, see [Extensions](extensions.md).

## Fuzz a server's socket code

A function that waits in `accept` gets no input from a fuzzer. With `BHF_DESOCKET=1`, the first connection it accepts delivers the fuzz input:

```sh
bhf generate-harness server.c --target serve --id H-SERVE --output bhf_work/harnesses
bhf build bhf_work --harness H-SERVE
BHF_DESOCKET=1 bhf fuzz bhf_work --harness H-SERVE --runtime-oracles on --time 5m
```

No port is opened. The connection reads the input and then ends. When the server has closed it and calls `accept` again, the run is over. Findings remember the setting, so `bhf replay` and `bhf minimize` work as usual.

Give it a captured request with `--seed-file request.bin` to get past the protocol's first checks.

It works for TCP servers only, and a server blocks if it sends more than about 200 KiB in reply. C++ servers run more slowly than C ones, because the harness restarts after each input. For a protocol with several messages in a row, use `bhf fuzz --protocol-profile`.

## Make a target repeatable

Set these in the shell that starts bhf. They need the shim.

| Variable | Effect |
|---|---|
| `BHF_FAKE_CLOCK=1` | Time starts at the same moment for every input and moves on with every read. Not with `--engine libfuzzer`. |
| `BHF_FAKE_DETERMINISM=1` | `rand`, `random` and `getrandom` give the same numbers for the same input |
| `BHF_FAKE_IDENTITY=1` | `getpid`, `getppid`, `getuid` and `getgid` return constants |
| `BHF_SCHED=1` | The input chooses which thread runs next, so races can be found and repeated |
| `BHF_SCHED_SEQUENCE=...` | The order of the threads, in hex, two digits for each choice |
| `BHF_RUNTRACE_SEED=...` | Other random contents for fakes and random numbers |
| `BHF_DISABLE_DLOPEN_FAKE=1` | Missing libraries stay missing. Use it when the target crashes in a faked one. |
| `BHF_RUNTRACE_SHIM=/path/to/libbhf_runtrace.so` | Load this shim |

A finding records `BHF_DESOCKET` and `BHF_FAKE_CLOCK`. Set the others again when you replay one.

`BHF_SCHED` works for native targets that use `pthread_create`. It switches threads when one starts, when one is joined, and where the code calls `bhf_sched_yield()`. Not for harnesses built with ThreadSanitizer.

## Collectors

A collector watches the processes, files and libraries of a target from outside. Use one where the shim does not run, such as on Windows or for a closed binary:

```sh
bhf fuzz bhf_work --harness H-PARSE --time 5m --collector auto
bhf binary fuzz ./server --collector auto
```

After fuzzing, bhf runs up to 16 saved inputs again and watches each one. `auto` uses the shim on Linux and Windows event tracing on [Windows](windows.md). You can also name a program of your own. It writes events as JSON lines that follow the `bhf.collector-event.v1` schema in `schemas/`.

A collector that lost events or lacked permission says so, and the run does not count as clean.

## Why a target ran without the shim

`behavioral_oracles` in `bhf_work/auto/run.json` says for each target whether the checks were on, and why not:

| Reason | What to do |
|---|---|
| The shim was not found | Put `libbhf_runtrace.so` beside `bhf`, or set `BHF_RUNTRACE_SHIM`. The Linux bundle installs it. |
| The harness ran under an emulator | Build and fuzz the code for the host as well |
| The language has its own checks, or none | See [Languages](#languages) |

On Windows and macOS there is no shim. A statically linked harness cannot load it either, and then `runtrace.jsonl` stays empty.
