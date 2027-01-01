<!-- SPDX-License-Identifier: Apache-2.0 -->

# Harness protocol

A harness can take its inputs in three ways. bhf finds out which one a program uses before it runs it.

| `harness_protocol` | How inputs arrive | Used by |
|---|---|---|
| `bhf_framed` | Many inputs over a pipe, in one process | All harnesses that bhf generates, except Ada |
| `stdin_event_log` | On stdin, with the results in an event log | Ada |
| `libfuzzer_single_input` | One file name as an argument, in a new process each time | A program built with `-fsanitize=fuzzer` and without bhf's driver |

The summary of a run, `bhf_work/fuzz_runs/<harness>-latest.json`, has this value under `execution`, with `forkserver` beside it. If `forkserver` is false, every input starts a new process.

## The framed protocol

bhf starts the harness with `BHF_FRAMED=1`. The harness writes one byte when it is ready. Then bhf sends a 32-bit little-endian length and that many bytes for each input, and the harness answers each with one byte. Coverage goes through [shared memory](instrumentation.md).

`c_runtime/bhf_driver.c` has the reference implementation, and the engine's side is in `crates/cli/src/fuzz.rs` and `crates/cli/src/fuzz/`.

The driver also runs a harness by hand: `./main input1 input2` runs the files one after another in one process.

On Linux the driver can run as a zygote too. It does the start-up work once and then forks a process when the engine needs a new one. `crates/cli/src/fuzz/zygote.rs` describes the messages.

## How bhf recognizes a harness

`detect` in `crates/cli/src/protocol_detect.rs` decides, for `bhf fuzz`, `bhf replay`, `bhf minimize` and `bhf report --backfill`. The first match wins:

1. `harness-protocol.json` beside the program says `"input_mode": "framed"`. `bhf project run` writes this file.
2. The program is a script that contains `BHF_FRAMED`.
3. The program contains libFuzzer and not bhf's driver.
4. A `main.c` or `main.cpp` of the harness contains `BHF_FRAMED`. bhf looks beside the program and in the harness directories of the work directory.
5. The program contains the strings of bhf's driver.
6. There is a `main.c` or `main.cpp` without `BHF_FRAMED`. bhf takes it for a libFuzzer target.
7. Anything else is taken for an Ada harness.

If you write a runtime for a new language, put the string `BHF_FRAMED` in the launcher.

## libFuzzer

The C and C++ harnesses define `LLVMFuzzerTestOneInput`, so one source gives both programs:

| Command | Program | Run it with |
|---|---|---|
| `make` | `main`, with bhf's driver | `bhf fuzz` |
| `make libfuzzer` | `main_libfuzzer`, with libFuzzer | `bhf fuzz --engine libfuzzer`, which builds it if needed |

If you give `bhf fuzz` a libFuzzer program of your own, it runs without coverage, one process for each input. Generate a harness around the fuzz target to get both back:

```sh
bhf generate-harness fuzz_target.cc --target LLVMFuzzerTestOneInput
```

[For libFuzzer users](../libfuzzer.md) compares the options.
