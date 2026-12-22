<!-- SPDX-License-Identifier: Apache-2.0 -->
# Builtin engine throughput and memory (2026-12-22)

A review of where `bhf fuzz --engine builtin` and `bhf auto` spend time and memory, and the changes that came out of it. This page records what was measured before and after. The mutators draw from the generator as they did and build the same bytes for a seed (`crates/fuzz_engine/builtin/tests/mutation_stream.rs` pins the stream, with digests taken before the first change), and the coverage feedback is what it was: the engine does the same work for an input, in less time.

## Environment

- Base `1a9df2b4` (main), measured against the commits `6424a38e` to `c7a2b815` on top of it (the Ada rates against the later commits named with them).
- 13th Gen Intel Core i9-13900H, 6 vCPUs, Linux 6.8, clang 18.1.3. The host ran other builds during the runs; rates for one binary vary by about 3% from run to run, so each pair below was run alternately.
- Harness: `benchmarks/harnesses/libfuzzer.c` around `benchmarks/engine-comparison/adapters/cjson_adapter.c` (cJSON `fb16e5cf3587`) and `zlib_adapter.c` (zlib `e3dc0a85b703`), and around a loop that reads every input byte once ("byte loop"). `bhf generate-harness` and `bhf build` as `benchmarks/engine-comparison/trade_study.py` runs them for a provided harness: ASan and UBSan, `trace-pc-guard,trace-cmp`.
- Campaign: `bhf fuzz --engine builtin --time 20s --rng-seed 1 --max-len 4096 --len-control 0 --timeout 1s --workers 1 --sandbox none`, one eight-byte zero seed, bhf and the harness pinned to one CPU with `taskset`.

## Executions a second

| Target | Before | After | Ratio | Edges in 20 s, before and after |
|---|---|---|---|---|
| cJSON | 7,450 | 58,240 | 7.8x | 346, 352 |
| zlib | 20,990 | 80,860 | 3.9x | 94, 564 |
| byte loop | 13,190 | 111,200 | 8.4x | 9, 9 |
| cJSON, length control on (default), 30 s | 7,220 | 51,970 | 7.2x | 346, 348 |
| cJSON, length control on, 240 s | 3,450 | 41,740 | 12.1x | not recorded |

An Ada harness runs on the same loop with an event log in place of the driver's maps. Two small packages built by `bhf auto` (GNAT 13), then `bhf fuzz --time 8s --workers 1 --sandbox none` on one CPU, with the later commits `284fd831` and `1c07f97a`:

| Ada target | Before | After | Ratio |
|---|---|---|---|
| A loop over the input's characters | 34,700 | 79,000 | 2.3x |
| An index check that fails on half the inputs (a handler event every execution) | 25,200 | 90,200 | 3.6x |

A harness in an interpreted language spends its time in the interpreter, and there in bhf's coverage agent: with the Python harness, bhf itself was 4% of the CPU. The Python (`python_runtime/bhf_cov.py`), Ruby (`ruby_runtime/bhf_driver.rb`) and Perl (`perl_runtime/Devel/BhfCov.pm`) agents hashed the file's path and the line, and formatted the line for the covered-line list, on every line event, and the PHP driver did the same for every line pcov reported after every input. Each now does both the first time a line runs; the Python agent also stops the events of files outside the traced prefix. The Lua driver's hook (`lua_runtime/bhf_driver.lua`) asked Lua what a function is, which builds its source strings, at every call and return, those of the C function a target calls for each byte among them; it now asks once a function. The Ruby, Perl and PHP drivers also hold the map's file open, where they opened and closed it for every input (a twentieth to a tenth of the rate). A function that loops over the input's bytes in each language, built by `bhf auto`, then `bhf fuzz --workers 1 --sandbox none` on one CPU for 8 seconds (Python) or 6 (the others):

| Target: a loop over the input's bytes | Before | After | Ratio |
|---|---|---|---|
| Python (CPython 3.12, `sys.monitoring`) | 6,750 | 23,470 | 3.5x |
| Ruby 3.2 | 1,570 | 13,900 | 8.9x |
| Perl 5.38 | 1,930 | 10,500 | 5.4x |
| PHP 8.3 (pcov 1.0.11) | 7,630 | 43,000 | 5.6x |
| Lua 5.4 | 406 | 1,437 | 3.5x |

A Go harness asks `runtime/coverage` for every counter of the program after every input and reads them back; its runtime now reads a one-byte counter, as nearly all are, in the loop itself, not through a function call: 44,500 to 49,000 executions a second on the same loop, with the same queue from one seed (20,000 executions).

In a Java campaign bhf was half the CPU, and 15% of the whole was clearing and reading the hit-count map for each input, which the Java agent never writes (its counts are the edge map's own bytes); the Go runtime is the same. Both now say so in the second half of the `BHF_COV_EXTENT_SHM` word, and the engine leaves that map alone, looking every 64 executions that it is still clear. The byte loop in Java went from 87,100 to 103,500 executions a second and in Go from 50,000 to 56,000, each with the same queue from one seed (20,000 executions).

Each agent's map is the same byte for byte: a campaign of a set number of executions from one seed (4,000 for Python, 1,500 for the others) leaves the same coverage map and the same queue with either agent (and, for Lua, the same covered-line list), and the Python agent's two backends (`sys.monitoring`, `sys.settrace`) agree with and without a traced prefix. The Python, Ruby, Perl and PHP lanes' tests now check each agent's map against the documented hash of the lines that ran, and that an agent keeps nothing for a file name that is not the target's (an evaluated string has a name of its own each time); the Lua lane's follow the line events through a C call and a call into another chunk and back.

The covered-line list (`covered-lines.txt`) is not the same, and was not the same from run to run before: the engine re-runs each new queue entry in a process of its own, and that process, like the campaign's, wrote the lines it had covered over the list. A campaign's list ended as the lines of whichever process wrote last. With the old agents the Ruby campaign above listed 9 of the 11 lines it ran and the Perl campaign 11 of 12; a process that runs one input now adds its lines to the list, and the three lanes list every line in each of three runs.

Each rate is the mean of two runs. Before, the rate fell as a campaign went on: the mutator's work grew with the length of the inputs in the corpus, which is why the 240-second run is slower than the 30-second one. zlib's base rate was spent on a corpus of four inputs that did not get past the stream header in 20 seconds.

## The same campaign

With a number of executions instead of a time (`--iterations`), the two builds run the same campaign: the same inputs in the same order, the same entries kept. The queue each wrote was compared by its files' names, which are the sha256 of their contents.

| Target | Executions, seed | Queue entries, edges | Queue the same | Wall time, before and after |
|---|---|---|---|---|
| cJSON | 30,000, `--rng-seed 7` | 177, 344 | yes | 3.2 s, 1.2 s (20,000 executions) |
| zlib | 200,000, `--rng-seed 11` | 3, 90 | yes | 12.1 s, 4.0 s |
| zlib | 1,200,000, `--rng-seed 11` | 211, 544 | yes | 80.6 s, 24.5 s |
| cJSON, `--frame` (a length, a payload, a CRC-32) | 150,000, `--rng-seed 7` | 231, 335 | yes | 14.4 s, 3.8 s |

Stability was 100% and every new entry's fresh-process re-run came back clean in each run of both builds. The `--frame` run is with the later commit that sums a frame's CRC from a table and does not repair a second time the child the codec has just made; that commit took the run from 4.0 s to 3.8 s.

## Where the time went

Measured with `perf` on the cJSON campaign, as shares of all CPU time of bhf and the harness together.

| Before | Share | Change |
|---|---|---|
| The mutator asked every mutation kind whether it applied, and several built all their candidates to answer: `Interesting` allocated a vector for each placement (nine per input byte), the CmpLog splice copied an operand per candidate and compared at every offset | about half | The kinds answer without building anything; `Interesting` counts its placements and builds the one picked; the splice searches with `memchr` |
| The hit-count and edge maps were read a byte at a time, 65,536 iterations each, after every execution | about 30% of what was left | Read a word at a time, skipping empty blocks, and only as far as the edges the driver has numbered (`BHF_COV_EXTENT_SHM`) |
| A base's CmpLog splice sites were searched for on every mutation of it | about 15% of what was left | A pool entry keeps how many sites each operand has; a mutation searches for the one operand it picked |
| The harness hashed both operands of every integer comparison a byte at a time for the value-profile log, long after the log was full | about 10% of what was left | The hook returns first when the log has no room, and looks a token up with one multiplication |
| The pool was weighed again for every pick; the corpus directories were made again, and the event log, runtrace log and `/proc/<pid>/statm` opened by path, on every execution | a few percent each | A Fenwick tree of the weights; directories made once; files held open |

After the changes the harness is about 70% of the time on cJSON (ASan's allocator and the coverage callbacks most of it), and bhf's own code about 15%; the rest is the two processes' system calls.

## Memory

bhf's own resident size on the 240-second cJSON campaign, sampled every 20 seconds: 28 to 29 MB throughout after the changes (10.0 million executions), 27 to 32 MB before (0.83 million). The harness's resident size is ASan's quarantine and grows to a few hundred megabytes in both.

The interpreted lanes' harness processes, whose agents now keep a table of the lines that have run, sampled at 8, 20 and 36 seconds of a 40-second campaign on the byte loop: Python 13.1 MB, Ruby 20.6 MB, Perl 8.8 MB, PHP 18.6 MB and Lua 2.7 MB at each sample, with bhf at 17.5 to 18.0 MB. A Perl target that evaluates a string for each byte of its input stays at 8.6 MB over 20 seconds; the first version of the line table kept a mark for every file name, each evaluated string's among them, and reached 213 MB in that time (`374632be` keeps only the traced files, and the agents' tests hold them to it). The same kind of target in the other lanes, 20 seconds each: Python 13.1 MB (code compiled under a new file name for each byte), Ruby 21.1 MB (the same with `eval`), PHP 18.9 MB (`eval`), Lua 2.9 MB (a closure and a loaded string for each byte), each the same at 5, 12 and 20 seconds.

On `89ca9355`, the last commit that changes code, over longer runs of the byte loop (resident sizes at three samples through each run): a C harness with ASan for 120 seconds, 13.8 million executions at 115,200 a second, bhf at 18.7 to 18.8 MB and the harness at 422 to 426 MB (ASan's quarantine); a Java harness for 150 seconds, 18.9 million executions at 125,900 a second, bhf at 17.5 MB and the JVM at 111 MB; a Go harness for 150 seconds, 8.5 million executions at 56,500 a second, bhf at 17.8 MB and the harness at 7.2 MB. Four workers on the C harness for 30 seconds (`--workers 4`): 76,300 to 81,400 executions a second each, 317,800 in all, every worker ended and no process or event file was left.

What a long campaign could hold on to, found by reading the code and fixed:

- Each pool entry kept room for all 2,048 records of a CmpLog capture after dropping all but a handful (up to 128 KiB an entry), and a second whole copy of its bytes for colorization, which changes only the first 64. Neither was counted in the pool's byte budget.
- The end-of-campaign queue merge of a `--workers` campaign held every input of every worker's queue in memory, twice.
- The cmplog harvest after a pass, and the copy of a worker's log into its parent's, read a whole runtrace log into memory; the log has no size limit.
- The in-loop symbolization cache had no limit; the sink-taint tracker kept an input for sinks that can no longer be confirmed.
- On Windows a section handle stayed open for each shared map of each pass.
- The fork server's event log, which a harness with the event runtime (an Ada harness) appends to for every execution, was kept whole on disk until the fork server stopped: 35.7 MB after 7 seconds of the Ada index-check harness above, which is about 18 GB an hour. On Linux the part that has been read is now released every 4 MiB (a hole in the file: its length and the harness's offset stay as they were), and the same run holds 2.3 MB on disk at the same point, at the same rate.
- A `--workers` campaign that returned an error left its workers running; a per-spawn run left its events file, and on a failed wait its harness, behind; the loop could wait for good on a stderr pipe a descendant of the harness still held.

## `bhf auto`

A sweep's time is the compiler's: on a six-target sweep of libyaml (`--max-targets 6 --per-target-time 2 --jobs 2`) clang was 76% of all CPU time and bhf 4%; on re2, 96% and 2%. One thing bhf did add: every `make` ran `clang++ -fsyntax-only` and `clang -print-file-name=libstdc++.so` first, over a hundred times each in a three-target sweep. Remembered for the run, the libyaml sweep went from 131.6 s of CPU to 118.7 s, with the same seven targets fuzzed and the same fifteen findings.

## Checks

- `cargo nextest run -p bhf --lib` and `cargo nextest run --workspace --exclude bhf` pass.
- The fuzz-loop integration tests (`redqueen_cmplog`, `auto_int_cmplog`, `fuzz_hit_count_buckets`, `auto_hitcount_buckets`, `driver_inline_counters`, `stack_depth_novelty`, `fuzz_stability`, `fuzz_frame_cli`, `fuzz_extension_stages`, `fuzz_live_corpus`, `fuzz_worker_sync`, `fuzz_multicore_flags`, `fuzz_libfuzzer_engine`, `fuzz_crash_throughput`, `fuzz_interrupt_cleanup`, `fuzz_cli`, `fork_server`, `fuzz_differential_in_loop`, `corpus_cli`) and the binaries the pull-request lane runs (`custom_harness_flow`, `m19_*`, `auto_c_common_cli`, `capability_cli`, `collector_mock`, `project_build_consent`, `offline_dist_scripts`, `release_bundle_manifest`) pass.
- Four of those tests failed on this host before any change. The host has firejail, and its bubblewrap cannot make a user namespace, so bhf sandboxes harnesses with firejail here, which the CI runners do not. Two failures were faults in bhf, fixed in `7feebb0b`: firejail exited 0 for a harness that crashed under ASan, so `bhf minimize` could not reproduce a crash; and the runtime shim recursed without end in a program with a `getenv` of its own, such as the bash firejail starts everything through, so no Ada harness started under `bhf auto`. The other two were tests that assumed no sandbox, and now ask for none.
- Five `replay_cli` tests failed on this host before any change, for the same reason. One was a fault in bhf, fixed in `595d134f`: a replay under firejail ran without the runtrace shim, because firejail takes `LD_PRELOAD` out of the environment and `bhf replay` did not pass it on as `bhf fuzz` does. The other four assumed no sandbox (the signal that killed a harness, a process id the harness wrote) and now ask for none. All 67 pass.
- The lanes' own tests (`auto_python_lane`, `auto_ruby_lane`, `auto_perl_lane`, `auto_php_lane`, `auto_php_coverage`, `auto_lua_lane`, `auto_lua_hook`, `auto_lua_methods`, `auto_coverage_scope`, `auto_ada_coverage`, `replay_cli`, `binary_fuzz_cli`) pass with the later commits, and the lists above were run again on them.
- The four gates of `benchmarks/engine-comparison/run.py` (`--case all --engines builtin --trials 5 --budget 8`): five of five solved for each, before and after, at a median of 0.25 to 0.28 s.
- The tests only the nightly runs, on the last commit that changes code (`89ca9355`): the three cold-solve discriminators of `redqueen_cmplog`, the `engine_parity` cold-solve sweep (magic byte, constant gate and length field, each solved), the `fuzz_crash_throughput` benchmark and the Lua hook's timing test pass.
- `cargo clippy --workspace --all-targets` has no warning, and `cargo check --target x86_64-pc-windows-gnu -p bhf --lib` passes.

## Measured and not changed

- A third and more of a campaign's executions are of inputs it has already run (33% on cJSON, 40% on zlib, 42% on the byte loop). `MutatorSuite` remembers its recent outputs to avoid that (#219), but the fuzz loop builds a suite for each mutation, so the memory is never used there. With one suite for the pass the repeats fell to 26%, 23% and 28%, and the kinds picked moved toward the costlier generators: inputs not run before, per second, went from 40,000 to 46,900 on zlib and from 46,000 to 55,700 on the byte loop, and fell from 29,100 to 26,300 on cJSON, with coverage after 15 seconds the same within noise. That is a change in which mutations are made, not in how fast, and it needs a coverage study over many seeds before it is turned on.
- A campaign whose target crashes on most inputs runs a few hundred executions a second: the harness process is started twice for each crash (the fork-server again, and a fresh process to take the report), and starting an ASan process is 88% of that campaign's time.
- Thin LTO and one codegen unit for the release profile changed no rate measurably (the binary is 11% smaller and takes five times as long to build).
- The per-source objects of a harness build are not kept from one repair round, or one target, to the next. That is where a sweep's compile time would come down.
- Under firejail a harness that a signal kills is reported to bhf as an exit status of 128 plus the signal, not as the signal: a crash with no sanitizer report (BHF-210) is not recorded from a campaign that runs under firejail, and a replay of one under firejail is a mismatch. Reading such a status as the signal is a decision about what a finding is, and was left alone.
- A JavaScript harness runs 2,300 executions a second on the byte loop, and 80% of that is V8's own coverage collection (`Profiler.takePreciseCoverage` walks every function of every script the process has loaded, node's own among them, for each input). The driver has no cheaper way to ask; an agent that instruments the target's source would be one.
- The Rust lane on the same byte loop, unchanged: 92,000 executions a second. The Python, Ruby, Perl, PHP, Lua and JavaScript agents write no hit-count map either and do not yet say so in the word (bhf is a few percent of those campaigns' CPU). A campaign without the fork server (`--no-fork-server`) runs 180 a second on the cJSON harness, 96% of it the ASan process starting; bhf is 3%.
- A campaign with more than one worker, or one whose fork server is restarted, still ends with the covered-line list of whichever process wrote last: each process writes its own set. Only the single-input processes were changed to add to the list.
