<!-- SPDX-License-Identifier: Apache-2.0 -->
# Engine speed, memory and coverage (2026-12-25)

A second review of `bhf fuzz --engine builtin`, after the one of [2026-12-22](2026-12-22-builtin-engine-throughput.md). That one left the engine's decisions alone and made each take less time. This one asked what a fuzzer is for: how many edges of a target it reaches in a given time, next to AFL++ and libFuzzer on the same harness, and what it does not find at all. This page records what was measured.

## Environment

- Base: bhf 0.6.1 (`b1e55839`). Measured against builds of the branch that followed it, named where a table is not of the last one.
- 13th Gen Intel Core i9-13900H, 6 vCPUs, Linux 6.8, clang 18.1.3, AFL++ 4.09c, the libFuzzer of clang 18.
- Six libraries, each with its adapter in `benchmarks/engine-comparison/adapters`: cJSON (parse and print), zlib (`uncompress2`), libpng (decode an image with the simplified API), libyaml (parse to events), re2 (compile an expression and match) and SQLite (run SQL in memory). One small valid seed each, no dictionary, inputs of at most 4,096 bytes. ASan and UBSan in every build, those for AFL++ and libFuzzer too; AFL++ has its CmpLog build (`-c`) beside.
- One core for a campaign. The host ran other jobs, so a campaign's budget is CPU time, that of its whole process tree, and not wall time. Where two builds are compared, their runs alternate.
- Edges are counted by one neutral build of each target (`trace-pc-guard`), through which every campaign's corpus is run in the order it was made. An engine's own count of its edges is not used.

## Edges against AFL++ and libFuzzer

600 s of CPU time for each campaign, seeds 1 and 2, edges at 10%, 25%, 50% and all of the budget:

| Target | bhf | AFL++ | libFuzzer |
|---|---|---|---|
| libpng, seed 1 | 1,000, 1,017, 1,030, **1,031** | 798, 827, 854, **879** | 725, 768, 782, **805** |
| libpng, seed 2 | 1,026, 1,036, 1,039, **1,076** | 806, 834, 857, **890** | 713, 768, 811, **850** |
| libyaml, seed 1 | 1,623, 1,627, 1,628, **1,628** | 1,472, 1,575, 1,589, **1,620** | 1,193, 1,298, 1,395, **1,541** |
| libyaml, seed 2 | 1,624, 1,627, 1,628, **1,630** | 1,425, 1,545, 1,592, **1,597** | 1,226, 1,360, 1,482, **1,603** |
| re2, seed 1 | 2,546, 2,565, 2,579, **2,604** | 2,153, 2,218, 2,316, **2,379** | 2,254, 2,394, 2,420, **2,488** |
| re2, seed 2 | 2,568, 2,600, 2,728, **2,737** | 2,239, 2,247, 2,319, **2,419** | 2,245, 2,375, 2,390, **2,442** |
| SQLite, seed 1 | 5,274, 5,961, 6,356, **6,800** | 4,198, 4,783, 5,026, **5,312** | 3,786, 4,069, 4,386, **5,350** |
| SQLite, seed 2 | 4,982, 5,349, 5,519, **5,765** | 4,474, 4,981, 5,146, **5,758** | 3,763, 4,091, 4,619, **5,092** |

The same campaigns' executions for each second of CPU time, and the most memory a harness process took:

| Target | bhf | AFL++ | libFuzzer |
|---|---|---|---|
| libpng | 87,500 and 74,200; 67 and 62 MB | 15,100 and 14,100; 436 and 396 MB | 15,200 and 13,500; 495 and 415 MB |
| libyaml | 73,400 and 67,700; 20 and 19 MB | 24,400 and 22,300; 377 and 390 MB | 19,200 and 21,300; 249 and 242 MB |
| re2 | 9,200 and 3,300; 166 and 117 MB | 732 and 675; 616 and 655 MB | 570 and 675; 635 and 643 MB |
| SQLite | 9,200 and 8,800; 66 and 72 MB | 6,600 and 7,100; 552 and 488 MB | 5,100 and 5,700; 405 and 422 MB |

bhf itself took 22 to 43 MB. The targets take most of the time of their campaigns now: bhf's own share was 8% on libpng, 10% on libyaml, 4% on SQLite and 1 to 3% on re2.

These are six parsers with short inputs and two or three seeds, on one machine. They say which engine reaches more of these in this time, not which finds more bugs.

## Known bugs

[Magma](https://hexhive.epfl.ch/magma/) puts bugs that were once reported back into libraries, each with a condition in the code that says when an input triggers it. Five of its nine libraries were built here at its revisions, with its patches and start corpora and with ASan and UBSan, and each campaign had 240 s of CPU time. The table has the CPU seconds until a bug was first triggered. A dash is a campaign that did not trigger it; bugs that no engine triggered are left out.

| Program | Bug | bhf 0.6.1 | bhf | AFL++ | libFuzzer |
|---|---|---|---|---|---|
| libtiff, seeds 1 and 2 | TIF007 | – | 4, 13 | 7, 80 | 36, 102 |
| | TIF014 | – | –, – | 6, 186 | –, – |
| libsndfile, seeds 1 and 2 | SND001 | 4 | 6, 11 | 225, – | 1, – |
| | SND005 | 6 | 29, 32 | –, – | –, – |
| | SND006 | 77 | –, – | 115, – | –, – |
| | SND007 | – | 104, 92 | –, – | –, – |
| | SND017 | 0 | 0, 0 | 0, 0 | 0, 0 |
| | SND020 | – | 44, 11 | 1, 36 | –, – |
| | SND024 | – | 90, 78 | 112, – | –, – |
| libxml2, seed 1 | XML001 | – | 12 | 1 | 2 |
| | XML002 | – | 37 | – | – |
| | XML003 | 12 | 11 | 7 | 2 |
| | XML009 | 83 | 40 | 192 | – |
| | XML017 | 1 | 0 | 1 | 0 |
| SQLite, seed 1 | SQL002 | | 28 | 220 | – |
| | SQL018 | | 162 | – | – |
| libpng, seed 1 | PNG003 | 1 | 1 | 2 | 22 |
| | PNG006 | – | 2 | 26 | 5 |
| | PNG007 | – | 173 | – | – |

Of these 19 bugs bhf triggered 17, AFL++ 14 and libFuzzer 8. bhf 0.6.1 had one campaign on each program but SQLite: it triggered 8 bugs where the first campaign of bhf now triggered 15, at 104 executions for each second of CPU time on libtiff, 6 on libsndfile, 209 on libxml2 and 11,400 on libpng, where that one had 3,900, 3,700, 1,500 and 50,200. bhf now did not trigger TIF014, which needs an image of more than a million strips, and SND006, a FLAC frame with another number of channels than its file, which 0.6.1 came upon once. The sanitizers do not see every bug that is triggered, so not each of them is a crash that an engine saves.

## Before and after

30 s of CPU time for each campaign, seeds 1 to 3. Edges, the median and in brackets the least and the most:

| Target | bhf 0.6.1 | bhf now | AFL++ | libFuzzer |
|---|---|---|---|---|
| cJSON | 227 (226–227) | 246 (245–249) | 243 (232–246) | 239 (235–250) |
| zlib | 225 (214–225) | 238 (236–238) | 225 (224–229) | 240 (235–240) |
| libpng | 616 (592–617) | 1,010 (1,000–1,014) | 783 (769–820) | 744 (737–753) |
| libyaml | 1,259 (1,141–1,295) | 1,597 (1,566–1,602) | 1,390 (1,387–1,413) | 1,350 (1,335–1,371) |
| re2 | 2,067 (2,048–2,114) | 2,512 (2,412–2,568) | 2,171 (2,133–2,184) | 2,218 (2,201–2,263) |
| SQLite | 3,754 (3,743–3,860) | 4,684 (4,613–4,791) | 4,099 (3,962–4,168) | 3,952 (3,944–4,071) |

Executions for each second of CPU time, and the most memory a harness process took (medians):

| Target | bhf 0.6.1 | bhf now | AFL++ | libFuzzer |
|---|---|---|---|---|
| cJSON | 26,200; 483 MB | 133,100; 42 MB | 46,100; 445 MB | 41,700; 545 MB |
| zlib | 29,700; 342 MB | 118,500; 36 MB | 43,800; 351 MB | 29,700; 416 MB |
| libpng | 8,520; 275 MB | 79,200; 50 MB | 12,200; 379 MB | 15,700; 395 MB |
| libyaml | 3,050; 166 MB | 63,400; 19 MB | 26,100; 203 MB | 37,500; 232 MB |
| re2 | 297; 502 MB | 8,150; 66 MB | 3,150; 552 MB | 5,660; 507 MB |
| SQLite | 1,660; 375 MB | 8,920; 38 MB | 5,600; 414 MB | 6,340; 392 MB |

bhf itself took 19 to 42 MB before and 20 to 39 MB after.

## Other languages, Windows, and whole sweeps

Executions a second and edges of one harness each:

| Harness | bhf 0.6.1 | bhf now |
|---|---|---|
| Go, `Decode` of BurntSushi/toml | 18,100; 479 (385–523) edges | 70,300; 984 (982–987) edges |
| Go, the loader of a JSON policy file, made for the test | 45,100; 212 (208–232) edges | 338,000; 519 (516–531) edges |
| Go, `Unmarshal` of `gopkg.in/yaml.v3` | did not build | 34,200; 2,056 (1,999–2,059) edges |
| JavaScript, three small parsers | 532, 809 and 194 | 10,512, 12,738 and 4,172 |
| Python 3.12, three small parsers | 13,602, 18,172 and 15,531 | 42,468, 48,617 and 29,386 |
| Lua, two small parsers | 1,197 and 1,392 | 4,091 and 4,620 |
| C on Windows Server 2022, cJSON | 181, 248 and 342; 175 to 179 edges | 47,215, 47,549 and 49,708; 202 to 205 edges |

The Go rows are 10 s of CPU time with seeds 1 to 3, the median and the range, with the edges counted by one build of the harness for both. The others are by wall time: 10 s for the interpreted languages, and three runs of 20 s in turn on Windows.

Since a Python or JavaScript target is now searched by what it compares, one that takes a magic, a keyword and a number in turn is passed within 10 s with each of five seeds, where none was.

`bhf auto --max-targets 12 --per-target-time 1 --jobs 1`, which compiles more than it fuzzes: zlib 170 to 98 s, cJSON 149 to 88 s, libyaml 497 to 272 s. In CPU time, 159 to 85 s, 122 to 76 s and 452 to 228 s.

## Where the time went

Shares and costs are of ASan and UBSan builds on one core.

| Before | Change | Measured |
|---|---|---|
| Every edge called a hook, and every comparison another | clang builds count edges with `inline-8bit-counters`; the comparison hooks do nothing until an input is run for its comparisons, and the calls to them are taken out of the code meanwhile | A harness's CPU time for one input, over the same inputs and with the same ASan options, runs in turn: cJSON 38.0 to 18.3 us, zlib 157 to 23.6, libpng 38.3 to 19.3, libyaml 60.5 to 25.2, re2 2,870 to 562, SQLite 396 to 114 |
| The engine read and cleared the maps after every input | The driver compares an input's counters with what the run has seen, and says when they show nothing | Executions a second: SQLite +47%, libpng and libyaml +19%, zlib +16%, re2 +15%, cJSON +7% |
| A round trip between the engine and the harness for each input | As many inputs as have shown nothing since the last that did, 64 at most, are made ahead and run one after another | Executions a second: cJSON 95,100 to 204,800, zlib 82,000 to 162,000, libpng 55,800 to 89,200, libyaml 44,100 to 66,700, SQLite 8,000 to 8,700 |
| Up to hundreds of runs of each kept input to find bytes that do not matter to it, and four to see that it does the same each time: 83% of the runs on re2, 44% on SQLite | One more run, which records the comparisons too | Part of the 30 s campaigns [above](#before-and-after) |
| A new process for each input that was kept, 5 to 11 ms of CPU time | A fork of one that has not run any | 60,000 executions of libyaml 13.9 to 6.6 s of CPU time |
| Two starts of the harness for a crash, and a core dump of a tenth of a second | Two forks, one for a crash that was reported before, and no dump | A target that crashes on a fifth of its inputs, 300 executions: 17.0 to 0.6 s, in firejail 40 to 1 s |
| Slow entries of the corpus were picked as often as quick ones | An entry's weight goes by its time too, and one that is the way to no edge has a tenth of it | Executions a second: re2 819 to 3,852, SQLite 2,132 to 3,642, libyaml 12,500 to 19,000; 3.75% more edges over the six |
| What an input takes was taken for what its changed copies take. In libtiff's reader one kept input of 464 bytes had copies that reserve a gigabyte for more than a second each | A copy that takes long counts as many picks of its parent as had fitted into that time | Executions a second: libtiff +31% (median of three); edges: libpng +3.2%, SQLite +2.2%, libyaml +0.3%, re2 -0.4% |
| ASan's quarantine of 256 MB, and a stack trace for every allocation | 16 MB and none in the loop; a finding's input is run again with the usual options | A harness's memory: 163 to 495 MB before, 31 to 92 MB after |

## What it could not find

Each of these is a test in the repository, with a small target made for it:

- **A leak on an input that reaches nothing new.** One block is lost when two known branches are taken together. Six runs of 5 s ran into it tens of thousands of times each and reported nothing; it is now found, as libFuzzer finds it.
- **A crash that takes more than one input.** A target that crashed the persistent process 134 times in 3,000 executions had "0 findings". The fewest inputs that repeat the crash are saved now, with the command that does.
- **A target that some input leaves stuck.** A receiver with a fault state that it does not leave gave 8 of its 23 edges in five million executions, at a stability of 100%. A new process takes over now, and all 23 are reached in 60,000. On the six libraries no process is taken for stuck, and the looks cost 0.05% to 0.3% of the runs; over 120 pairs of runs the edges are the same (-0.03% on average).
- **What a search looks for.** A failed `strstr`, `strcasestr` or `memmem` left the engine nothing to go by, as it is no comparison. What was looked for is put into the input now.
- **What an earlier run found.** A second run on a harness began again with the seeds alone, and with the same random numbers.

## Memory

- A harness process stays as it was after its first inputs, and one that keeps memory, descriptors or threads of every input makes way for a new one between two inputs.
- `bhf fuzz` has a memory limit by default, as `bhf auto` has.
- In a sandbox the limit was held against the size of the sandbox's own process. It is held against the harness now.
- The engine keeps the last 1,024 to 2,048 inputs of its process, 2 MB, which costs no time that can be measured (400,000 executions of cJSON: 3.03 and 2.99 s of CPU time with and without).

## Not done

- A build without sanitizers for most of the runs, with the sanitized one for the inputs that show something new (as AFL++'s SAND mode has it), would make up to twice as many executions a second on four of the six targets. It needs a second build of each harness and can miss a bug that an input reaches with edges that are all known, which is what most of a campaign's inputs do. It was left out until there is a comparison on known bugs.
- Entries of the corpus are not replaced by shorter ones that reach the same: over the six targets the effect was within the noise.
- The workers of a campaign do not share out what the comparisons of an input suggest. Three workers for 40 s on libpng, libyaml, re2 and SQLite, two seeds each, reached 1.7, 0.4, 1.0 and 0.6% fewer edges at a quarter, a half, three quarters and the end when each tried its third of the replacements: what one leaves to another is found later than its own.
- Inputs that are kept only because they reach something more often than before are checked like those that reach a new edge: run once more in the same process, and once in a new one. Without the run in a new process, libpng, libyaml, re2 and SQLite on one CPU, 30 s of CPU time and four seeds each, reached 4.5, 1.9, 1.2 and 0.9% more edges on average at a tenth, a quarter, a half and the end. That run is what finds a crash that the persistent process hides, and with a second CPU idle it takes nothing from the loop. Without either run the gain at the end was gone (-0.4%): inputs whose news do not hold fill the corpus, and libyaml and re2 made over 40% fewer executions.
