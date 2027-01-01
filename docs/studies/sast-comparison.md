<!-- SPDX-License-Identifier: Apache-2.0 -->

# bhf and other static analyzers

**Question:** what does `bhf static-scan` report on real projects, next to the usual open-source analyzer of each language?

**Result:** far fewer findings, and nearly all of them about security. In the classes of security bug that the other tools reported, bhf reported findings too.

50 projects from GitHub in eight languages were scanned; one failed to clone. This compares how much and what kind of finding each tool reports. It does not say how many findings are real: bhf's rules are tested for that on a [labelled set](../../benchmarks/static/README.md), where at least 90% must be right.

## Findings per tool

"Security" counts findings with a CWE for injection, memory, crypto, secrets, SSRF, TLS, paths or randomness.

| Language | Tool | Projects | Findings | Security |
|---|---|--:|--:|--:|
| C | **bhf** | 10 | 1051 | 1051 |
| C | flawfinder | 10 | 8320 | 6724 |
| C | cppcheck | 9 | 1949 | 61 |
| C | semgrep | 10 | 1 | 0 |
| C++ | **bhf** | 7 | 246 | 246 |
| C++ | flawfinder | 7 | 1097 | 955 |
| C++ | cppcheck | 7 | 244 | 1 |
| Ada | **bhf** | 2 | 291 | 277 |
| Rust | **bhf** | 1 | 2 | 2 |
| Rust | clippy | 6 | 465 | 0 |
| Go | **bhf** | 6 | 78 | 78 |
| Go | semgrep | 6 | 23 | 20 |
| Go | gosec | 1 | 11 | 10 |
| Java | **bhf** | 6 | 48 | 48 |
| Java | semgrep | 6 | 3 | 3 |
| Python | **bhf** | 7 | 155 | 152 |
| Python | bandit | 8 | 10822 | 589 |
| Python | semgrep | 8 | 61 | 57 |
| Perl | **bhf** | 4 | 36 | 36 |
| Perl | perlcritic | 4 | 8570 | 0 |

![Findings per tool](../img/sast-volume.png)

![Share of findings about security](../img/sast-signal.png)

Most of the difference comes from a few rules. 9882 of bandit's findings are "`assert` used". flawfinder reports each call of a function such as `memcpy`, safe or not. perlcritic and clippy check style and correctness, not security.

## Speed

On 6 cores, the Linux kernel (37.2 million lines of C) took 40 seconds and 648 MB of memory. RocksDB took 2.4 seconds and Postgres 2.8.

## Limits

- gosec could analyze one project only, because the others need a newer Go than the 1.22 installed here.
- SpotBugs was left out for Java, because it needs compiled classes.
- No open-source analyzer for Ada was easy to install, so bhf's Ada numbers have nothing beside them.
- bhf has few rules for Rust. Run clippy too.
- bhf does not look for XSS, CSRF or session problems. [Static analysis](../static-analysis.md) lists what it covers.
- The bugs in bhf's rules that this study found were fixed before the counts above were taken.

## Run it again

```sh
bhf static-scan <project> --out out --sarif
```

The others ran as `bandit -r`, `semgrep --config p/<language>`, `flawfinder --csv`, `cppcheck --enable=warning,portability`, `gosec ./...`, `perlcritic --severity 3` and `cargo clippy`.
