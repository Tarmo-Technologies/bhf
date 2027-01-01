<!-- SPDX-License-Identifier: Apache-2.0 -->

# Static analysis

```sh
bhf static-scan path/to/src --work-dir bhf_work
```

Nothing is built or run. The findings go to `bhf_work/results/static/static-report.json`, with `.md` and `.sarif` files beside it, and into `bhf_work/results/INDEX.md` together with any fuzz findings. To write a report without touching `results/`, use `--out report-dir`.

To scan and fuzz in one run:

```sh
bhf auto path/to/src --static --work-dir bhf_work
```

Without `--static`, `bhf auto` runs the rules only on targets that it could not build or fuzz.

## Read the results

Start with the `issues` list, which has one entry per root cause. Ten sinks fed by the same source are one issue. Issues are sorted by a priority from 0 to 10 and carry a one-line fix.

Each finding says how input gets there:

| `reachability` | Meaning |
|---|---|
| `source_reachable` | Program input flows into the finding, or into the function around it |
| `isolated` | The tree reads input, but none of it was seen to reach this function |
| `unknown` | The scan could not tell |

Input means a value from an API such as `getenv()`, `input()`, `request.args` or `os.Getenv()`, and parameters with names such as `argv`, `request` or `user`. For a data flow, `analysis.trace` lists each step from source to sink. GitHub code scanning and editors draw the same path from the SARIF file.

These are estimates from the source. `analysis_gaps` lists the files and functions that the scan left out.

Look up any rule by its id:

```sh
bhf rules show BHF-304
```

## Confirm a finding by fuzzing

`bhf auto --static` compares each static finding with the crashes and runtime findings at the same file and line.

- When one matches, the static finding becomes `fuzz_confirmed`, with high confidence. Fix these first.
- When the fuzzer showed that the function cannot get attacker input, the verdict becomes `lab_only`.
- Otherwise nothing changes. A place that the fuzzer did not reach can still be reachable.

## Suppress a finding

Put a comment on the line, or on its own line just above:

```c
strcpy(dst, src);  // bhf:ignore[BHF-401]
```

Name rules or CWEs in the brackets. A bare `bhf:ignore` drops every finding on the line. `# nosec` and `# nosemgrep` work the same way, and in Ada write `-- bhf:ignore`.

To keep suppressions out of the source, pass a file with `--suppressions`:

```json
{
  "suppressions": [
    { "rule_id": "BHF-401", "path": "src/log.c", "line": 42, "reason": "fixed-size source" }
  ]
}
```

Turn whole rules off with `--disable-rule BHF-406`, or run only some with `--enable-rule`. Both can be repeated. To share the choice, put it into a policy file:

```json
{ "rules": { "disabled": ["BHF-406", "BHF-553"] } }
```

```sh
bhf static-scan path/to/src --policy bhf-policy.json --suppressions bhf-suppressions.json
```

## Use it in CI

```sh
bhf static-scan . --since origin/main --fail-on high
```

`--fail-on` makes bhf exit with 1 when a finding has that severity or a higher one. It also exits with 1 when the scan itself fails.

`--since` scans only the files that changed since a revision. That is quick, and it is how you keep old findings from failing a build. The report then covers those files only.

To track a whole tree over time, compare with an earlier report:

```sh
bhf static-scan . --baseline last-release/static-report.json
```

Each finding is marked `new` or `unchanged`, and the output counts the ones that are resolved. A finding that only moved to another line counts as unchanged. `--baseline` does not change the exit code. `--fail-on` counts unchanged findings too.

On a host with little memory, lower `--jobs` and set `--max-memory-mb`. When the scan reaches the limit, it skips the remaining files and lists them under `analysis_gaps`.

[Continuous integration](ci.md) shows whole pipelines.

## What the rules find

"All" means Ada, C, C++, Go, Rust, Java, Python, Perl, JavaScript and TypeScript.

| Weakness | CWE | Languages |
|---|---|---|
| Command injection | 78 | All |
| Path traversal | 22 | All |
| Hard-coded secrets | 798 | All, the other languages that bhf fuzzes, and configuration files |
| Weak cryptography, insecure random numbers for secrets | 327, 338 | All but Rust |
| SQL injection | 89 | Ada, C++, Go, Java, Python, JavaScript, TypeScript |
| Allocation size from input | 789 | Ada, C, C++, Go, Rust, Java |
| Log injection | 117 | C, C++, Go, Rust, Java, Python |
| XML external entities | 611 | C, C++, Java, Python, JavaScript, TypeScript |
| Server-side request forgery, TLS checks turned off | 918, 295 | Go, Rust, Java, Python, JavaScript, TypeScript |
| Unencrypted transport | 319 | C++, Go, Java, Python, Perl, JavaScript, TypeScript |
| Open redirect, cookie flags | 601, 614, 1004, 1275 | Go, Java, Python, JavaScript, TypeScript |
| Code injection | 94 | Java, Python, Perl, JavaScript, TypeScript |
| Unsafe deserialization, LDAP injection | 502, 90 | Java, Python, JavaScript, TypeScript |
| JWT, CSRF and frame protection turned off | 347, 352, 1021 | Java, Python, JavaScript, TypeScript |
| Unsafe reflection | 470 | Java, Python |
| JNDI injection | 917 | Java |
| Template injection | 1336 | Python, JavaScript, TypeScript |
| Cross-site scripting, NoSQL injection, mass assignment, prototype pollution, regular expressions from input | 79, 943, 915, 1321, 1333 | JavaScript, TypeScript |
| Use after free, double free, leaks, address of a local returned | 416, 415, 401, 562 | Ada, C, C++ |
| Unsafe copies, format strings, integer conversion and truncation, uninitialized variables | 120, 787, 134, 190, 197, 457, 686 | C, C++ |
| Suppressed checks, unsynchronized tasks, broad handlers, address overlays, unsafe C imports, secrets in logs | 129, 190, 567, 755, 843, 676, 532 | Ada |
| `transmute`, `unwrap()` in library code | 843, 248 | Rust |
| Excess privileges, weak isolation, unpinned inputs | 250, 266, 269, 284, 668, 494, 829 | Dockerfile, Compose, Kubernetes, Terraform, GitHub Actions |

There are also rules for the settings of Django, Flask, Spring, Electron and Qt WebEngine. `bhf rules list` prints every rule with its CWE and severity.

## Limits

- C#, Ruby, PHP, Lua, COBOL and Fortran files are scanned for secrets only. Fuzz them instead.
- Use after free and double free are found within one function, on a straight path. Fuzzing finds the rest.
- A random number generator is reported only when the line names something like a token, key or salt.
- Cross-site scripting is modelled for Express, the DOM, React, Vue, Svelte and Angular. Rules for other template engines are not included.
- Session expiry and missing CSRF tokens need a running application. Use a dynamic scanner for those.

## Add other analyzers

```sh
bhf static-scan path/to/src --external-tools --work-dir bhf_work
```

bhf runs gosec, Bandit, semgrep and GNATcheck when they are installed, and writes their findings to `bhf_work/results/static/external-findings.json`. Under `bhf auto --external-tools` the same findings are merged into the results and can be confirmed by fuzzing.

The license profile decides whether they may run. `--external-tools` selects the `external-tools` profile, and `--profile strict-permissive` runs none of them. See [Licensing](licensing.md).

## Count lines of code

```sh
bhf sloc path/to/src
```

It prints files, comments, blanks and code lines for each language. Add `--json` for a script, or pass `--sloc sloc.txt` to a scan to write the table beside the report. Dependency and build directories are not counted.
