<!-- SPDX-License-Identifier: Apache-2.0 -->

# Results

Open `bhf_work/results/INDEX.md`. It lists the findings, most severe first. An entry looks like this:

```text
## 1. [CRITICAL] Heap-based Buffer Overflow in parse_record

- Finding: F-0000-e921b396 (fuzz)
- Rule: BHF-201
- Evidence: sanitizer_crash · confidence medium · verdict likely_reachable
- CWE: CWE-122, CWE-787
- Location: record.c:10 in parse_record
- Memory access: write of 36 byte(s), 0 byte(s) after a 8-byte heap object
- Input bytes compared (offsets in min_testcase.bin): bytes 0..1 → cmp at record.c:8
- Suggested fix: Bounds-check the index/length before the access at record.c:10
- Reproduce: python3 findings/F-0000-e921b396/replay.py
```

Findings with the same cause are one group in `INDEX.md`, even if they were reached through different call stacks.

## Decide which findings to fix first

Read the `Evidence` line. It has three parts.

The first part says how strong the evidence is:

| Evidence | Meaning |
|---|---|
| `sanitizer_crash` | A sanitizer reported the error, or the program crashed |
| `runtime_oracle` | A runtime check failed, or two builds behaved differently |
| `crash_lead` | It crashed, but a stub was involved or the evidence is weak |
| `static_confirmed` | Static analysis found it, and fuzzing hit the same line |
| `static` | Static analysis only |
| `capability` | The code used files, processes or the network. Not a bug by itself |
| `intended_rejection` | The code rejected bad input on purpose. Not a bug |
| `advisory` | A dependency has a known vulnerability |

The second part is bhf's confidence: `high`, `medium` or `low`. It is `low` when bhf made up a header or a macro for the build, or an argument under `--force`.

The third part is the verdict. It says if real input can reach the bug:

| Verdict | Meaning |
|---|---|
| `real_reachable` | It reproduces, the faulty source line is known, and nothing suggests that input cannot reach it |
| `likely_reachable` | The function takes input, judging by its signature |
| `lab_only` | It depends on the harness, a stub, or a call that real code may never make |
| `blocked` | It needs a file, device or service that the run did not have |
| `unknown` | Not enough evidence |

Start with `sanitizer_crash` and `runtime_oracle` findings that are `real_reachable` or `likely_reachable`. `lab_only` and `blocked` come with a reason:

| Reason | Meaning |
|---|---|
| `entry_not_input` | The function does not look like it takes outside input |
| `stubbed_value` | The crash needed a value from a stub or a fake resource |
| `harness_sized_buffer` | The overflowed buffer was sized by the harness, which did not know the size the function needs |
| `missing_resource` | The run lacked a resource |
| `contract_assertion` | A contract assertion failed that the harness cannot satisfy |
| `short_slice_precondition` | The function reads a fixed width and got a shorter slice |
| `enum_domain_precondition` | The harness passed a value outside an enum |
| `must_panic` | The function panics by design, such as Go's `MustParse` |
| `allocator_only_leak` | A leak with no project code in its stack |
| `harness_cleanup` | The fault is in the harness's own cleanup |
| `mmio_register` | The code reads a device register that does not exist on this host |

Read the `Caveat` line too. An empty or all-zero input, for example, may be something a real caller never sends.

## Replay a finding

```sh
bhf replay bhf_work/results/findings/F-0000-e921b396
```

| Output | Exit code | Meaning |
|---|---|---|
| `MATCH` | 0 | The same crash again |
| `MISMATCH` | 3 | No crash, or a different one |
| `UNVERIFIED` | 4 | It crashed, but bhf could not tell where |
| error | 1 | The harness is missing or cannot run |

For a finding in `bhf_work`, the ID alone is enough. To look closer:

```sh
# The value of each argument, and the raw sanitizer report
bhf replay F-0000-e921b396 --show-args --show-output

# Stop at the target function in gdb or lldb and print the stack
bhf replay F-0000-e921b396 --debugger

# Explain the finding in plain words
bhf explain --finding-id F-0000-e921b396

# Shrink the input further
bhf minimize F-0000-e921b396
```

`--debugger` works for C and C++ harnesses.

## Check a fix

Rebuild the harness with your change, then replay the old input:

```sh
bhf auto path/to/src --work-dir bhf_work --target parse_record --per-target-time 30
bhf replay F-0000-e921b396
```

`MISMATCH` with `no crash` means the input no longer fails. The finding stays in the report until you delete it:

```sh
rm -r bhf_work/results/findings/F-0000-e921b396
bhf report --work-dir bhf_work
```

## Files of one finding

Each finding with evidence has a directory `results/findings/<ID>/`:

| File | Holds |
|---|---|
| `testcase.bin` | The input that caused it |
| `min_testcase.bin` | The same input, shrunk |
| `sanitizer.log` | The sanitizer report |
| `decoded.json` | The input decoded into arguments |
| `replay.py` | A script that replays it |
| `finding.json` | All recorded facts |
| `runtrace.jsonl` | Files, environment variables and network addresses the target used (Linux) |
| `replay.log` | The output of the last `bhf replay` |

Not every finding has all of them. Findings of `bhf static-scan` (`S-*`) and of dependency matching (`F-SCA-*`) have no directory. Their data is in `findings.json`.

## Files in results/

| Path | Holds |
|---|---|
| `INDEX.md` | The findings to read |
| `findings.json` | All findings, for scripts |
| `findings.csv` | One row per finding |
| `findings.sarif` | SARIF 2.1.0, without dependency findings |
| `findings/<ID>/` | The evidence of one finding |
| `coverage/<harness-id>/` | Line coverage of each target |
| `report/` | Comparison files, after `bhf report --baseline` |
| `static/` | The report of `bhf static-scan` |
| `sbom/` | The output of `bhf sbom` |
| `manifest.json` | The commands that wrote here, with their exit codes |
| `attestation.json` | SHA-256 digests of the files, as an in-toto statement |

## Compare two campaigns

Use a separate work directory for each run, because a second run in the same one keeps the old findings. Save a report of the older run. The command prints the path of the JSON file.

```sh
bhf report --findings work-before/results/findings --out reports-before --run before
```

Then compare the newer run with it:

```sh
bhf report --work-dir work-after --baseline reports-before/run-before.json
```

This writes `run-last.comparison.html`, `.md` and `.json` to `work-after/results/report/`. The HTML file works offline.

| State | Meaning |
|---|---|
| `new` | Only in the newer run |
| `persistent` | In both |
| `not_observed` | Only in the older run |

`not_observed` does not mean fixed. The newer run may have had less time or reached other code. Replay the old input to find out.

bhf matches issues by rule, target name and crash stack, never by finding ID. After a function is renamed, its issues count as new.

## Carry triage decisions forward

Keep your decisions in a JSON file under version control. Copy each `issue_key` from `run-last.comparison.json`.

```json
{
  "schema_version": "bhf.triage.v1",
  "decisions": [
    {
      "issue_key": "bhf-issue-v1:<hex from the comparison>",
      "status": "false_positive",
      "owner": "security-team",
      "reason": "The caller checks the length first."
    }
  ]
}
```

Pass the file with each comparison:

```sh
bhf report --work-dir work-after \
  --baseline reports-before/run-before.json --triage triage.json
```

| Status | In the next comparison |
|---|---|
| `open`, `investigating` | Still listed for review |
| `accepted_risk`, `false_positive` | Not listed, unless the severity went up or cannot be compared |
| `fixed` | Listed as `reopened` if it is found again |

`owner` and `reason` are required. Issues without a decision are listed for review. Decisions whose key matches nothing are in `unmatched_triage_keys`.

Decisions change neither the findings nor the exit code. bhf never writes to the triage file.

## Use the results in scripts

`findings.json` has the schema `bhf.findings.v1`. To list the findings worth a look:

```sh
jq -r '.findings[]
  | select(.verdict == "real_reachable" or .verdict == "likely_reachable")
  | [.id, .severity, .rule.id, .location.file, .location.line] | @tsv' \
  bhf_work/results/findings.json
```

Top-level fields:

| Field | Holds |
|---|---|
| `schema_version`, `generated_at`, `tool` | Format, time, and bhf's version |
| `source` | The source root and its version control state |
| `producers[]` | The last 50 commands that wrote results |
| `counts` | Totals by kind, severity and evidence |
| `findings[]` | The findings |
| `groups[]` | Findings with one cause: `key`, `representative`, `members` |
| `errors[]` | Finding records that could not be read |

### Fields of a finding

| Field | Holds |
|---|---|
| `id` | The ID, unique in this work directory |
| `kind` | `fuzz`, `runtime`, `static`, `binary`, `differential` or `sca` |
| `producer` | The command that found it |
| `rule` | `id`, `slug` and `name` |
| `title`, `message`, `explanation` | One line, the tool's message, and a plain explanation |
| `severity` | `critical`, `high`, `medium`, `low` or `info` |
| `impact` | The impact that the severity came from, if there is one |
| `confidence` | `level` and a `score` from 0 to 1 |
| `confirmation` | `level` is the evidence strength from the table above |
| `verdict`, `verdict_reason` | See the tables above |
| `cwe` | CWE numbers |
| `location` | `file`, `line`, `column` and `function` of the fault |
| `fix_location` | Where to start the fix |
| `stack` | Up to 32 project frames |
| `trace` | The data flow of a static finding |
| `fingerprint.primary` | The identity of the bug across runs |
| `group`, `occurrences` | The group and its size |
| `first_seen`, `last_seen` | Times. `last_seen` changes when a run finds it again or a replay matches |
| `reachability` | How input gets to the function |
| `fidelity` | `stubs_used`, `forced` and `caveats` |
| `remediation`, `patch_hints` | Advice for a fix |
| `reproduce` | `harness_id`, `command` and details of the build |
| `evidence` | The directory and its files, with SHA-256 and size |
| `fuzz`, `static`, `sca`, `binary` | Details for that kind, otherwise `null` |
| `raw_ref` | Path of the source record |

`severity` is the impact if bhf could judge it. Otherwise it is the severity of the record, or the default of the rule. Findings marked `forced` are always `low`.

### The fuzz block

| Field | Holds |
|---|---|
| `exception` | `name`, `message` and `sanitizer` |
| `harness_id` | The harness that found it |
| `classification`, `oracle` | The kind of failure, and the check that reported it |
| `dialect` | The Ada dialect of the source, or `unknown` |
| `access` | Read or write, size, the heap, stack or global object, the offset in it, and the parameter it belongs to |
| `access.allocated_by_harness` | `true` when the harness allocated the buffer, so a missing precondition may explain the overflow |
| `arguments` | The value of each argument, and the input bytes it came from |
| `input_to_state` | Input bytes that reached a comparison, with the value they were compared with |
| `input_to_state_input` | The file these offsets refer to |
| `input_to_state_status`, `input_to_state_reason` | `recorded`, or why there is nothing |
| `input_to_state_search` | How far the search for computed values got |
| `sanitizer_second_opinion` | The result of a second run without UBSan's object-size check |
| `lineage` | The seed the input grew from, and the number of mutations since. `unknown` for AFL++ crashes |

### IDs and kinds

| ID | Kind | Found by |
|---|---|---|
| `F-NNNN-<hex>` | `fuzz` | Fuzzing |
| `F-KERNEL-*` | `fuzz` | `bhf kernel` |
| `F-MSAN-*`, `F-TSAN-*`, `F-CFI-*`, `F-RTSAN-*` | `runtime` | Corpus replays under other sanitizers |
| `F-MEM-*`, `F-CAP-*`, `F-JSINK-*` | `runtime` | Memory profile, capability profile, Java sink checks |
| `F-DIFF-*`, `F-REL-*` | `differential` | `bhf differential`, `bhf relational` |
| `BF-*` | `binary` | `bhf binary fuzz`, `bhf binary rehost` |
| `F-STATIC-*`, `F-RO-*`, `S-*` | `static` | Static analysis |
| `F-EXT-*` | `static` | External analyzers |
| `F-SCA-*` | `sca` | Dependency matching |

## CSV columns

```
id,kind,severity,confidence,confirmation,rule_id,cwe,title,file,line,function,group,occurrences,verdict,vuln_id,purl,first_seen,evidence_dir,access,access_size,region_size,region_offset,input_to_state,input_to_state_input,arguments,access_parameter,build_fidelity,input_to_state_status,verdict_reason,alloc_by_harness
```

Most columns are the field of the same name in `findings.json`. New columns are added at the end. Cells with several values separate them with `;`.

| Column | Holds |
|---|---|
| `cwe` | `CWE-122;CWE-787` |
| `access`, `access_size` | `read` or `write`, and the bytes |
| `region_size`, `region_offset` | The object that was hit, and the offset in it |
| `access_parameter` | The parameter whose buffer was hit |
| `input_to_state` | `offset:length:comparison:value in hex` |
| `arguments` | `name=value`. Buffers show their length and first 8 bytes |
| `build_fidelity` | The headers and macros bhf made up for the build, if any |
| `alloc_by_harness` | `true` when the harness allocated the buffer |

## Fields only in finding.json

`results/findings/<ID>/finding.json` is the source of the entry in `findings.json`. It also has:

| Field | Holds |
|---|---|
| `schema_version` | `bhf.finding.v1` |
| `finding_kind` | The kind, as in `findings.json` |
| `runtime_mode` | The fuzz pass, the environment variables bhf set, and if the Linux runtime shim was loaded |
| `build` | SHA-256 and build ID of the harness, its instrumentation, and the sandbox |
| `gates`, `gate_capture` | The comparisons behind `input_to_state`, and how they were recorded |
| `provenance`, `stub_provenance` | If a stub was on the path to the crash |
| `history[]` | The commands that changed this record |

## Schemas

The JSON schemas are in [`schemas/`](../schemas/) in the repository:

| Schema | File |
|---|---|
| `bhf.findings.v1` | `results/findings.json` |
| `bhf.finding.v1` | `results/findings/<ID>/finding.json` |
| `bhf.results-manifest.v1` | `results/manifest.json` |

Optional fields may be added to v1. A strict validator with an older copy of the schema then rejects new files, so update the schema together with bhf.
