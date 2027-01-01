<!-- SPDX-License-Identifier: Apache-2.0 -->

# Run bhf in CI

On a pull request, bhf fuzzes only the functions in the changed files. The check fails when it finds a bug that real input can probably reach.

## GitHub

Save this as `.github/workflows/bhf-pr.yml`:

```yaml
name: bhf PR
on: pull_request
permissions:
  contents: read
  pull-requests: write   # summary comment
  security-events: write # annotations on the changed lines
jobs:
  bhf:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7.0.1
        with:
          fetch-depth: 0 # bhf needs the history to find the changed files
      - uses: Tarmo-Technologies/bhf/.github/actions/bhf-pr@main
        with:
          path: .
          campaign-time: "180"
```

The pull request then gets a check, a summary comment and annotations. To block merges, make the `bhf` job a required check in the branch protection rules.

- The runner needs the compiler or interpreter of each language you fuzz. A language without one is skipped, and the summary says so.
- On private repositories, annotations need GitHub Advanced Security. Without it, set `upload-sarif: "false"`.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | The source directory |
| `mode` | `pr` | `pr`, `batch`, `prune` or `coverage`. See [Scheduled runs](#scheduled-runs) |
| `languages` | all | Only these languages, such as `c,cpp` |
| `campaign-time` | `180` | Seconds for the whole run |
| `per-target-time` | `30` | Seconds per function |
| `pr-gate` | `confirmed` | When the check fails. See [Choose what fails the build](#choose-what-fails-the-build) |
| `base-ref` | the pull request's base | The ref to compare with |
| `comment` | `true` | Write the summary comment |
| `upload-sarif` | `true` | Upload the findings to code scanning |
| `version` | `latest` | The bhf release to install |
| `build-from-source` | `false` | Build bhf instead of downloading it |
| `corpus-cache` | `true` | Keep the corpus and the findings between runs |
| `corpus-dir` | `$RUNNER_TEMP/bhf_work` | The work directory |

The outputs are `exit-code` and `ci-json`, the path of the JSON result.

### Scheduled runs

Pull request runs start from a cached corpus. Scheduled runs make that corpus better:

| Mode | What it does |
|---|---|
| `batch` | Fuzzes the whole tree |
| `prune` | Removes inputs that add no coverage |
| `coverage` | Measures line coverage and uploads the report as an artifact |

[`bhf-scheduled.example.yml`](../.github/workflows/bhf-scheduled.example.yml) runs all three each week. Remove its `build-from-source` lines to use the released version.

## GitLab CI

Include the template and name a bhf image in your registry. [Docker](docker.md) shows how to build one.

```yaml
include:
  - remote: "https://raw.githubusercontent.com/Tarmo-Technologies/bhf/main/ci/gitlab/bhf.gitlab-ci.yml"
variables:
  BHF_IMAGE: registry.example.com/tools/bhf:latest
```

Merge requests get the findings in their security widget. Scheduled pipelines fuzz the whole tree and never fail on findings. Set `BHF_PATH`, `BHF_LANGUAGES`, `BHF_CAMPAIGN_TIME`, `BHF_PER_TARGET_TIME` and `BHF_PR_GATE` to change the run.

## Other CI systems

```sh
bhf ci . \
  --changed-since origin/main \
  --pr-gate confirmed \
  --campaign-time 180 --per-target-time 30 \
  --work-dir /tmp/bhf_work \
  --sarif bhf.sarif --ci-json bhf-ci.json
```

It exits with `0` when the gate passes. It exits with `1` when the gate fails, when none of the functions it found could be built, or on an error. Check out the full history, or `--changed-since` fails.

| Option | Use |
|---|---|
| `--changed-since <REF>` | Fuzz only what changed since the merge base with this ref |
| `--changed-paths-from <FILE>` | Read the changed files from a list, one per line |
| `--sarif <FILE>` | Write SARIF for annotations |
| `--gitlab-sast <FILE>` | Write a GitLab SAST report |
| `--ci-json <FILE>` | Write the counts and the result of each gate |
| `--summary-file <FILE>` | Append a Markdown summary. In GitHub Actions it goes to the job summary by default |
| `--regressions <DIR>` | Also replay the findings in this directory |

Without `--changed-since`, bhf fuzzes the whole tree. `bhf ci --help` lists all options. bhf also reads a `.bhf.toml` in the source root, where you can set [more options](auto.md#config-file).

## Languages that need a build

`bhf ci` never runs your project's build. This has two consequences, in the GitHub action and the GitLab template too.

For C and C++, create a `compile_commands.json` in an earlier step, so that bhf has the right compiler flags:

```sh
cmake -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
```

Rust and C# functions are skipped, because building them runs project code. Use `bhf auto` with `--run-untrusted` for them, and test the result yourself:

```sh
bhf auto . --work-dir /tmp/bhf_work --languages rust \
  --run-untrusted --campaign-time 180 --per-target-time 30
jq -e '[.findings[] | select(.verdict == "real_reachable"
  or .verdict == "likely_reachable")] | length == 0' \
  /tmp/bhf_work/results/findings.json
```

`jq` exits with `1` when there is such a finding.

## Choose what fails the build

`--pr-gate`, or the `pr-gate` input, is the simplest choice:

| Value | Fails on |
|---|---|
| `confirmed` | Findings with the verdict `real_reachable` or `likely_reachable` |
| `all` | Every finding, including those of static analysis |
| `never` | Nothing |

On the command line, you can use one of these instead:

```sh
# At or above a severity
bhf ci . --fail-on high

# By verdict, but only if bhf is confident enough in it
bhf ci . --fail-on-actionability likely --min-actionability-confidence medium
```

| `--fail-on-actionability` | Fails on |
|---|---|
| `real` | `real_reachable` |
| `likely` | Also `likely_reachable` |
| `lab` | Also `lab_only` |
| `any` | Every finding |

If you give no gate at all, `bhf ci` fails on any finding. `--policy <FILE>` adds the rules of a policy file to the gate you chose. [Results](results.md) explains the verdicts.

## Old findings are checked again

bhf keeps the findings of earlier runs in the work directory, under `regressions/`, and replays them in the next run. One that still crashes fails the build, except with `never`. One that no longer crashes is reported as fixed. A pull request run replays only the findings that involve a changed file.

For this to work, the CI system has to keep the work directory between runs. The GitHub action and the GitLab template do that.

## What a passing check means

bhf found nothing in the changed code that fails your gate within the time it had.

- The GitHub check also passes when the changed files have no function that bhf can fuzz. The summary says so.
- A bug that the base branch already had fails the check if it is in a changed file.
- A few minutes find only shallow bugs. Run the whole tree on a schedule too.

## Fuzz exposed code first

`bhf auto --mode attacking` changes the order in which functions are fuzzed. Functions that take outside input or call dangerous APIs go first. Use it when `--campaign-time` or `--max-targets` lets you fuzz only part of a tree:

```sh
bhf auto path/to/src --work-dir bhf_work \
  --mode attacking --campaign-time 3600
```

The default is `reporting`. Both modes judge the findings and sort the report in the same way.
