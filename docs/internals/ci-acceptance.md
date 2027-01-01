<!-- SPDX-License-Identifier: Apache-2.0 -->

# CI acceptance

`CI acceptance` is the last job of `.github/workflows/ci.yml`. It looks at the results of all the others and decides whether the commit passed. Make it the required check in the branch protection.

## What runs when

| Change | Jobs | Result |
|---|---|---|
| Pull request with code | The workflow tests, the check with the oldest supported Rust, and `build-test` on Linux | `PASS_PR_CI` |
| Push of code to `main`, a tag, or a run started by hand | All jobs: also Windows, macOS, ARM64, RHEL 7, the release archives and the containers | `PASS_FULL_CI` |
| Documentation only | The workflow tests, and `doc-contracts` | `PASS_DOCS_ONLY` |
| Any, if a required job failed or did not run | | `BLOCKED` |

A green pull request says nothing about Windows or macOS. To test everything before the merge, add the label `full-ci` and push, or start it by hand:

```sh
gh workflow run ci.yml --ref <branch>
```

`scripts/ci/should-run-heavy-ci.sh` decides whether a change is documentation only. Pages in `docs/` and Markdown files at the root are. Markdown anywhere else is code, because tests read it.

Only a `PASS_FULL_CI` of the same commit and run allows a [release](releasing.md).

## When it fails

Open the log of the job `CI acceptance`. It lists the jobs that blocked it under `blockers`.

| Problem | What to do |
|---|---|
| A test failed | Run it locally with `cargo nextest run --locked --profile ci`, and the package and test name |
| A test is marked `FLAKY` | It failed once and then passed. The run is green. Fix the test. |
| A test is marked `TIMEOUT` | It ran for 10 minutes and was killed |
| A job was cancelled or lost its runner | `gh run rerun <run> --failed` |
| `unexpected job identifiers` | You added a job. See below. |

Each job uploads a JUnit report with the output of every test, as `junit-*`.

## Add a job

1. Add it to `ci.yml`, and to the `needs` of `ci-acceptance`.
2. Add it to a list in `scripts/ci/check-ci-acceptance.py`. `PR_HEAVY_JOBS` are required for every code change, `EXTENDED_JOBS` only in a full run.
3. Use `--locked` for Cargo, and give the job a time limit.
4. Run the workflow tests:

   ```sh
   python3 -m unittest discover -s scripts/ci/tests -v
   ```

They need Python 3.11, Bash and an OpenSSL with Ed25519, and run on Linux. They fail if a job is missing from the policy.

## Documentation tests

Some Rust tests compare a page with the code, for example the list of exit codes. After a change to the documentation, run:

```sh
python3 scripts/check-doc-links.py --root . README.md docs/README.md
cargo nextest run --locked -p bhf --test 'm19_*'
```

The `doc-contracts` job runs all of them. A new test that reads a page must be in that job's filter, and `test_doc_contracts.py` tells you if it is not.

## Container images

`container-core` and `container-full` build the images, use them, and scan them with grype. These findings are blockers:

- critical, high or unknown severity
- medium severity, if there is a fix

On a pull request or a push, blockers are only reported, so a new CVE does not stop unrelated work. On a tag, in a release, and in a run started by hand, they fail the job. A scan with a database older than seven days always fails.

`image-scan.yml` scans the images every day, and keeps one issue with the label `image-scan` up to date.

## Nightly tests

The tests that build and fuzz real harnesses take hours, so `integration-nightly.yml` runs them each night. It builds them once and runs them in parallel jobs. A run is skipped if the same commit has already passed.

A failure opens an issue with the label `integration-nightly`, or updates it. Close the issue when a nightly has passed.

To run them on a branch:

```sh
gh workflow run integration-nightly.yml --ref <branch>
```

Every tool is required there. A test that skips itself fails the job, unless `scripts/ci/allowed-skips.txt` lists the skip and says which other workflow runs the test.

Locally, set `BHF_REQUIRE_TOOLS=1` to get a failure in place of a skip when a tool is missing. Set `BHF_TEST_BIN` to a release build of bhf so that the tests do not build it again.

## Check a result by hand

This applies the rules to a saved `needs` object of a run:

```sh
python3 scripts/ci/check-ci-acceptance.py --commit <full SHA> --event push \
  --needs-file needs.json --require-full --output ci-acceptance.json
```

It trusts the file that you give it, and does not ask GitHub.
