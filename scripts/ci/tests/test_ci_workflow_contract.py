# SPDX-License-Identifier: Apache-2.0
"""Guard this workflow's deliberately simple block-layout policy contract.

These are targeted source-contract checks, not a general YAML parser. A change
to the job-key/needs layout must update this helper rather than silently omitting
jobs from the policy. Shell behavior is tested by executing the actual step.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("ci_gate_contract", ROOT / "scripts/ci/check-ci-acceptance.py")
assert SPEC is not None and SPEC.loader is not None
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)


def job_blocks(text: str) -> dict[str, str]:
    blocks: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.split("\njobs:\n", 1)[1].splitlines():
        if line and not line.startswith(" ") and not line.startswith("#"):
            raise AssertionError("unexpected top-level content after jobs; update contract parser")
        if line.startswith("  ") and not line.startswith("   ") and line.strip() and not line.lstrip().startswith("#"):
            match = re.fullmatch(r"  ([a-z][a-z0-9-]*):", line)
            if not match or match[1] in blocks:
                raise AssertionError("unsupported or duplicate job declaration; update contract parser")
            current = match[1]
            blocks[current] = []
        elif current is not None:
            blocks[current].append(line)
    return {key: "\n".join(value) for key, value in blocks.items()}


class WorkflowContractTests(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT / ".github/workflows/ci.yml").read_text()
        self.jobs = job_blocks(self.source)

    def test_every_job_is_in_the_acceptance_policy_and_needs(self):
        self.assertEqual(set(self.jobs) - {"ci-acceptance"}, GATE.EXPECTED_JOBS)
        gate = self.jobs["ci-acceptance"]
        needs = gate.split("    needs:\n", 1)[1].split("    runs-on:", 1)[0]
        ids = []
        for line in needs.splitlines():
            match = re.fullmatch(r"      - ([a-z][a-z0-9-]*)", line)
            self.assertIsNotNone(match, f"unsupported needs layout: {line!r}")
            ids.append(match[1])
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), GATE.EXPECTED_JOBS)

    def test_arm64_job_builds_tests_and_finds_a_bug_natively(self):
        # An ARM64 runner builds the workspace, runs every test outside bhf's
        # heavy integration suites and the auto smoke, on every heavy change.
        job = self.jobs["arm64-build"]
        self.assertIn("runs-on: ubuntu-24.04-arm", job)
        self.assertIn(self.EXTENDED_IF, job)
        self.assertIn("cargo build --locked --workspace", job)
        self.assertIn("bash scripts/ci/install-nextest.sh", job)
        self.assertIn("-E 'not (package(bhf) & kind(test))'", job)
        self.assertIn("bash scripts/ci/arm64-auto-smoke.sh target/debug/bhf", job)
        self.assertTrue((ROOT / "scripts/ci/arm64-auto-smoke.sh").is_file())
        installer = (ROOT / "scripts/ci/install-nextest.sh").read_text()
        self.assertIn('"Linux aarch64")', installer)

    def test_macos_job_builds_natively_without_the_shim_and_finds_a_bug(self):
        # A macos-15 runner builds the workspace for aarch64-apple-darwin, runs
        # the shim-gating and shared-map unit tests there, and the auto smoke,
        # which finds the planted bug with the shim-unavailable fidelity, on
        # every heavy change; CI acceptance requires it.
        job = self.jobs["macos-build"]
        self.assertIn("runs-on: macos-15", job)
        self.assertIn(self.EXTENDED_IF, job)
        steps = [
            "cargo build --locked --workspace",
            "Mach-O 64-bit executable arm64",
            "cargo test --locked -p bhf --lib --",
            "bash scripts/ci/macos-auto-smoke.sh target/debug/bhf",
        ]
        for earlier, later in zip(steps, steps[1:]):
            self.assertLess(job.index(earlier), job.index(later), later)
        for tests in ("auto::shim_path::", "fuzz::coverage_tracker_tests::",
                      "auto::report::tests::a_target_fuzzed_without_a_built_shim"):
            self.assertIn(tests, job)
        self.assertIn("macos-build", GATE.HEAVY_JOBS)
        smoke = (ROOT / "scripts/ci/macos-auto-smoke.sh").read_text()
        self.assertIn('"runtime_shim"', smoke)
        self.assertIn("built for Linux only", smoke)

    def test_arm64_release_dry_run_builds_installs_and_smokes_the_archives(self):
        # The aarch64 counterpart of rhel7-build: dist builds the release
        # archives in the pinned manylinux2014_aarch64 image, the generated
        # installers install them, and the archives run on the ARM64 runner.
        job = self.jobs["arm64-release-build"]
        self.assertIn("runs-on: ubuntu-24.04-arm", job)
        self.assertIn(self.EXTENDED_IF, job)
        self.assertRegex(job, r"RHEL7_BUILD_IMAGE: quay\.io/pypa/manylinux2014_aarch64@sha256:[0-9a-f]{64}\n")
        steps = [
            "bash scripts/ci/install-rustup.sh -y --profile minimal",
            "lib/rustlib/aarch64-unknown-linux-gnu/bin/gcc-ld:$PATH",
            "bash scripts/ci/install-cargo-dist.sh",
            "dist build --artifacts=local --target=aarch64-unknown-linux-gnu",
            'scripts/check-linux-release-abi.sh "$release_dir"',
            "dist build --artifacts=global",
            "python3 scripts/fix-dist-library-installer.py",
            "python3 scripts/ci/component-install-smoke.py",
            "bash scripts/ci/linux-archive-smoke.sh target/rhel7/distrib aarch64-unknown-linux-gnu",
        ]
        for earlier, later in zip(steps, steps[1:]):
            self.assertLess(job.index(earlier), job.index(later), later)
        for script in ("install-rustup.sh", "install-cargo-dist.sh"):
            self.assertIn('"Linux aarch64")', (ROOT / "scripts/ci" / script).read_text(), script)

    EXTENDED_IF = "    if: needs.changes.outputs.heavy == 'true' && needs.changes.outputs.full == 'true'\n"

    def test_extended_lanes_run_only_for_full_scope(self):
        # The expensive platform, release and container lanes skip on an
        # ordinary pull request; their dependents skip with them.
        for job in GATE.EXTENDED_JOBS:
            block = self.jobs[job]
            with self.subTest(job=job):
                if re.search(r"(?m)^    needs: changes$", block):
                    self.assertIn(self.EXTENDED_IF, block)
                else:
                    upstream = re.search(r"(?m)^    needs: ([a-z0-9-]+)$", block)
                    self.assertIsNotNone(upstream, job)
                    self.assertIn(upstream[1], GATE.EXTENDED_JOBS)
                    self.assertIn(self.EXTENDED_IF, self.jobs[upstream[1]])
        for job in GATE.PR_HEAVY_JOBS:
            with self.subTest(job=job):
                self.assertIn("    if: needs.changes.outputs.heavy == 'true'\n", self.jobs[job])
                self.assertNotIn("outputs.full", self.jobs[job].split("    steps:", 1)[0])

    def test_release_build_extension_e2e_runs_with_the_extended_lanes(self):
        step = self.jobs["build-test"].split("      - name: Test extension e2e (release build)\n", 1)[1]
        step = step.split("      - name:", 1)[0]
        self.assertIn("        if: needs.changes.outputs.full == 'true'\n", step)
        self.assertIn("--profile ci-release", step)

    def test_only_pull_request_runs_are_cancelled(self):
        header = self.source.split("\njobs:\n", 1)[0]
        self.assertIn("  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n", header)

    def test_gate_accepts_the_pull_request_decision(self):
        gate = self.jobs["ci-acceptance"]
        self.assertIn('{"PASS_FULL_CI", "PASS_PR_CI", "PASS_DOCS_ONLY"}', gate)

    def test_gate_runs_after_failure_and_uses_same_run_observations(self):
        gate = self.jobs["ci-acceptance"]
        self.assertIn("    if: ${{ always() }}", gate)
        self.assertIn("NEEDS_JSON: ${{ toJSON(needs) }}", gate)
        self.assertIn('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', gate)
        self.assertIn('--commit "$GITHUB_SHA"', gate)
        self.assertIn("          if-no-files-found: error", gate)

    def test_policy_tests_cannot_be_documentation_skipped(self):
        self.assertNotRegex(self.jobs["ci-policy"], r"(?m)^    (if|needs):")
        self.assertIn("python3 -m unittest discover -s scripts/ci/tests -v", self.jobs["ci-policy"])

    def test_branch_push_and_manual_triggers_are_present(self):
        self.assertIn("    branches: [main, rtos-radar-fuzzing]", self.source)
        self.assertIn("  workflow_dispatch:\n", self.source)

    def test_the_llm_feature_unit_tests_run(self):
        # Type-checking the feature leaves its tests unrun.
        self.assertIn(
            "          cargo test --locked -p bhf --features llm --lib llm::\n",
            self.jobs["build-test"],
        )

    def test_all_ci_cargo_commands_use_the_lockfile(self):
        commands = re.findall(r"(?m)^\s*(?:run: )?cargo (?:\+\S+ )?(?:build|check|test|clippy) (.*)$", self.source)
        self.assertTrue(commands)
        for command in commands:
            self.assertIn("--locked", command)

    def windows_step(self, name: str) -> str:
        return self.jobs["windows-build"].split(f"      - name: {name}\n", 1)[1].split("      - name:", 1)[0]

    def test_windows_test_failures_are_checked_immediately(self):
        lines = self.windows_step("Test the workspace libraries and the daemon").splitlines()
        commands = [index for index, line in enumerate(lines) if line.strip().startswith("cargo test ")]
        self.assertEqual(len(commands), 1)
        for index in commands:
            self.assertEqual(lines[index + 1].strip(), "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")

    def test_windows_runs_every_library_test_unfiltered(self):
        step = self.windows_step("Test the workspace libraries and the daemon")
        self.assertIn("cargo test --locked --workspace --lib --no-fail-fast\n", step)
        self.assertNotIn("--skip", step)
        self.assertNotRegex(step, r"(?m)^\s*if:")

    def test_windows_library_tests_run_at_normal_priority(self):
        # The worker starts steps BelowNormal; the priority test compares a
        # background re-run with the class a user's shell runs at.
        step = self.windows_step("Test the workspace libraries and the daemon")
        raise_priority = "[System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'Normal'"
        self.assertIn(raise_priority, step)
        self.assertLess(step.index(raise_priority), step.index("cargo test "))

    WINDOWS_INTEGRATION_SUITES = (
        "auto_msbuild_import",
        "auto_vscode_import",
        "auto_force_win32",
        "auto_makefile_injection",
        "auto_spaced_paths",
        "auto_force_params",
        "auto_peripheral_sequence",
        "capsule_cli",
        "capsule_lanes_cli",
        "cartography_cli",
        "explain_cli",
        "provenance_cli",
        "sanitizer_set_validation",
        "winafl_engine",
        "fork_server_slow_start",
    )

    def test_windows_runs_the_windows_integration_suites(self):
        lines = self.windows_step("Test the Windows integration suites").splitlines()
        commands = [index for index, line in enumerate(lines) if line.strip().startswith("cargo test ")]
        self.assertEqual(len(commands), 2)
        for index in commands:
            self.assertIn("--locked", lines[index])
            self.assertIn("--no-fail-fast", lines[index])
            self.assertNotIn("--skip", lines[index])
            self.assertEqual(lines[index + 1].strip(), "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")
        others, bhf = (lines[index].split() for index in commands)
        # Every integration test of the other crates, and the bhf suites of the
        # native Windows paths, each named once.
        self.assertEqual(others[others.index("--exclude") + 1], "bhf")
        self.assertIn("--workspace", others)
        self.assertEqual(others[others.index("--test") + 1], "'*'")
        self.assertEqual(bhf[bhf.index("-p") + 1], "bhf")
        named = [bhf[i + 1] for i, word in enumerate(bhf) if word == "--test"]
        self.assertEqual(sorted(named), sorted(self.WINDOWS_INTEGRATION_SUITES))
        for suite in named:
            self.assertTrue((ROOT / "crates/cli/tests" / f"{suite}.rs").is_file(), suite)

    def test_windows_runs_the_cobol_lane_with_gnucobols_mingw_build(self):
        # #430: the COBOL lane builds on native Windows with the gcc in
        # GnuCOBOL's bin, which bhf finds through COB_CONFIG_DIR when the cobc
        # on PATH is Chocolatey's shim.
        steps = re.findall(r"(?m)^      - name: (.+)$", self.jobs["windows-build"])
        self.assertLess(steps.index("Install GNU make"), steps.index("Test the COBOL lane"))
        lines = self.windows_step("Test the COBOL lane").splitlines()
        install = [index for index, line in enumerate(lines) if line.strip().startswith("choco install gnucobol ")]
        self.assertEqual(len(install), 1)
        self.assertRegex(lines[install[0]], r"--version=\d+(\.\d+)+\b")
        self.assertEqual(lines[install[0] + 1].strip(), "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")
        step = "\n".join(lines)
        self.assertIn("COB_CONFIG_DIR", step)
        self.assertIn('BHF_REQUIRE_TOOLS: "1"', step)
        commands = [index for index, line in enumerate(lines) if line.strip().startswith("cargo test ")]
        self.assertEqual(len(commands), 1)
        self.assertIn("--test auto_cobol", lines[commands[0]])
        self.assertEqual(lines[commands[0] + 1].strip(), "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")

    def test_windows_integration_suites_have_make(self):
        # Their end-to-end tests skip when GNU make is not on PATH, and the
        # runner image has none: it is installed before they run.
        steps = re.findall(r"(?m)^      - name: (.+)$", self.jobs["windows-build"])
        for suite in ("Test the standalone harness drivers", "Test the Windows integration suites"):
            self.assertLess(steps.index("Install GNU make"), steps.index(suite), suite)
        install = self.windows_step("Install GNU make").splitlines()
        commands = [index for index, line in enumerate(install) if line.strip().startswith("choco install make ")]
        self.assertEqual(len(commands), 1)
        # Pinned, as every action of the workflow is.
        self.assertRegex(install[commands[0]], r"--version=\d+(\.\d+)+\b")
        self.assertEqual(install[commands[0] + 1].strip(), "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")

    def test_windows_integration_suites_run_before_the_release_build(self):
        steps = re.findall(r"(?m)^      - name: (.+)$", self.jobs["windows-build"])
        self.assertLess(
            steps.index("Test the Windows integration suites"),
            steps.index("Build Windows release artifacts"),
        )

    def test_windows_clippy_fails_on_warnings(self):
        lines = self.windows_step("Clippy").splitlines()
        index = next(i for i, line in enumerate(lines) if line.strip().startswith("cargo clippy "))
        self.assertEqual(lines[index].strip(), "cargo clippy --locked --workspace --all-targets -- -D warnings")
        self.assertEqual(lines[index + 1].strip(), "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }")

    def test_runner_jobs_are_bounded(self):
        for name, block in self.jobs.items():
            if "    runs-on:" in block:
                self.assertRegex(block, r"(?m)^    timeout-minutes: [1-9][0-9]*$", name)

    def test_no_continue_on_error_is_added(self):
        self.assertNotIn("continue-on-error:", self.source)


class PinnedToolchainTests(unittest.TestCase):
    """What a job leaves out of rust-toolchain.toml's toolchain, rustup installs
    when a command first runs rustc or cargo. pip runs `rustc --version` and
    kills it after half a second: the install it cut off failed the next cargo."""

    MINIMUM = "1.88.0"

    def test_every_job_installs_the_pinned_toolchain_with_its_components(self):
        pinned = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]
        found = 0
        for workflow in sorted((ROOT / ".github/workflows").glob("*.yml")):
            source = workflow.read_text()
            steps = re.findall(
                r"uses: dtolnay/rust-toolchain@[^\n]*\n +with:\n((?: +[a-z]+: [^\n]*\n)+)", source)
            self.assertEqual(len(steps), source.count("dtolnay/rust-toolchain@"), workflow.name)
            for step in steps:
                inputs = dict(re.findall(r"^ +([a-z]+): (.*)$", step, re.M))
                if inputs["toolchain"] == self.MINIMUM:
                    continue
                found += 1
                with self.subTest(workflow=workflow.name, inputs=inputs):
                    self.assertEqual(inputs["toolchain"], pinned["channel"])
                    self.assertEqual(
                        set(inputs.get("components", "").split(", ")), set(pinned["components"]))
        self.assertGreater(found, 10)


class ClassificationStepTests(unittest.TestCase):
    def run_step(self, *, event="push", diff_status=0, paths=("README.md",), refs_exist=True, base="a" * 40,
                 label=None, force=None):
        workflow = (ROOT / ".github/workflows/classify-ci-scope.yml").read_text()
        step = workflow.split("      - name: Classify changed paths\n", 1)[1]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "bin").mkdir()
            (work / "scripts/ci").mkdir(parents=True)
            classifier = work / "scripts/ci/should-run-heavy-ci.sh"
            classifier.write_bytes((ROOT / "scripts/ci/should-run-heavy-ci.sh").read_bytes())
            classifier.chmod(0o755)
            data = work / "paths.bin"
            data.write_bytes(b"".join(path.encode() + b"\0" for path in paths))
            git = work / "bin/git"
            git.write_text('''#!/usr/bin/env bash
set -eu
if [[ "$1" == cat-file ]]; then
  exit "$FAKE_REFS_STATUS"
fi
if [[ "$1" == diff ]]; then
  cat "$FAKE_PATHS"
  exit "$FAKE_DIFF_STATUS"
fi
exit 99
''')
            git.chmod(0o755)
            output = work / "output"
            summary = work / "summary"
            env = dict(os.environ, PATH=str(work / "bin") + os.pathsep + os.environ["PATH"],
                       EVENT_NAME=event, BASE_SHA=base, HEAD_SHA="b" * 40,
                       GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary),
                       FAKE_REFS_STATUS="0" if refs_exist else "1", FAKE_DIFF_STATUS=str(diff_status),
                       FAKE_PATHS=str(data))
            if label is not None:
                env["FULL_CI_LABEL"] = label
            if force is not None:
                env["FORCE_FULL_CI"] = force
            result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", script], cwd=work,
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            return output.read_text(), summary.read_text()

    def test_successful_docs_comparison_skips_heavy_jobs(self):
        output, _ = self.run_step()
        self.assertEqual(output, "heavy=false\nfull=false\n")

    def test_partial_failed_diff_cannot_authorize_docs_skip(self):
        for event in ("push", "pull_request"):
            with self.subTest(event=event):
                output, summary = self.run_step(event=event, diff_status=1, paths=("README.md",))
                self.assertEqual(output, "heavy=true\nfull=%s\n" % ("false" if event == "pull_request" else "true"))
                self.assertIn("comparison failed", summary)

    def test_manual_run_always_selects_full_ci(self):
        output, _ = self.run_step(event="workflow_dispatch", refs_exist=False)
        self.assertEqual(output, "heavy=true\nfull=true\n")

    def test_missing_refs_and_new_branch_select_full_ci(self):
        self.assertEqual(self.run_step(refs_exist=False)[0], "heavy=true\nfull=true\n")
        self.assertEqual(self.run_step(base="0" * 40)[0], "heavy=true\nfull=true\n")

    def test_empty_diff_selects_full_ci(self):
        self.assertEqual(self.run_step(paths=())[0], "heavy=true\nfull=true\n")

    def test_nul_delimited_names_are_preserved(self):
        output, _ = self.run_step(paths=("docs/a file.md", "tests/fixtures/two\nlines.md"))
        self.assertEqual(output, "heavy=true\nfull=true\n")

    def test_pull_request_code_change_skips_the_extended_lanes(self):
        output, summary = self.run_step(event="pull_request", paths=("crates/cli/src/main.rs",))
        self.assertEqual(output, "heavy=true\nfull=false\n")
        self.assertIn("full-ci", summary)
        output, _ = self.run_step(event="pull_request", paths=("crates/cli/src/main.rs",), label="false")
        self.assertEqual(output, "heavy=true\nfull=false\n")

    def test_full_ci_label_selects_the_extended_lanes_on_a_pull_request(self):
        output, _ = self.run_step(event="pull_request", paths=("crates/cli/src/main.rs",), label="true")
        self.assertEqual(output, "heavy=true\nfull=true\n")
        # The label never turns a documentation-only change into a heavy one.
        output, _ = self.run_step(event="pull_request", paths=("README.md",), label="true")
        self.assertEqual(output, "heavy=false\nfull=false\n")

    def test_push_code_change_selects_the_extended_lanes(self):
        output, _ = self.run_step(event="push", paths=("crates/cli/src/main.rs",))
        self.assertEqual(output, "heavy=true\nfull=true\n")

    def test_forced_and_tag_runs_select_the_extended_lanes_on_a_pull_request_event_too(self):
        output, _ = self.run_step(event="pull_request", paths=("README.md",), force="true")
        self.assertEqual(output, "heavy=true\nfull=true\n")


if __name__ == "__main__":
    unittest.main()
