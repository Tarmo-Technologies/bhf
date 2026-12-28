# SPDX-License-Identifier: Apache-2.0
"""The time budget the bhf-pr action's run script gives each mode, and what it
says of a coverage run.

A tree can have thousands of targets, so a mode that fuzzes each of them for
`per-target-time` needs `campaign-time` as its limit, or it runs until the
job is cancelled and reports nothing. `bhf` is a recording stand-in here;
`crates/cli/tests/ci_action_script.rs` runs the script with the real one.
"""
from __future__ import annotations

from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
RUN = ROOT / ".github/actions/bhf-pr/scripts/run-bhf.sh"


class CampaignTimeTests(unittest.TestCase):
    def calls(self, mode: str, **inputs: str) -> list[list[str]]:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bhf = root / "bin" / "bhf"
            bhf.parent.mkdir()
            bhf.write_text('#!/bin/sh\n[ "$2" = --help ] && { echo --changed-since; exit 0; }\necho "$*" >>"$BHF_LOG"\n')
            bhf.chmod(0o755)
            log = root / "bhf.log"
            env = {"PATH": f"{bhf.parent}:{os.environ['PATH']}", "HOME": temp, "BHF_LOG": str(log),
                   "RUNNER_TEMP": temp, "GITHUB_OUTPUT": str(root / "output"), "INPUT_MODE": mode,
                   "BHF_WORK_DIR": str(root / "work"), "BASE_REF": "origin/main", **inputs}
            result = subprocess.run(["bash", str(RUN)], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return [line.split() for line in log.read_text().splitlines()]

    def test_every_mode_that_fuzzes_keeps_to_the_campaign_time(self):
        for mode in ("pr", "batch", "coverage"):
            for inputs, expected in (({"INPUT_CAMPAIGN_TIME": "1800"}, "1800"), ({}, "180")):
                with self.subTest(mode=mode, inputs=inputs):
                    [call] = self.calls(mode, **inputs)
                    self.assertIn("--campaign-time", call)
                    self.assertEqual(call[call.index("--campaign-time") + 1], expected)


class CoverageReportTests(unittest.TestCase):
    """What the log and the job summary say of the line coverage."""

    MEASURED = "bhf auto: line coverage 12/40 (30.0%) across 2 harness(es) (reports in results/coverage/)"
    UNAVAILABLE = "bhf auto: line coverage unavailable for 3 harness(es): no tools for 100% of them (harnesses/<id>)"

    def report(self, *lines: str) -> tuple[str, str]:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bhf = root / "bin" / "bhf"
            bhf.parent.mkdir()
            (root / "says").write_text("".join(f"{line}\n" for line in ("bhf auto: discovering", *lines)))
            bhf.write_text(f'#!/bin/sh\ncat "{root}/says" >&2\n')
            bhf.chmod(0o755)
            env = {"PATH": f"{bhf.parent}:{os.environ['PATH']}", "HOME": temp, "RUNNER_TEMP": temp,
                   "GITHUB_OUTPUT": str(root / "output"), "GITHUB_STEP_SUMMARY": str(root / "summary"),
                   "INPUT_MODE": "coverage", "BHF_WORK_DIR": str(root / "work")}
            result = subprocess.run(["bash", str(RUN)], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result.stdout, (root / "summary").read_text()

    def test_a_measured_run_gives_its_coverage_without_a_warning(self):
        log, summary = self.report(self.MEASURED)
        self.assertIn("bhf: line coverage 12/40 (30.0%)", log)
        self.assertIn("> **bhf**: line coverage 12/40 (30.0%)", summary)
        self.assertNotIn("::warning", log)

    def test_a_run_that_measured_nothing_warns_and_says_why(self):
        log, summary = self.report(self.UNAVAILABLE)
        warning = "::warning title=bhf::no line coverage was measured: line coverage unavailable for 3 harness(es): "
        # A workflow command decodes percent signs.
        self.assertIn(f"{warning}no tools for 100%25 of them (harnesses/<id>)\n", log)
        self.assertIn("no line coverage was measured: line coverage unavailable for 3 harness(es): "
                      "no tools for 100% of them (harnesses/&lt;id>).", summary)

    def test_a_run_that_does_not_say_why_warns_too(self):
        log, summary = self.report()
        self.assertIn("::warning title=bhf::no line coverage was measured\n", log)
        self.assertIn("> **bhf**: no line coverage was measured.", summary)

    def test_harnesses_left_out_of_a_measured_run_are_a_warning(self):
        log, summary = self.report(self.MEASURED, self.UNAVAILABLE)
        self.assertIn("bhf: line coverage 12/40 (30.0%)", log)
        self.assertIn("::warning title=bhf::line coverage unavailable for 3 harness(es): ", log)
        self.assertIn("line coverage 12/40 (30.0%)", summary)
        self.assertIn("> **bhf**: line coverage unavailable for 3 harness(es): ", summary)


if __name__ == "__main__":
    unittest.main()
