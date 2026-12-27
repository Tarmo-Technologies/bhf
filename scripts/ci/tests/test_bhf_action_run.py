# SPDX-License-Identifier: Apache-2.0
"""The time budget the bhf-pr action's run script gives each mode.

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


if __name__ == "__main__":
    unittest.main()
