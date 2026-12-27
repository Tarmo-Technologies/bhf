# SPDX-License-Identifier: Apache-2.0
"""What the scheduled bhf workflow and its action let the job token reach.

The scheduled runs build bhf with its dependencies and then run fuzzed code,
in a job whose token may write code-scanning alerts. These checks keep that
token out of the checkout's git configuration and of the build's environment,
and keep the workflow off events that a pull request can start.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
SCHEDULED = ROOT / ".github/workflows/bhf-scheduled.example.yml"
INSTALL = ROOT / ".github/actions/bhf-pr/scripts/install-bhf.sh"


def block(source: str, key: str) -> str:
    """The lines indented under the top-level `key:`."""
    match = re.search(rf"^{key}:\n((?:[ \t]+.*\n|\n)+)", source, re.MULTILINE)
    assert match, f"no top-level {key}: block"
    return match[1]


class ScheduledWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.source = SCHEDULED.read_text()

    def test_only_a_schedule_or_a_maintainer_starts_it(self):
        events = re.findall(r"^  ([a-z_]+):", block(self.source, "on"), re.MULTILINE)
        self.assertEqual(sorted(events), ["schedule", "workflow_dispatch"])

    def test_the_token_can_upload_sarif_and_write_nothing_else(self):
        granted = dict(re.findall(r"^\s+([a-z-]+): ([a-z]+)", block(self.source, "permissions"), re.MULTILINE))
        self.assertEqual(granted, {"contents": "read", "security-events": "write"})
        self.assertEqual(len(re.findall(r"^\s*permissions:", self.source, re.MULTILINE)), 1)

    def test_no_checkout_leaves_the_token_on_disk(self):
        steps = re.split(r"^      - ", block(self.source, "jobs"), flags=re.MULTILINE)
        checkouts = [step for step in steps if step.startswith("uses: actions/checkout@")]
        self.assertEqual(len(checkouts), 2)
        for step in checkouts:
            self.assertRegex(step, r"\n        with:\n(?:          .*\n)*          persist-credentials: false\b")


class SourceInstallTests(unittest.TestCase):
    def test_the_build_does_not_get_the_token(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cargo = root / "bin" / "cargo"
            cargo.parent.mkdir()
            cargo.write_text('#!/bin/sh\necho "$*" >"$CARGO_LOG"\nenv >"$CARGO_LOG.env"\n')
            cargo.chmod(0o755)
            log = root / "cargo.log"
            env = {"PATH": f"{cargo.parent}:{os.environ['PATH']}", "HOME": temp, "CARGO_LOG": str(log),
                   "GITHUB_PATH": str(root / "path"), "INPUT_BUILD_FROM_SOURCE": "true",
                   "GH_TOKEN": "job-token", "GITHUB_TOKEN": "job-token"}
            result = subprocess.run(["bash", str(INSTALL)], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertRegex(log.read_text(), r"^install --git \S+ bhf --locked\n$")
            self.assertNotIn("job-token", Path(f"{log}.env").read_text())
            self.assertEqual((root / "path").read_text(), f"{temp}/.cargo/bin\n")


if __name__ == "__main__":
    unittest.main()
