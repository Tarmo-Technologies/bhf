<!-- SPDX-License-Identifier: Apache-2.0 -->

# BHF v0.7.1

2026-12-28. Fixes for 0.7.0.

- Functions in a file called `main.c` or `main.cpp`, or in a C++ file that has its own `main`, can be fuzzed (#499).
- Line coverage of C and C++ works with any LLVM version. If it could not be measured, bhf says why (#497).
- On Windows, crash reports have function names and lines even without `llvm-symbolizer` (#500).
- The example workflow for scheduled GitHub runs has the permission it needs to upload results.

## Upgrading

- To fuzz what 0.7.0 could not build, run the same `bhf auto` command with `--resume`.
- If you copied `bhf-scheduled.example.yml`, add `security-events: write` to its permissions and `persist-credentials: false` to its checkouts.
- `install-offline-update.sh` now looks for your activation hook at `/usr/local/sbin/bhf-activate`. The old path still works in this release.

The [changelog](CHANGELOG.md) lists every change, for this release and the earlier ones.
