<!-- SPDX-License-Identifier: Apache-2.0 -->

# Editors

bhf has plugins for VS Code and GNAT Studio. Both show findings at their source lines and let you replay and minimize them. The VS Code extension can also start fuzz runs.

| | VS Code | GNAT Studio |
|---|---|---|
| Fuzz a project, file or function | Yes | No. Run [`bhf auto`](auto.md) in a terminal |
| Show, replay and minimize findings | Yes | Yes |
| Delete a finding | Yes | No. Delete its directory |
| Needs | `bhf` | `bhf` and `bhf-daemon` |

[Install bhf](../INSTALL.md) first.

## VS Code

### Install the extension

Build it from the source tree of your bhf release. You need Node.js 22 or later.

```sh
cd editors/vscode
npm ci
npx --yes "@vscode/vsce" package --skip-license --out bhf.vsix
code --install-extension bhf.vsix
```

On Windows, follow [the Windows guide](windows.md).

### Fuzz your code

Run one of these from the command palette. The commands for a file and a function are also in the editor's context menu.

| Command | What it does |
|---|---|
| `BHF: Fuzz Workspace` | Fuzzes the folder |
| `BHF: Fuzz This File` | Fuzzes the open file, or the files you selected in the explorer |
| `BHF: Fuzz Function at Cursor` | Fuzzes the function around the cursor |
| `BHF: Stop Fuzzing` | Stops the run |
| `BHF: Refresh Findings` | Loads the findings again |

The run opens in a terminal, where you can follow its progress. When it ends, a message gives the number of findings and links to the report. Results go to `bhf_work` in your folder.

`BHF: Stop Fuzzing` lets the targets that have started finish, which can take a while. Run it again to stop at once. On Windows it always stops at once.

If the extension cannot find `bhf`, set `bhf.cliPath` to its path. It looks on `PATH` and in `~/.cargo/bin`.

To fuzz Rust or C# projects, set `bhf.extraArgs` to `["--run-untrusted"]`. This allows their build scripts to run on your machine.

### Work with findings

Each finding is a problem in the Problems panel, at the line to fix. Above the line you can choose:

- `Replay this finding`, to see whether the crash still happens
- `Minimize`, to shrink the input
- `Open repro.adb`, for a finding with an Ada reproducer
- `Delete`, to remove the finding with its input and logs

Findings without a source line appear only in the report, `bhf_work/results/INDEX.md`.

A finding stays after you fix the bug. To check your fix, fuzz the function again and then replay the finding. If it no longer crashes, delete it.

Replay needs the harness of the run that found the crash, and a later run on other code removes it. The extension then offers to fuzz the function again.

### Settings

Leave a setting empty to use the value from `.bhf.toml` in your folder, or else the default in parentheses.

| Setting | Default | Meaning |
|---|---|---|
| `bhf.cliPath` | `bhf` | The bhf program, as a name on `PATH` or a path |
| `bhf.daemonPath` | `bhf-daemon` | The daemon. Without it the extension reads the findings itself |
| `bhf.perTargetTime` | empty (60) | Seconds to fuzz each function |
| `bhf.campaignTime` | empty (no limit) | Seconds after which a run starts no new target |
| `bhf.engine` | empty (`builtin`) | `builtin`, `afl++`, `builtin,afl++`, or `winafl` on Windows |
| `bhf.sanitizers` | empty (`asan`, `ubsan`) | Sanitizers for C and C++ |
| `bhf.jobs` | empty (half the cores, at most 8) | Targets to fuzz at the same time |
| `bhf.vscodeConfig` | empty (the one for your system) | The configuration in `c_cpp_properties.json`, or the CMake preset, to build with |
| `bhf.workDir` | `bhf_work` | Where results go |
| `bhf.extraArgs` | none | More arguments for `bhf auto`, one per item |
| `bhf.findingsDir` | empty (`results/findings` in the work directory) | Shows findings from another directory |
| `bhf.harnessPath` | empty | The harness to replay and minimize with |
| `bhf.minimizeStrategy` | `bytes` | `bytes` or `typed` |

Use a separate `bhf.workDir` for each project.

### Untrusted folders

Fuzzing builds and runs the project's code. In a folder you have not marked as trusted in VS Code, the extension only shows findings. It runs nothing and ignores the folder's settings for programs, directories and extra arguments.

## GNAT Studio

### Install the plugin

Copy both files to GNAT Studio's plug-in directory and restart it:

```sh
mkdir -p ~/.gnatstudio/plug-ins
cp editors/gnatstudio/bhf_gnatstudio.py editors/gnatstudio/bhf_gnatstudio_core.py ~/.gnatstudio/plug-ins/
```

### Load findings

Fuzz the project in a terminal, then choose `/Tools/BHF/Refresh Findings`:

```sh
bhf auto path/to/project --work-dir bhf_work
```

Set the `findings-dir` preference to `bhf_work/results/findings` first. Its default, `results/findings`, fits only a project opened inside the work directory.

Findings appear in the Locations view and beside the source line. Click a finding's icon to replay it. The menu `/Tools/BHF/Findings/<id>/` also has Minimize, and Open repro.adb when there is an Ada reproducer.

### Preferences

These are on the `BHF` page. Relative paths start at the project's directory.

| Preference | Default | Meaning |
|---|---|---|
| `daemon-path` | `bhf-daemon` | The daemon |
| `daemon-timeout-seconds` | `30` | How long a refresh may take |
| `cli-path` | `bhf` | The bhf program |
| `findings-dir` | `results/findings` | Where findings are |
| `harness-path` | empty | The harness to replay and minimize with |
| `minimize-strategy` | `bytes` | `bytes` or `typed` |

## Other editors

Any editor that can start a program can load findings through [`bhf-daemon`](daemon.md). Editors that read SARIF can open `bhf_work/results/findings.sarif`.
