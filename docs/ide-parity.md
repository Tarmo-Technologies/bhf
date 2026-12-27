<!-- SPDX-License-Identifier: Apache-2.0 -->

# IDE Parity

The VS Code extension (`editors/vscode/`) and the GNAT Studio plugin (`editors/gnatstudio/`) offer the same finding workflows. Both use the `bhf` CLI and `bhf-daemon` (see [Daemon](site/daemon.md)), which VS Code can do without. The VS Code extension also starts fuzz runs.

| Workflow | VS Code | GNAT Studio | Notes |
| --- | --- | --- | --- |
| Daemon path | `bhf.daemonPath` | `BHF/daemon-path` | Default `bhf-daemon`. Optional in VS Code |
| CLI path | `bhf.cliPath` | `BHF/cli-path` | Default `bhf` |
| Fuzz the project, a file or a function | Commands and context menus | none | VS Code runs `bhf auto` as a task in a terminal; see [Fuzzing](vscode-thin-client.md#fuzzing). For GNAT Studio, run `bhf auto` in a terminal |
| Findings directory | `bhf.findingsDir` | `BHF/findings-dir` | In VS Code it follows the work directory of the fuzz runs (`bhf.workDir`, default `bhf_work`) unless it is set. In GNAT Studio the default is `results/findings`, the place in a work directory. A relative path resolves from the workspace or project root |
| Harness override | `bhf.harnessPath` | `BHF/harness-path` | Optional. Both editors build the replay arguments from the configured CLI and the finding ID, and ignore any command text stored in a finding |
| Minimize strategy | `bhf.minimizeStrategy` | `BHF/minimize-strategy` | `bytes` (default) or `typed` |
| Untrusted projects | In a workspace that is not trusted nothing runs, and the settings that name programs, directories or arguments take no value from it; see [Workspace trust](vscode-thin-client.md#workspace-trust) | none | The GNAT Studio plugin takes its settings from the user's preferences, not from the project |
| Request deadline | 30 seconds | `BHF/daemon-timeout-seconds` | GNAT Studio default 30 seconds; see [Daemon reliability](enterprise-daemon-reliability.md). VS Code then reads the findings without the daemon |
| Refresh findings | Command palette action, and at the end of a fuzz run | `/Tools/BHF/Refresh Findings` | Both call the daemon's `findings` method. Without a daemon VS Code reads the files of the findings |
| Finding location | Diagnostics | Locations window messages | VS Code uses the line to fix that bhf gives; see [Findings](vscode-thin-client.md#findings). Both use the handler, then the last breadcrumb, then the explicit raise of an Ada exception |
| Replay a finding | CodeLens | Message action and menu action | VS Code runs a process task, GNAT Studio `GPS.Process`; both pass the arguments to `bhf replay` |
| Minimize a finding | CodeLens | Menu action | In GNAT Studio, replay is the one inline message action and minimize is in the finding's menu |
| Open `repro.adb` | CodeLens | Menu action | Shown only when the finding has `generated_repro_ada` |
| Delete a finding | CodeLens | none | For a finding whose bug is fixed; see [Actions](vscode-thin-client.md#actions). For GNAT Studio, delete the finding's directory in the findings directory |
| Daemon lifecycle | One long-lived stdio client, restarted when the configuration changes | One daemon subprocess per refresh | GNAT Studio keeps no background process between refreshes |
| Grouping | Per-file diagnostics and CodeLens | Per-message Locations entries and per-finding menus | Each follows its IDE's own UI model |

Apart from fuzz runs and the deletion of findings, the differences in the table are in presentation and process lifecycle; both editors cover the same finding workflows.
