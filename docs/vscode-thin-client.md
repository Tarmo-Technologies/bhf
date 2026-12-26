<!-- SPDX-License-Identifier: Apache-2.0 -->

# VS Code Thin Client

The BHF VS Code extension lives in `editors/vscode`. It fuzzes the open project with `bhf auto` in a terminal of the editor, and shows each finding as a problem at its line, with CodeLens actions to replay, minimize and delete it. It needs the `bhf` program ([Install](site/install.md)); `bhf-daemon` is optional.

## Installation

Build the extension from the source tree of the release whose `bhf` you use, and install it. This takes [Node.js](https://nodejs.org) 22 or later:

```sh
cd editors/vscode
npm ci
npx --yes "@vscode/vsce" package --skip-license --out bhf.vsix
code --install-extension bhf.vsix
```

[Fuzzing from VS Code](site/windows.md#fuzzing-from-vs-code) has all the steps to the first finding on Windows.

## Fuzzing

| Command | What it does |
|---|---|
| `BHF: Fuzz Workspace` | Runs `bhf auto . --work-dir bhf_work` in the workspace folder, with the arguments that the [settings](#settings) add. In a workspace with several folders it asks which one. |
| `BHF: Fuzz This File` | Adds `--target-file` for the file in the editor, or for the files selected in the explorer. |
| `BHF: Fuzz Function at Cursor` | Adds `--target-file` and `--target` for the function that the cursor is in. |
| `BHF: Stop Fuzzing` | Ends the run. |

The commands are in the command palette. The context menus of the editor and the explorer have those for a file and a function too, on source files of [the languages that bhf reads](site/auto.md#discovery).

**The run.** A run is a task in a terminal of its own, with no shell in between, so bhf shows its progress there and takes its keys as in any terminal. One run goes on at a time in a window; starting a second one says so, and offers to stop the first. VS Code saves the changed files first (its setting `task.saveBeforeRun`). When the extension host is restarted (`Developer: Restart Extension Host`, or the update of an extension that asks for it), a run goes on in its terminal, but the extension does not know of it any more: stop it there with `q` or Ctrl-C, and use `BHF: Refresh Findings` when it has ended.

**The program.** `bhf` is looked up on the `PATH` and in `~/.cargo/bin`, where the installers put it. For one elsewhere, set `bhf.cliPath` to its path. A `bhf` in the workspace folder is not taken unless the setting names its path. When there is no such program, no run starts, and the message has buttons for the installation guide and the settings.

**The function.** It is the function around the cursor, as the symbols of the file's language extension have it (the Outline view shows them). Without such an extension it is the word at the cursor, so put the cursor on the function's name. For a function inside a function it is the outer one, which can be called from outside. The extension saves the file and asks `bhf list targets` for the functions in it, so the run gets the name that bhf has for this one: the default export of a JavaScript module is `default`, and of several functions with one name only the one at the cursor is fuzzed. For Java and Rust bhf gives the methods of a file without their types, so two with the same name are fuzzed together. A function that bhf does not list in the file is given by the name that the editor has for it. When the file is a C or C++ header, which may only declare the function, there is no `--target-file` then, and bhf finds the function where it is defined. The subprograms of an Ada body are looked for in its specification too, where bhf lists them.

**The end.** When the run ends, its findings are loaded, and a message says how many there are and how many of them are new. The message has buttons for the report (`results/INDEX.md` in the work directory) and for the Problems panel. When some findings have no place in a source file, the message says how many: those are only in the report. With `bhf.findingsDir` set to another directory, the panel does not show them, and the message says so. When bhf built nothing (exit code 1), found no target or refused a setting (2), or its sanitizers do not run here (3), the message says that instead and has a button for the terminal, where bhf gives the reason.

**Stopping.** On Linux and macOS, `BHF: Stop Fuzzing` types `q` in the terminal: bhf finishes the targets it has started and writes its report. The message that says so has a button to stop at once; running the command again does the same. It types Ctrl-C then. On Windows, where bhf takes no keys, the command types Ctrl-C right away. A run that ends by Ctrl-C, or because its terminal is closed, has saved its findings but not its report, so the extension runs `bhf report` for it.

**The work directory.** `bhf_work` in the workspace folder is where `bhf auto` puts its results when it runs there from a terminal, so runs from both add to the same results. `bhf.workDir` names another one. bhf leaves the directory of the run out when it looks for targets, so it can be in the folder, but it cannot be the folder itself or one above it. After a change of the setting, delete the old directory if it was in the folder and had another name than `bhf_work`: bhf reads the replay scripts in it as sources otherwise. Give each project its own directory: a run over other sources moves the results that it finds to `archived/`. The extension puts a `.gitignore` in a work directory that it makes in the folder, so that the files of a run do not show up in source control.

## Workspace trust

A fuzz run builds and runs the project's code, and `.vscode/settings.json` in a folder can name the programs that the extension runs. So the extension runs nothing in a workspace that is not [trusted](https://code.visualstudio.com/docs/editor/workspace-trust): the commands to fuzz, to replay, minimize or delete a finding, and to open a reproducer are off there, and `bhf-daemon` is not started. The settings that name programs, directories and extra arguments (`bhf.cliPath`, `bhf.daemonPath`, `bhf.harnessPath`, `bhf.workDir`, `bhf.findingsDir` and `bhf.extraArgs`) take no value from such a workspace, only from the user's own settings.

In a trusted workspace the folder's settings count. No shell is started, so metacharacters in names and settings are plain text. VS Code itself replaces variables such as `${workspaceFolder}` in the arguments of a task, and `${command:...}` runs one of its commands. That works in `bhf.extraArgs`; a file, a function, a finding or a folder with such a text in its name is refused.

The paths of the programs belong to the machine: Settings Sync does not carry them to another one.

## Development

Install and test the extension package:

```sh
npm ci --prefix editors/vscode
npm test --prefix editors/vscode
```

These tests run without an editor. The parts that depend on what VS Code does (task terminals, exit codes, the keys that a run takes, document symbols, Restricted Mode) have a test of their own, which runs the extension in a VS Code that you have, with settings of its own and a stand-in for `bhf`. Give it the path of the `code` program that is in the installation directory, not of the launcher script, and any options for it after the path. On Linux without a display, run it under `xvfb-run -a`:

```sh
npm run test:editor --prefix editors/vscode -- /usr/share/code/code
```

The extension contributes Ada file associations for `.adb`, `.ads`, and `.ada` files. It activates after VS Code starts and loads the findings of each workspace folder whose findings directory exists.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `bhf.cliPath` | `bhf` | BHF CLI program for fuzz runs and for the replay and minimize tasks: a name to look up on the `PATH`, or a path, relative to the workspace folder unless absolute. |
| `bhf.daemonPath` | `bhf-daemon` | Daemon program, a name or a path in the same way. It is optional: without it the extension reads the findings itself. |
| `bhf.perTargetTime` | empty (60) | Seconds to fuzz each function: `--per-target-time`. |
| `bhf.campaignTime` | empty (no limit) | Seconds that a whole run may take: `--campaign-time`. When they are over, no new target is started. |
| `bhf.engine` | empty (`builtin`) | Fuzz engine: `--engine`. `builtin`, `afl++`, `builtin,afl++` or, on Windows, `winafl`. |
| `bhf.sanitizers` | empty (`asan` and `ubsan`) | List of sanitizers for C and C++ targets: `--sanitizers`. |
| `bhf.jobs` | empty (half of the cores, at most 8) | Targets to build and fuzz at the same time: `--jobs`. |
| `bhf.vscodeConfig` | empty (the one for this system) | Configuration to build with: `--vscode-config`. It names one in `.vscode/c_cpp_properties.json`, or a configure preset of `CMakePresets.json`; see [VS Code workspaces](site/c-cpp.md#vs-code-workspaces). |
| `bhf.workDir` | `bhf_work` | Work directory of the runs: `--work-dir`. It is relative to the workspace folder unless absolute. |
| `bhf.extraArgs` | none | List of more arguments for `bhf auto`, each one an item of its own, for example `["--include-dir", "tools"]`. VS Code replaces its variables in them, such as `${workspaceFolder}`. Rust and C# projects need `["--run-untrusted"]`, your consent to the code that their builds run (build scripts, macros, MSBuild targets); see [the flag](site/auto.md#flags). |
| `bhf.findingsDir` | empty (`results/findings` in the work directory) | Directory to load findings from, relative to the workspace folder unless absolute. Set it only to look at findings from elsewhere; for a workspace opened on a work directory it is `results/findings`. |
| `bhf.harnessPath` | empty | Harness path passed as `--harness` to replay and minimize. |
| `bhf.minimizeStrategy` | `bytes` | `bytes` or `typed`, passed as `--strategy` to minimize. |

An empty setting passes nothing to `bhf auto`, which then takes the value from `.bhf.toml` in the folder ([Config file](site/auto.md#config-file)) or its own default, the one in parentheses. Each value is an argument of its own; nothing is put together to a command line. The settings can be different for each folder of a workspace.

## Findings

The extension loads the findings when it starts, when a run ends, and on `BHF: Refresh Findings`. With `bhf-daemon` installed, it starts the daemon over stdio and asks for them with the `findings` JSON-RPC method (see [Daemon JSON-RPC](daemon-json-rpc.md)). Without the daemon, or when it fails or gives no answer in 30 seconds, the extension reads the `finding.json` of each finding itself, and shows the same.

**The place.** A finding is shown at the line to fix, the `actionability.fix_location` of its record. Without one it is shown at the first of these that names a file: the handler, the last breadcrumb and the explicit raise of an Ada exception, the location in the report of the sanitizer, the sink, the place that the source analyzer gives, the line that the COBOL runtime names, and last the function that was fuzzed. A place in a file of the folder that is not there any more is passed over. A finding whose record has no place at all, such as one on memory use (`F-MEM-`), is shown at the function that its harness fuzzes, which the run writes to `harnesses/<harness-id>/result.json` in the work directory.

**The file.** A relative path starts at the workspace folder. The file name alone, as a Java stack trace has it, is looked for in the directory of the class's package, and for a class without a package next to the source that was fuzzed. bhf writes absolute paths without symbolic links, on Windows in the case of the disk; the extension maps those in the folder back to the path that the folder is open under, so that the problem is in the editor that you have open.

**The text.** It starts with what went wrong, as the title in the report does (`Heap-based Buffer Overflow`). After it come the name of the crash (`ASAN_HEAP_BUFFER_OVERFLOW`), its classification, bhf's verdict and confidence, the ID of the finding and its signature. When bhf knows the line but not the column, the whole line is underlined.

**The severity.** It is the one of the reports: critical and high are errors, medium is a warning, and low is information.

## Actions

Each finding that has a place in a source file has these actions above its line:

- `Replay this finding` runs `bhf replay --finding <findings-dir>/<id>`.
- `Minimize` runs `bhf minimize --finding <findings-dir>/<id> --strategy <strategy>`.
- `Open repro.adb` opens the finding's `generated_repro_ada` file, resolved under the findings directory unless the finding stores an absolute path. It appears only when the finding has that field.
- `Delete` asks, and then deletes `<findings-dir>/<id>` with the input and the logs in it.

**After a fix.** A run keeps the findings of the runs before it, so a finding is still a problem in the editor when its bug is fixed. To see whether the fix works, fuzz the file or the function again, which builds the harness from the changed code, and then replay the finding. When the crash is gone, the terminal says `none reported` for it. The exit code is 3 then, and also when the input still crashes the function, but at another line than before. After that, delete the finding. If the bug is still there after all, a later run finds it again, as a new finding. The report lists a deleted finding until the next run.

**The program.** Replay and minimize run the harness program of the run that found the finding. A run of `bhf auto` removes the programs of the runs before it in the same work directory, so after a run on another file or function there is none for the earlier findings. The actions say so then, and offer to fuzz the function again, which builds its program. When the function has moved to another line since, bhf has another harness for it; the actions use that one when a run has built it. Set `bhf.harnessPath` to use another program.

**The terminal.** The two run as process tasks in a `BHF` task terminal that shows their exit status. The extension builds each command line from these settings and the finding's ID; it ignores any command text stored in the finding JSON.
