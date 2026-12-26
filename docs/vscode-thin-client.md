<!-- SPDX-License-Identifier: Apache-2.0 -->

# VS Code Thin Client

The BHF VS Code extension lives in `editors/vscode`. It fuzzes the open project with `bhf auto` in a terminal of the editor. It loads the findings through the `findings` JSON-RPC method of `bhf-daemon`, which it starts over stdio (see [Daemon JSON-RPC](daemon-json-rpc.md)), and shows each finding as a diagnostic with CodeLens actions.

## Fuzzing

| Command | What it does |
|---|---|
| `BHF: Fuzz Workspace` | Runs `bhf auto . --work-dir bhf_work` in the workspace folder. In a workspace with several folders it asks which one. |
| `BHF: Fuzz This File` | Adds `--target-file` for the file in the editor, or for the files selected in the explorer. |
| `BHF: Fuzz Function at Cursor` | Adds `--target-file` and `--target` for the function that the cursor is in. |
| `BHF: Stop Fuzzing` | Ends the run. |

The commands are in the command palette. The context menus of the editor and the explorer have those for a file and a function too, on source files of [the languages that bhf reads](site/auto.md#discovery).

**The run.** A run is a task in a terminal of its own, with no shell in between, so bhf shows its progress there and takes its keys as in any terminal. One run goes on at a time in a window; starting a second one says so, and offers to stop the first. VS Code saves the changed files first (its setting `task.saveBeforeRun`).

**The function.** It is the function around the cursor, as the symbols of the file's language extension have it (the Outline view shows them). Without such an extension it is the word at the cursor, so put the cursor on the function's name. For a function inside a function it is the outer one, which can be called from outside. In a C or C++ header, which may only declare the function, no `--target-file` is given and bhf finds the function where it is defined. The subprograms of an Ada body are looked for in its specification too, where bhf lists them.

**The end.** When the run ends, its findings are loaded, and a message says how many there are and how many of them are new. The message has buttons for the report (`results/INDEX.md` in the work directory) and for the Problems panel. When bhf built nothing, or refused to start, the message says that instead and has a button for the terminal.

**Stopping.** On Linux and macOS, `BHF: Stop Fuzzing` types `q` in the terminal: bhf finishes the targets it has started and writes its report. The message that says so has a button to stop at once; running the command again does the same. It types Ctrl-C then. On Windows, where bhf takes no keys, the command types Ctrl-C right away. A run that ends by Ctrl-C, or because its terminal is closed, has saved its findings but not its report, so the extension runs `bhf report` for it.

**The work directory.** `bhf_work` in the workspace folder is where `bhf auto` puts its results when it runs there from a terminal, so runs from both add to the same results. bhf leaves the directory out when it looks for targets. The extension puts a `.gitignore` in it when it makes it, so that the files of a run do not show up in source control.

## Development

Install and test the extension package:

```sh
npm ci --prefix editors/vscode
npm test --prefix editors/vscode
```

These tests run without an editor. The parts that depend on what VS Code does (task terminals, exit codes, the keys that a run takes, document symbols) have a test of their own, which runs the extension in a VS Code that you have, with settings of its own and a stand-in for `bhf`. Give it the path of the `code` program that is in the installation directory, not of the launcher script, and any options for it after the path. On Linux without a display, run it under `xvfb-run -a`:

```sh
npm run test:editor --prefix editors/vscode -- /usr/share/code/code
```

The extension contributes Ada file associations for `.adb`, `.ads`, and `.ada` files. It activates after VS Code starts and loads the findings of each workspace folder whose findings directory exists.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `bhf.daemonPath` | `bhf-daemon` | Daemon executable. |
| `bhf.cliPath` | `bhf` | BHF CLI executable for fuzz runs and for the replay and minimize tasks. |
| `bhf.findingsDir` | `bhf_work/results/findings` | Findings directory loaded through the daemon, relative to the workspace folder unless absolute. `bhf auto` writes findings to `<work-dir>/results/findings`, so the default has those of a run in the workspace folder. For a workspace opened on a work directory, set it to `results/findings`. |
| `bhf.harnessPath` | empty | Harness path passed as `--harness` to replay and minimize. |
| `bhf.minimizeStrategy` | `bytes` | `bytes` or `typed`, passed as `--strategy` to minimize. |

## Actions

A finding gets a diagnostic and CodeLens actions at its location: the `actionability.fix_location` when the finding has one, otherwise the Ada exception's handler, last breadcrumb or explicit raise site. The actions are:

- `Replay this finding` runs `bhf replay --finding <findings-dir>/<id>`.
- `Minimize` runs `bhf minimize --finding <findings-dir>/<id> --strategy <strategy>`.
- `Open repro.adb` opens the finding's `generated_repro_ada` file, resolved under the findings directory unless the finding stores an absolute path. It appears only when the finding has that field.

Replay and minimize run as process tasks in a `BHF` task terminal that shows their exit status. The extension builds each command line from these settings and the finding's ID; it ignores any command text stored in the finding JSON.
