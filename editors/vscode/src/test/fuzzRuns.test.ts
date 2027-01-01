// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";

import { editor, until } from "./fakeVscode";
import { FakeBhf, project, type Scenario } from "./fakeBhf";
import * as vscode from "vscode";
import { FuzzRuns } from "../fuzzRuns";

const WHOLE_FOLDER = { what: "demo", files: [], targets: [] };

let runs: FuzzRuns;
let refreshed: vscode.WorkspaceFolder[];
/** How many of the loaded findings have no place in a source file. */
let withoutPlace: number;

beforeEach(() => {
  editor.reset();
  refreshed = [];
  withoutPlace = 0;
  runs = new FuzzRuns(async (folder) => {
    refreshed.push(folder);
    return withoutPlace;
  });
});

afterEach(() => runs.dispose());

/** Opens a new project with a `bhf` that behaves as described. */
function setUp(scenario: Scenario): { bhf: FakeBhf; root: string; folder: vscode.WorkspaceFolder } {
  const bhf = new FakeBhf(scenario);
  const root = project({ "src/parse.c": "" });
  editor.open(root);
  editor.settings = { cliPath: bhf.program };
  return { bhf, root, folder: editor.folders[0] as unknown as vscode.WorkspaceFolder };
}

/** Starts a run and waits until it has saved its findings and reads keys. */
async function begin(bhf: FakeBhf, folder: vscode.WorkspaceFolder): Promise<void> {
  await runs.start(folder, WHOLE_FOLDER);
  await until(() => bhf.isWaiting());
}

test("a run is a task in a terminal of its own, without a shell", async () => {
  const { bhf, root, folder } = setUp({ exit: 0 });
  await runs.start(folder, { what: "parse", files: ["src/parse.c"], targets: ["parse"] });
  await editor.message();

  const [task] = editor.started;
  assert.deepEqual(task.definition, { type: "bhf", action: "fuzz" });
  assert.equal(task.scope, folder);
  assert.equal(task.name, "Fuzz parse");
  assert.ok(task.execution instanceof vscode.ProcessExecution);
  assert.deepEqual(task.presentationOptions, {
    reveal: vscode.TaskRevealKind.Always,
    panel: vscode.TaskPanelKind.Dedicated,
    clear: true,
  });
  assert.deepEqual(bhf.calls(), [
    {
      args: [
        "auto", ".", "--work-dir", "bhf_work",
        "--target-file", "src/parse.c", "--target", "parse",
      ],
      cwd: root,
    },
  ]);
});

test("the end of a run loads its findings and offers its report", async () => {
  const { root, folder } = setUp({ exit: 0, findings: ["F-0000-aa", "F-0001-bb"] });
  editor.answer = () => "Open Report";
  await runs.start(folder, WHOLE_FOLDER);

  const message = await editor.message();
  assert.equal(message.level, "information");
  assert.equal(message.text, "BHF finished fuzzing demo: 2 findings.");
  assert.deepEqual(refreshed, [folder]);
  await until(() => editor.executedCommands.length > 0);
  const [command, uri] = editor.executedCommands[0];
  assert.equal(command, "markdown.showPreview");
  assert.equal((uri as vscode.Uri).fsPath, path.join(root, "bhf_work/results/INDEX.md"));
});

test("the end of a run says how many findings only the report has", async () => {
  const { folder } = setUp({ exit: 0, findings: ["F-0000-aa", "F-MEM-0000"] });
  withoutPlace = 1;
  await runs.start(folder, WHOLE_FOLDER);
  assert.match((await editor.message()).text, /: 2 findings\. 1 of them has no place/);
});

test("a later run says how many of the findings are new", async () => {
  const { bhf, folder } = setUp({ exit: 0, findings: ["F-0000-aa"] });
  await runs.start(folder, WHOLE_FOLDER);
  await editor.message();
  bhf.will({ exit: 0, findings: ["F-0000-aa", "F-0001-bb", "F-0002-cc"] });
  await runs.start(folder, WHOLE_FOLDER);
  assert.match((await editor.message()).text, /: 2 new findings, 3 in all\.$/);
});

test("a run that is over before the editor tells of its start is counted in full", async () => {
  const { folder } = setUp({ exit: 0, findings: ["F-0000-aa"] });
  editor.tellsLate = true;
  await runs.start(folder, WHOLE_FOLDER);
  assert.equal((await editor.message()).text, "BHF finished fuzzing demo: 1 finding.");
});

test("a second run is not started while one goes on", async () => {
  const { bhf, folder } = setUp({});
  await begin(bhf, folder);
  editor.answer = () => "Stop Fuzzing";
  await runs.start(folder, { what: "other", files: [], targets: [] });

  const message = await editor.message();
  assert.equal(message.level, "warning");
  assert.match(message.text, /already fuzzing demo/);
  assert.deepEqual(message.actions, ["Show Terminal", "Stop Fuzzing"]);
  assert.equal(editor.started.length, 1);
  await until(() => editor.terminals[0].typed.length > 0);
  assert.deepEqual(editor.terminals[0].typed, ["q"]);
  await until(() => editor.executions.length === 0);
});

test("a second run is not started before the first one has its process", async () => {
  const { folder } = setUp({ exit: 0 });
  editor.open(folder.uri.fsPath, project());
  const [one, two] = editor.folders as unknown as vscode.WorkspaceFolder[];
  let isReady = () => {};
  editor.readiness = new Promise<void>((resolve) => (isReady = resolve));
  await Promise.all([
    runs.start(one, { what: "one", files: [], targets: [] }),
    runs.start(two, { what: "two", files: [], targets: [] }),
  ]);
  await runs.start(two, { what: "two", files: [], targets: [] });
  assert.match((await editor.message()).text, /already fuzzing one/);
  assert.match((await editor.message()).text, /already fuzzing one/);

  isReady();
  assert.equal((await editor.message()).text, "BHF finished fuzzing one: no findings.");
  assert.equal(editor.started.length, 1);
});

test("a run is not taken for one before it that the editor did not start", async (t) => {
  const { bhf, root, folder } = setUp({ exit: 0, findings: ["F-0000-aa"] });
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  Object.assign(editor.settings, { workDir: "old", extraArgs: ["${config:no.such.setting}"] });
  await runs.start(folder, { what: "src/parse.c", files: ["src/parse.c"], targets: [] });
  assert.deepEqual(bhf.calls(), []);

  t.mock.timers.tick(10_000);
  Object.assign(editor.settings, { workDir: "new", extraArgs: [] });
  editor.answer = () => "Open Report";
  await runs.start(folder, { what: "src/codec.js", files: ["src/codec.js"], targets: [] });
  assert.equal((await editor.message()).text, "BHF finished fuzzing src/codec.js: 1 finding.");
  assert.deepEqual(bhf.calls().map(({ args }) => args.slice(0, 4)), [
    ["auto", ".", "--work-dir", "new"],
  ]);
  await new Promise((resolve) => setImmediate(resolve));
  const [[, report]] = editor.executedCommands;
  assert.equal((report as vscode.Uri).fsPath, path.join(root, "new/results/INDEX.md"));
});

test("a run that the user cancels before it has a process does not hold up the next one", async () => {
  const { bhf, folder } = setUp({ exit: 0 });
  editor.settings.extraArgs = ["${input:seeds}"];
  await runs.start(folder, WHOLE_FOLDER);
  await until(() => editor.executions.length === 0);
  editor.settings.extraArgs = [];
  await runs.start(folder, WHOLE_FOLDER);
  assert.equal((await editor.message()).text, "BHF finished fuzzing demo: no findings.");
  assert.equal(bhf.calls().length, 1);
});

test("stopping lets the run write its report", async () => {
  const { bhf, folder } = setUp({ findings: ["F-0000-aa"] });
  await begin(bhf, folder);
  await runs.stop();

  const asked = await editor.message();
  assert.deepEqual(asked.actions, ["Stop Now"]);
  assert.deepEqual(editor.terminals[0].typed, ["q"]);
  assert.ok(editor.terminals[0].shown, "the user sees what the key does");
  assert.equal((await editor.message()).text, "BHF was stopped while fuzzing demo: 1 finding.");
  assert.equal(bhf.calls().length, 1);
});

test("stopping again cuts the run off, and its report is written then", async () => {
  const { bhf, root, folder } = setUp({ findings: ["F-0000-aa"], ignoresQuit: true });
  await begin(bhf, folder);
  editor.answer = (message) => (message.actions.includes("Stop Now") ? "Stop Now" : undefined);
  await runs.stop();
  await editor.message();

  const message = await editor.message();
  assert.deepEqual(editor.terminals[0].typed, ["q", "\x03"]);
  assert.equal(message.text, "BHF was stopped while fuzzing demo: 1 finding.");
  assert.deepEqual(message.actions, ["Open Report", "Show Problems"]);
  assert.deepEqual(bhf.calls().at(-1)?.args, [
    "report", "--work-dir", path.join(root, "bhf_work"),
  ]);
});

test("on Windows, where bhf takes no keys, stopping cuts the run off", async () => {
  const { bhf, folder } = setUp({ findings: ["F-0000-aa"] });
  const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
  await begin(bhf, folder);
  Object.defineProperty(process, "platform", { ...platform, value: "win32" });
  try {
    await runs.stop();
  } finally {
    Object.defineProperty(process, "platform", platform);
  }
  assert.deepEqual(editor.terminals[0].typed, ["\x03"]);
  assert.equal((await editor.message()).text, "BHF was stopped while fuzzing demo: 1 finding.");
});

test("a run whose terminal is closed or gone ends like one that was stopped", async () => {
  const { bhf, folder } = setUp({ findings: ["F-0000-aa"] });
  await begin(bhf, folder);
  editor.terminals = [];
  await runs.stop();
  assert.equal((await editor.message()).text, "BHF was stopped while fuzzing demo: 1 finding.");
  assert.equal(bhf.calls().at(-1)?.args[0], "report");
});

test("a refused run points to the terminal and leaves the report alone", async () => {
  const { bhf, folder } = setUp({ exit: 2, report: false });
  editor.answer = () => "Open Settings";
  await runs.start(folder, WHOLE_FOLDER);
  const message = await editor.message();
  assert.equal(message.level, "warning");
  assert.match(message.text, /did not start/);
  assert.equal(bhf.calls().length, 1);
  await until(() => editor.executedCommands.length > 0);
  assert.deepEqual(editor.executedCommands, [
    ["workbench.action.openSettings", "@ext:tarmo-technologies.bhf-vscode"],
  ]);
});

test("a run that stopped on an error is not called stopped", async () => {
  const { bhf, folder } = setUp({ exit: 1, report: false });
  await runs.start(folder, WHOLE_FOLDER);
  const message = await editor.message();
  assert.match(message.text, /could not build or run/);
  assert.deepEqual(message.actions, ["Show Terminal"]);
  assert.equal(bhf.calls().length, 1);
});

test("a run that the editor starts again is followed too", async () => {
  const { folder } = setUp({ exit: 0, findings: ["F-0000-aa"] });
  await runs.start(folder, WHOLE_FOLDER);
  await editor.message();
  await vscode.tasks.executeTask(editor.started[0] as unknown as vscode.Task);
  assert.match((await editor.message()).text, /finished fuzzing demo: no new findings, 1 in all/);
  assert.deepEqual(refreshed, [folder, folder]);
});

test("the work directory comes from the settings", async () => {
  const { bhf, root, folder } = setUp({ exit: 0, findings: ["F-0000-aa"] });
  editor.settings.workDir = "out/fuzz";
  await runs.start(folder, WHOLE_FOLDER);
  assert.match((await editor.message()).text, /: 1 finding\.$/);
  assert.deepEqual(bhf.calls()[0].args, ["auto", ".", "--work-dir", "out/fuzz"]);
  assert.ok(existsSync(path.join(root, "out/fuzz/.gitignore")));
});

test("a setting that cannot be used is named instead of starting a run", async () => {
  const { bhf, folder } = setUp({ exit: 0 });
  editor.answer = () => "Open Settings";
  editor.settings.extraArgs = "--force --jobs 2";
  await runs.start(folder, WHOLE_FOLDER);
  assert.match((await editor.message()).text, /bhf\.extraArgs/);
  assert.equal(editor.executedCommands.length, 1);

  delete editor.settings.extraArgs;
  editor.settings.workDir = "..";
  await runs.start(folder, WHOLE_FOLDER);
  assert.match((await editor.message()).text, /bhf\.workDir/);
  assert.deepEqual(bhf.calls(), []);
});

test("without bhf the message leads to the installation, and nothing is left in the folder", async () => {
  const { root, folder } = setUp({ exit: 0 });
  // A program of that name in the project is not the one that the setting means.
  const planted = path.join(root, "bhf-that-is-not-installed");
  writeFileSync(planted, "#!/bin/sh\n");
  chmodSync(planted, 0o755);
  editor.settings = { cliPath: path.basename(planted) };
  editor.answer = () => "Installation Guide";
  await runs.start(folder, WHOLE_FOLDER);

  const { text, actions } = await editor.message();
  assert.match(text, /"bhf-that-is-not-installed"/);
  assert.deepEqual(actions, ["Installation Guide", "Open Settings"]);
  const [[command, page]] = editor.executedCommands;
  assert.equal(command, "vscode.open");
  assert.match(String(page), /\/INSTALL\.md$/);
  assert.deepEqual(editor.started, []);
  assert.ok(!existsSync(path.join(root, "bhf_work")));
});

test("a wrong path of bhf leads to the setting", async () => {
  const { root, folder } = setUp({ exit: 0 });
  editor.answer = () => "Open Settings";
  for (const cliPath of ["/nonexistent/bhf", "src/parse.c", root]) {
    editor.settings = { cliPath };
    await runs.start(folder, WHOLE_FOLDER);
    assert.ok((await editor.message()).text.includes(`bhf.cliPath is set to "${cliPath}"`));
  }
  assert.equal(editor.executedCommands.length, 3);
  assert.equal(editor.executedCommands[0][0], "workbench.action.openSettings");
  assert.deepEqual(editor.started, []);
});

test("bhf in the project is run when the setting says where", async () => {
  const { bhf, folder } = setUp({ exit: 0 });
  editor.settings = { cliPath: path.relative(folder.uri.fsPath, bhf.program) };
  await runs.start(folder, WHOLE_FOLDER);
  await editor.message();
  assert.equal(bhf.calls().length, 1);
});

test("findings that are not shown because of the settings are explained", async () => {
  const { folder } = setUp({ exit: 0, findings: ["F-0000-aa"] });
  editor.settings.findingsDir = "elsewhere";
  await runs.start(folder, WHOLE_FOLDER);
  assert.match((await editor.message()).text, /: 1 finding\. .*bhf\.findingsDir/);
});

test("tasks of other kinds are left alone", async () => {
  const { bhf, folder } = setUp({ exit: 0 });
  const replay = new vscode.Task(
    { type: "bhf", action: "replay" },
    folder,
    "BHF Replay",
    "BHF",
    new vscode.ProcessExecution(bhf.program, ["--work-dir", "x"], { cwd: folder.uri.fsPath }),
  );
  await vscode.tasks.executeTask(replay);
  await runs.stop();
  assert.match((await editor.message()).text, /not fuzzing/);
  await until(() => editor.executions.length === 0);
  assert.deepEqual(refreshed, []);
  assert.deepEqual(editor.unread, []);
});

test("source control does not see the files of a new work directory", async () => {
  const { root, folder } = setUp({ exit: 0 });
  await runs.start(folder, WHOLE_FOLDER);
  await editor.message();
  assert.equal(readFileSync(path.join(root, "bhf_work/.gitignore"), "utf8"), "*\n");

  const other = setUp({ exit: 0 });
  mkdirSync(path.join(other.root, "bhf_work"));
  await runs.start(other.folder, WHOLE_FOLDER);
  await editor.message();
  assert.ok(!existsSync(path.join(other.root, "bhf_work/.gitignore")));
});
