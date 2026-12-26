// SPDX-License-Identifier: Apache-2.0

/** Checks the parts of the extension that depend on what the editor does, in a real one. */

import assert from "node:assert/strict";
import path from "node:path";

import * as vscode from "vscode";

import { FakeBhf, FakeDaemon } from "../fakeBhf";
import { message, press, runTests, until } from "./harness";

const [root = "", otherRoot = ""] = (vscode.workspace.workspaceFolders ?? []).map(
  ({ uri }) => uri.fsPath,
);
const parseC = vscode.Uri.file(path.join(root, "src/parse.c"));

async function configure(settings: Record<string, unknown>): Promise<void> {
  const config = vscode.workspace.getConfiguration("bhf");
  for (const [name, value] of Object.entries(settings)) {
    await config.update(name, value, vscode.ConfigurationTarget.Global);
  }
}

/** Opens a file with the cursor at the first place that says `at`. */
async function open(file: string, at: string): Promise<vscode.TextEditor> {
  const document = await vscode.workspace.openTextDocument(path.join(root, file));
  const position = document.positionAt(document.getText().indexOf(at));
  return vscode.window.showTextDocument(document, {
    selection: new vscode.Range(position, position),
  });
}

const tests: Record<string, () => Promise<void>> = {
  async "every command of the manifest is registered"() {
    const { packageJSON } = vscode.extensions.getExtension("tarmo-technologies.bhf-vscode")!;
    const registered = new Set(await vscode.commands.getCommands());
    for (const { command } of packageJSON.contributes.commands) {
      assert.ok(registered.has(command), command);
    }
  },

  async "a file is fuzzed in a task terminal with its arguments as they are"() {
    const finding = { id: "F-0000-aa", target: { source_path: "src/parse.c", line: 1 } };
    const bhf = new FakeBhf({ exit: 0, findings: [finding] });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    const { actions } = await message(/finished fuzzing src\/parse\.c: 1 finding\.$/);
    assert.deepEqual(actions, ["Open Report", "Show Problems"]);
    assert.deepEqual(bhf.calls(), [
      {
        args: ["auto", ".", "--work-dir", "bhf_work", "--target-file", "src/parse.c"],
        cwd: root,
      },
    ]);
  },

  async "the findings of a run are problems at their lines, with a daemon and without one"() {
    const finding = { id: "F-0000-aa", target: { source_path: parseC.fsPath, line: 2 } };
    const bhf = new FakeBhf({ exit: 0, findings: [finding] });
    const daemon = new FakeDaemon();
    await vscode.workspace.openTextDocument(parseC);
    for (const daemonPath of [daemon.program, "bhf-daemon-that-is-not-installed"]) {
      await configure({ cliPath: bhf.program, daemonPath });
      await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
      await message(/finished fuzzing src\/parse\.c/);
      const [problem, ...others] = vscode.languages.getDiagnostics(parseC);
      assert.deepEqual(others, []);
      assert.equal(problem.source, "bhf");
      assert.equal(problem.code, "F-0000-aa");
      assert.equal(problem.range.start.line, 1);
      const actions = await vscode.commands.executeCommand<vscode.CodeLens[]>(
        "vscode.executeCodeLensProvider",
        parseC,
      );
      assert.deepEqual(
        actions.map(({ command }) => command?.title),
        ["Replay this finding", "Minimize", "Delete"],
      );
    }
    assert.ok(daemon.wasStarted());
  },

  async "without bhf the message says what to do, and no task starts"() {
    await configure({ cliPath: "bhf-that-is-not-installed" });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    const { actions } = await message(/not on the PATH.*Install BHF/);
    assert.deepEqual(actions, ["Installation Guide", "Open Settings"]);
    assert.deepEqual(vscode.tasks.taskExecutions, []);
  },

  async "the function at the cursor comes from the editor's symbols"() {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program });
    await open("src/codec.js", "return data");
    await vscode.commands.executeCommand("bhf.fuzzFunction");
    await message(/finished fuzzing Codec#decode/);
    assert.deepEqual(bhf.calls()[0].args.slice(4), [
      "--target-file", "src/codec.js", "--target", "Codec#decode", "--target", "Codec.decode",
    ]);
    await open("src/codec.js", "data.length");
    await vscode.commands.executeCommand("bhf.fuzzFunction");
    await message(/finished fuzzing scan/);
  },

  async "the default export of a module is fuzzed under the name that bhf lists"() {
    const functions = { "src/frame.js": [{ name: "default", line: 3 }] };
    const bhf = new FakeBhf({ exit: 0, functions });
    await configure({ cliPath: bhf.program });
    const editor = await open("src/frame.js", "data.length");
    await editor.edit((change) => change.insert(new vscode.Position(0, 13), "4"));
    await vscode.commands.executeCommand("bhf.fuzzFunction");
    await message(/finished fuzzing readFrame/);
    assert.deepEqual(bhf.calls()[0].args.slice(4), [
      "--target-file", "src/frame.js", "--target", "default",
    ]);
    assert.ok(!editor.document.isDirty);
  },

  async "the word at the cursor is the function without a language extension"() {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program });
    await open("src/parse.c", "parse");
    await vscode.commands.executeCommand("bhf.fuzzFunction");
    await message(/finished fuzzing parse/);
    assert.deepEqual(bhf.calls()[0].args.slice(-2), ["--target", "parse"]);
  },

  async "variables are replaced in the extra arguments, as the documentation says"() {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program, extraArgs: ["--seed-dir", "${workspaceFolder}/seeds"] });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await message(/finished fuzzing src\/parse\.c/);
    await configure({ extraArgs: undefined });
    assert.deepEqual(bhf.calls()[0].args.slice(-2), ["--seed-dir", path.join(root, "seeds")]);
  },

  async "changed files are saved before the run reads them"() {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program });
    const editor = await open("src/parse.c", "int");
    await editor.edit((change) => change.insert(new vscode.Position(0, 0), "/* changed */\n"));
    assert.ok(editor.document.isDirty);
    await vscode.commands.executeCommand("bhf.fuzzFile");
    await message(/finished fuzzing src\/parse\.c/);
    assert.ok(!editor.document.isDirty);
  },

  async "a run takes the stop key in its terminal, and a second one waits"() {
    const bhf = new FakeBhf({ findings: ["F-0000-aa", "F-0001-bb"] });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await until("the run", () => bhf.isWaiting());
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await message(/already fuzzing src\/parse\.c/);
    await vscode.commands.executeCommand("bhf.stopFuzzing");
    await message(/was stopped while fuzzing src\/parse\.c: 1 new finding, 2 in all/);
    assert.deepEqual(bhf.calls().map(({ args }) => args[0]), ["auto"]);
  },

  async "two commands in quick succession start one run"() {
    const bhf = new FakeBhf({});
    await configure({ cliPath: bhf.program });
    await Promise.all([1, 2].map(() => vscode.commands.executeCommand("bhf.fuzzFile", parseC)));
    await until("the run", () => bhf.isWaiting());
    await new Promise((resolve) => setTimeout(resolve, 1000));
    assert.equal(bhf.calls().length, 1);
    await vscode.commands.executeCommand("bhf.stopFuzzing");
    await message(/was stopped while fuzzing/);
  },

  async "of two runs that start at once in two folders one goes on"() {
    const bhf = new FakeBhf({});
    await configure({ cliPath: bhf.program });
    const other = vscode.Uri.file(path.join(otherRoot, "other.c"));
    await Promise.all(
      [parseC, other].map((file) => vscode.commands.executeCommand("bhf.fuzzFile", file)),
    );
    await message(/already fuzzing src\/parse\.c/);
    await until("the run", () => bhf.isWaiting());
    await vscode.commands.executeCommand("bhf.stopFuzzing");
    await message(/was stopped while fuzzing src\/parse\.c/);
    assert.equal(bhf.calls().length, 1);
  },

  async "a run after one that VS Code could not start is told as what it is"() {
    const bhf = new FakeBhf({ exit: 0, findings: ["F-0000-aa"] });
    const extraArgs = ["--seed-dir", "${config:bhf.no.such.setting}"];
    await configure({ cliPath: bhf.program, workDir: "old_work", extraArgs });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await configure({ workDir: "new_work", extraArgs: undefined });
    const codec = vscode.Uri.file(path.join(root, "src/codec.js"));
    await vscode.commands.executeCommand("bhf.fuzzFile", codec);
    await message(/already fuzzing src\/parse\.c/);
    await new Promise((resolve) => setTimeout(resolve, 10_000));
    await vscode.commands.executeCommand("bhf.fuzzFile", codec);
    await message(/finished fuzzing src\/codec\.js: 1 finding\./);
    await configure({ workDir: undefined });
    assert.deepEqual(bhf.calls().map(({ args }) => args.slice(0, 4)), [
      ["auto", ".", "--work-dir", "new_work"],
    ]);
  },

  async "a run that is cancelled at a question does not hold up the next one"() {
    const bhf = new FakeBhf({ exit: 0 });
    const question = vscode.commands.registerCommand("bhf-test.nothing", () => undefined);
    await configure({ cliPath: bhf.program, extraArgs: ["${command:bhf-test.nothing}"] });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await until("the end of the task", () => vscode.tasks.taskExecutions.length === 0);
    await configure({ extraArgs: undefined });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await message(/finished fuzzing src\/parse\.c/);
    question.dispose();
    assert.equal(bhf.calls().length, 1);
  },

  async "a run that the editor starts again is followed too"() {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await message(/finished fuzzing src\/parse\.c/);
    await vscode.commands.executeCommand("workbench.action.tasks.reRunTask");
    await message(/finished fuzzing src\/parse\.c/);
    const [first, second] = bhf.calls();
    assert.deepEqual(second, first);
  },

  async "Ctrl-C ends a run that does not take the stop key"() {
    const bhf = new FakeBhf({ ignoresQuit: true });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await until("the run", () => bhf.isWaiting());
    press("Stop Now");
    await vscode.commands.executeCommand("bhf.stopFuzzing");
    await message(/was stopped while fuzzing/);
    press(undefined);
    assert.deepEqual(bhf.calls().map(({ args }) => args[0]), ["auto", "report"]);
  },

  async "a run whose terminal is closed is reported on too"() {
    const bhf = new FakeBhf({});
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await until("the run", () => bhf.isWaiting());
    vscode.window.terminals.find(({ name }) => /Fuzz src\/parse\.c/.test(name))?.dispose();
    await message(/was stopped while fuzzing/);
    assert.deepEqual(bhf.calls().map(({ args }) => args[0]), ["auto", "report"]);
  },

  async "a refused run is told from its exit code"() {
    const bhf = new FakeBhf({ exit: 2, report: false });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand("bhf.fuzzFile", parseC);
    await message(/did not start/);
  },
};

export async function run(): Promise<void> {
  await configure({ daemonPath: new FakeDaemon().program });
  await runTests(tests);
}
