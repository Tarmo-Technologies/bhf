// SPDX-License-Identifier: Apache-2.0

/** Checks the parts of the extension that depend on what the editor does, in a real one. */

import assert from "node:assert/strict";
import path from "node:path";

import * as vscode from "vscode";

import { FakeBhf, fakeDaemon } from "../fakeBhf";

interface Message {
  text: string;
  actions: string[];
}

const messages: Message[] = [];
let answer: string | undefined;

/** Records the messages of the extension, which has the same API object as this module. */
function recordMessages(): void {
  const window = vscode.window as unknown as Record<string, unknown>;
  for (const name of ["showInformationMessage", "showWarningMessage", "showErrorMessage"]) {
    window[name] = async (text: string, ...actions: string[]) => {
      messages.push({ text, actions });
      return actions.find((action) => action === answer);
    };
  }
}

async function until<T>(what: string, look: () => T | undefined | false): Promise<T> {
  for (let waited = 0; waited < 15_000; waited += 50) {
    const found = look();
    if (found) {
      return found;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`waited too long for ${what}; messages: ${JSON.stringify(messages)}`);
}

function message(pattern: RegExp): Promise<Message> {
  return until(`the message ${pattern}`, () => {
    const index = messages.findIndex(({ text }) => pattern.test(text));
    return index >= 0 && messages.splice(index, 1)[0];
  });
}

async function configure(settings: Record<string, unknown>): Promise<void> {
  const config = vscode.workspace.getConfiguration("bhf");
  for (const [name, value] of Object.entries(settings)) {
    await config.update(name, value, vscode.ConfigurationTarget.Global);
  }
}

/** Opens a file with the cursor at the first place that says `at`. */
async function open(root: string, file: string, at: string): Promise<vscode.TextEditor> {
  const document = await vscode.workspace.openTextDocument(path.join(root, file));
  const position = document.positionAt(document.getText().indexOf(at));
  return vscode.window.showTextDocument(document, {
    selection: new vscode.Range(position, position),
  });
}

const tests: Record<string, (root: string) => Promise<void>> = {
  async "a file is fuzzed in a task terminal with its arguments as they are"(root) {
    const bhf = new FakeBhf({ exit: 0, findings: ["F-0000-aa"] });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand(
      "bhf.fuzzFile",
      vscode.Uri.file(path.join(root, "src/parse.c")),
    );
    const { actions } = await message(/finished fuzzing src\/parse\.c: 1 finding\./);
    assert.deepEqual(actions, ["Open Report", "Show Problems"]);
    assert.deepEqual(bhf.calls(), [
      {
        args: ["auto", ".", "--work-dir", "bhf_work", "--target-file", "src/parse.c"],
        cwd: root,
      },
    ]);
  },

  async "the function at the cursor comes from the editor's symbols"(root) {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program });
    await open(root, "src/codec.js", "return data");
    await vscode.commands.executeCommand("bhf.fuzzFunction");
    await message(/finished fuzzing Codec#decode/);
    assert.deepEqual(bhf.calls()[0].args.slice(4), [
      "--target-file", "src/codec.js", "--target", "Codec#decode", "--target", "Codec.decode",
    ]);
    await open(root, "src/codec.js", "data.length");
    await vscode.commands.executeCommand("bhf.fuzzFunction");
    await message(/finished fuzzing scan/);
  },

  async "the word at the cursor is the function without a language extension"(root) {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program });
    await open(root, "src/parse.c", "parse");
    await vscode.commands.executeCommand("bhf.fuzzFunction");
    await message(/finished fuzzing parse/);
    assert.deepEqual(bhf.calls()[0].args.slice(-2), ["--target", "parse"]);
  },

  async "changed files are saved before the run reads them"(root) {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program });
    const editor = await open(root, "src/parse.c", "int");
    await editor.edit((change) => change.insert(new vscode.Position(0, 0), "/* changed */\n"));
    assert.ok(editor.document.isDirty);
    await vscode.commands.executeCommand("bhf.fuzzFile");
    await message(/finished fuzzing src\/parse\.c/);
    assert.ok(!editor.document.isDirty);
  },

  async "a run takes the stop key in its terminal, and a second one waits"(root) {
    const bhf = new FakeBhf({ findings: ["F-0000-aa", "F-0001-bb"] });
    await configure({ cliPath: bhf.program });
    const file = vscode.Uri.file(path.join(root, "src/parse.c"));
    await vscode.commands.executeCommand("bhf.fuzzFile", file);
    await until("the run", () => bhf.isWaiting());
    await vscode.commands.executeCommand("bhf.fuzzFile", file);
    await message(/already fuzzing src\/parse\.c/);
    await vscode.commands.executeCommand("bhf.stopFuzzing");
    await message(/was stopped while fuzzing src\/parse\.c: 1 new finding, 2 in all/);
    assert.deepEqual(bhf.calls().map(({ args }) => args[0]), ["auto"]);
  },

  async "two commands in quick succession start one run"(root) {
    const bhf = new FakeBhf({});
    await configure({ cliPath: bhf.program });
    const file = vscode.Uri.file(path.join(root, "src/parse.c"));
    await Promise.all([1, 2].map(() => vscode.commands.executeCommand("bhf.fuzzFile", file)));
    await until("the run", () => bhf.isWaiting());
    await new Promise((resolve) => setTimeout(resolve, 1000));
    assert.equal(bhf.calls().length, 1);
    await vscode.commands.executeCommand("bhf.stopFuzzing");
    await message(/was stopped while fuzzing/);
  },

  async "a run that the editor starts again is followed too"(root) {
    const bhf = new FakeBhf({ exit: 0 });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand(
      "bhf.fuzzFile",
      vscode.Uri.file(path.join(root, "src/parse.c")),
    );
    await message(/finished fuzzing src\/parse\.c/);
    await vscode.commands.executeCommand("workbench.action.tasks.reRunTask");
    await message(/finished fuzzing src\/parse\.c/);
    const [first, second] = bhf.calls();
    assert.deepEqual(second, first);
  },

  async "Ctrl-C ends a run that does not take the stop key"(root) {
    const bhf = new FakeBhf({ ignoresQuit: true });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand(
      "bhf.fuzzFile",
      vscode.Uri.file(path.join(root, "src/parse.c")),
    );
    await until("the run", () => bhf.isWaiting());
    answer = "Stop Now";
    await vscode.commands.executeCommand("bhf.stopFuzzing");
    await message(/was stopped while fuzzing/);
    answer = undefined;
    assert.deepEqual(bhf.calls().map(({ args }) => args[0]), ["auto", "report"]);
  },

  async "a run whose terminal is closed is reported on too"(root) {
    const bhf = new FakeBhf({});
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand(
      "bhf.fuzzFile",
      vscode.Uri.file(path.join(root, "src/parse.c")),
    );
    await until("the run", () => bhf.isWaiting());
    vscode.window.terminals.find(({ name }) => /Fuzz src\/parse\.c/.test(name))?.dispose();
    await message(/was stopped while fuzzing/);
    assert.deepEqual(bhf.calls().map(({ args }) => args[0]), ["auto", "report"]);
  },

  async "a refused run is told from its exit code"(root) {
    const bhf = new FakeBhf({ exit: 2, report: false });
    await configure({ cliPath: bhf.program });
    await vscode.commands.executeCommand(
      "bhf.fuzzFile",
      vscode.Uri.file(path.join(root, "src/parse.c")),
    );
    await message(/did not start/);
  },
};

export async function run(): Promise<void> {
  recordMessages();
  const root = vscode.workspace.workspaceFolders?.[0].uri.fsPath;
  assert.ok(root);
  await configure({ daemonPath: fakeDaemon() });
  const failed: string[] = [];
  for (const [name, test] of Object.entries(tests)) {
    try {
      await test(root);
      console.log(`ok - ${name}`);
    } catch (error) {
      failed.push(name);
      console.error(`not ok - ${name}`, error);
    }
  }
  assert.deepEqual(failed, [], `${vscode.version}: failed in the editor`);
  console.log(`${Object.keys(tests).length} tests passed in VS Code ${vscode.version}`);
}
