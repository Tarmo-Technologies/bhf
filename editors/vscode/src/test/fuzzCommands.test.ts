// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import path from "node:path";
import test, { beforeEach } from "node:test";

import { editor } from "./fakeVscode";
import { project } from "./fakeBhf";
import * as vscode from "vscode";
import type { FuzzSelection } from "../fuzz";
import { fuzzFile, fuzzFunction, fuzzWorkspace } from "../fuzzCommands";

const started: { folder: vscode.WorkspaceFolder; selection: FuzzSelection }[] = [];
const runs = {
  async start(folder: vscode.WorkspaceFolder, selection: FuzzSelection): Promise<void> {
    started.push({ folder, selection });
  },
};

const FUNCTION = 11;

beforeEach(() => {
  editor.reset();
  started.length = 0;
});

function uri(...parts: string[]): vscode.Uri {
  return vscode.Uri.file(path.join(...parts));
}

test("the only folder of a workspace is fuzzed without a question", async () => {
  const root = project();
  editor.open(root);
  await fuzzWorkspace(runs);
  assert.deepEqual(started, [
    {
      folder: editor.folders[0],
      selection: { what: path.basename(root), files: [], targets: [] },
    },
  ]);
});

test("a workspace of several folders asks which one", async () => {
  editor.open(project(), project());
  await fuzzWorkspace(runs);
  assert.deepEqual(started, []);
  editor.pickedFolder = editor.folders[1];
  await fuzzWorkspace(runs);
  assert.deepEqual(started.map(({ folder }) => folder), [editor.folders[1]]);
});

test("without a folder the message says to open one", async () => {
  await fuzzWorkspace(runs);
  const message = await editor.message();
  assert.match(message.text, /Open the folder/);
  assert.deepEqual(started, []);
});

test("a file is named relative to its folder", async () => {
  const [one, two] = [project(), project({ "src/parse.c": "" })];
  editor.open(one, two);
  await fuzzFile(runs, uri(two, "src", "parse.c"));
  assert.deepEqual(started, [
    {
      folder: editor.folders[1],
      selection: { what: "src/parse.c", files: ["src/parse.c"], targets: [] },
    },
  ]);
});

test("the open file is fuzzed when the command comes from the palette", async () => {
  const root = project();
  editor.open(root);
  editor.edit(path.join(root, "parse.py"), "def parse(data):\n", "parse");
  await fuzzFile(runs);
  assert.deepEqual(started[0].selection.files, ["parse.py"]);
});

test("the files selected in the explorer are fuzzed in one run", async () => {
  const root = project({ "wire.adb": "", "wire.ads": "" });
  editor.open(root);
  const selected = ["wire.adb", "wire.ads", "README.md", "main.rs"].map((name) => uri(root, name));
  await fuzzFile(runs, selected[0], selected);
  assert.deepEqual(started[0].selection, {
    what: "3 files",
    files: ["wire.adb", "wire.ads", "main.rs"],
    targets: [],
  });
});

test("a file that bhf does not read, or that is in no folder, is refused with a reason", async () => {
  const root = project();
  editor.open(root);
  await fuzzFile(runs, uri(root, "README.md"));
  assert.match((await editor.message()).text, /README\.md.*not a source file/);
  await fuzzFile(runs, uri(project(), "parse.c"));
  assert.match((await editor.message()).text, /parse\.c is not in an open folder/);
  await fuzzFile(runs);
  assert.match((await editor.message()).text, /Open a source file/);
  assert.deepEqual(started, []);
});

test("files of two folders do not fit in one run", async () => {
  const [one, two] = [project(), project()];
  editor.open(one, two);
  await fuzzFile(runs, uri(one, "a.c"), [uri(one, "a.c"), uri(two, "b.c")]);
  assert.match((await editor.message()).text, /one folder/);
  assert.deepEqual(started, []);
});

test("the function comes from the symbols of the language extension", async () => {
  const root = project();
  editor.open(root);
  editor.edit(path.join(root, "a.c"), "int parse(int n) {\n  return n;\n}\n", "return");
  const range = { start: { line: 0, character: 0 }, end: { line: 2, character: 1 } };
  editor.symbols = [{ name: "parse(int)", kind: FUNCTION, range, children: [] }];
  await fuzzFunction(runs);
  assert.deepEqual(editor.executedCommands[0].slice(0, 1), ["vscode.executeDocumentSymbolProvider"]);
  assert.deepEqual(started[0].selection, { what: "parse", files: ["a.c"], targets: ["parse"] });
});

test("without a language extension the function is the word at the cursor", async () => {
  const root = project();
  editor.open(root);
  editor.edit(path.join(root, "a.cpp"), "int Codec::decode(int n) {\n}\n", "decode");
  await fuzzFunction(runs);
  assert.deepEqual(started[0].selection.targets, ["Codec::decode"]);
});

test("the namespace of a PHP function comes from the text before it", async () => {
  const root = project();
  editor.open(root);
  const text = "<?php\nnamespace Acme;\nfunction parse($data) {}\nnamespace Other;\n";
  editor.edit(path.join(root, "a.php"), text, "parse");
  await fuzzFunction(runs);
  assert.deepEqual(started[0].selection.targets, ["Acme\\parse"]);
});

test("a cursor on no function gets a message instead of a run", async () => {
  const root = project();
  editor.open(root);
  editor.edit(path.join(root, "a.c"), "int x;\n\n(\n", "(");
  await fuzzFunction(runs);
  assert.match((await editor.message()).text, /cursor/);
  editor.activeTextEditor = undefined;
  await fuzzFunction(runs);
  assert.match((await editor.message()).text, /Open a source file/);
  assert.deepEqual(started, []);
});
