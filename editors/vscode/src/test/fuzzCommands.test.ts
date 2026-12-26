// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import path from "node:path";
import test, { beforeEach } from "node:test";

import { editor } from "./fakeVscode";
import { FakeBhf, project, type Scenario } from "./fakeBhf";
import * as vscode from "vscode";
import type { FuzzSelection } from "../fuzz";
import { fuzzFile, fuzzFunction, fuzzWorkspace } from "../fuzzCommands";

const started: { folder: vscode.WorkspaceFolder; selection: FuzzSelection }[] = [];
const runs = {
  async start(folder: vscode.WorkspaceFolder, selection: FuzzSelection): Promise<void> {
    started.push({ folder, selection });
  },
};

const NAMESPACE = 2;
const FUNCTION = 11;

/** What the stand-in for bhf lists in the files of a test. */
let listed: Scenario["functions"];

beforeEach(() => {
  editor.reset();
  started.length = 0;
  listed = {};
});

/** The run that "Fuzz Function at Cursor" starts at the first `at` in the text of a file. */
async function functionRun(file: string, text: string, at: string): Promise<FuzzSelection> {
  const root = project({ [file]: text });
  editor.settings = { cliPath: new FakeBhf({ functions: listed }).program };
  editor.open(root);
  editor.edit(path.join(root, file), text, at);
  await fuzzFunction(runs);
  return started[0]?.selection;
}

/** A symbol over the lines `first..last`, whose name is in the line `named`. */
function symbol(
  name: string,
  kind: number,
  [first, named, last]: [number, number, number],
  children: unknown[] = [],
) {
  const lines = (start: number, end: number) => ({
    start: { line: start, character: 0 },
    end: { line: end, character: 80 },
  });
  return { name, kind, range: lines(first, last), selectionRange: lines(named, named), children };
}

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

test("without a folder on this system the message says to open one", async () => {
  editor.open("/remote");
  editor.folders[0].uri = vscode.Uri.parse("vscode-vfs://remote") as never;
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
  editor.symbols = [symbol("parse(int)", FUNCTION, [0, 0, 2])];
  const run = await functionRun("a.c", "int parse(int n) {\n  return n;\n}\n", "return");
  assert.deepEqual(editor.executedCommands[0].slice(0, 1), ["vscode.executeDocumentSymbolProvider"]);
  assert.deepEqual(run, { what: "parse", files: ["a.c"], targets: ["parse"] });
});

test("without a language extension the function is the word at the cursor", async () => {
  const run = await functionRun("a.cpp", "int Codec::decode(int n) {\n}\n", "decode");
  assert.deepEqual(run.targets, ["Codec::decode"]);
});

test("a language extension that does not answer in five seconds is not waited for", async (t) => {
  editor.symbols = new Promise(() => undefined);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let isOver = false;
  const run = functionRun("a.c", "int parse(int n) {\n}\n", "parse").finally(() => {
    isOver = true;
  });
  const settle = () => new Promise((resolve) => setImmediate(resolve));
  await settle();
  t.mock.timers.tick(4999);
  await settle();
  assert.ok(!isOver);
  t.mock.timers.tick(1);
  assert.deepEqual((await run).targets, ["parse"]);
});

test("the namespace of a PHP function comes from the text before it", async () => {
  const text = "<?php\nnamespace Acme;\nfunction parse($data) {}\nnamespace Other;\n";
  const run = await functionRun("a.php", text, "parse");
  assert.deepEqual(run.targets, ["Acme\\parse"]);
});

test("the default export of a module is fuzzed under the name that bhf has for it", async () => {
  editor.symbols = [symbol("parse", FUNCTION, [2, 2, 4])];
  listed = { "lib/parse.js": [{ name: "helper", line: 1 }, { name: "default", line: 3 }] };
  const text =
    "export function helper(n) { return n; }\n\nexport default function parse(data) {\n  return data[0];\n}\n";
  assert.deepEqual(await functionRun("lib/parse.js", text, "return data"), {
    what: "parse",
    files: ["lib/parse.js"],
    targets: ["default"],
  });
});

test("of the functions of one name only the one at the cursor is fuzzed", async () => {
  const text =
    "namespace net {\nint decode(int n) { return n; }\n}\nint decode(int n) { return n + 1; }\n";
  editor.symbols = [
    symbol("net", NAMESPACE, [0, 0, 2], [symbol("decode(int)", FUNCTION, [1, 1, 1])]),
    symbol("decode(int)", FUNCTION, [3, 3, 3]),
  ];
  listed = { "wire.cpp": [{ name: "decode", line: 4 }, { name: "net::decode", line: 2 }] };
  const first = await functionRun("wire.cpp", text, "return n;");
  assert.deepEqual(first, { what: "net::decode", files: ["wire.cpp"], targets: ["net::decode"] });
  started.length = 0;
  const second = await functionRun("wire.cpp", text, "return n + 1");
  assert.deepEqual(second, { what: "decode", files: ["wire.cpp"], targets: ["::decode"] });
});

test("a header is named for the functions that have their body in it", async () => {
  const text = "namespace net {\nint size(int n);\ninline int scan(int n) { return n; }\n}\n";
  editor.symbols = [
    symbol("net", NAMESPACE, [0, 0, 3], [
      symbol("size(int)", FUNCTION, [1, 1, 1]),
      symbol("scan(int)", FUNCTION, [2, 2, 2]),
    ]),
  ];
  listed = { "wire.hpp": [{ name: "net::scan", line: 3 }] };
  const defined = await functionRun("wire.hpp", text, "return");
  assert.deepEqual(defined, { what: "net::scan", files: ["wire.hpp"], targets: ["net::scan"] });
  started.length = 0;
  const declared = await functionRun("wire.hpp", text, "size");
  assert.deepEqual(declared, { what: "net::size", files: [], targets: ["net::size"] });
});

test("the file is saved before bhf looks for the function in it", async () => {
  const root = project();
  listed = { "parse.js": [{ name: "default", line: 1 }] };
  editor.settings = { cliPath: new FakeBhf({ functions: listed }).program };
  editor.open(root);
  editor.symbols = [symbol("parse", FUNCTION, [0, 0, 0])];
  const file = path.join(root, "parse.js");
  editor.edit(file, "export default function parse(data) {}\n", "data", { isDirty: true });
  await fuzzFunction(runs);
  assert.deepEqual(started[0].selection.targets, ["default"]);
});

test("nothing is fuzzed when the user does not let the file be saved", async () => {
  const root = project();
  editor.settings = { cliPath: new FakeBhf({}).program };
  editor.open(root);
  const file = path.join(root, "parse.js");
  editor.edit(file, "function parse(data) {}\n", "parse", { isDirty: true, refusesToSave: true });
  await fuzzFunction(runs);
  assert.deepEqual(started, []);
});

test("without bhf there is one message on it and no run", async () => {
  editor.settings = { cliPath: "./no-bhf" };
  const root = project({ "a.c": "" });
  editor.open(root);
  editor.edit(path.join(root, "a.c"), "int parse(int n) {\n", "parse");
  await fuzzFunction(runs);
  assert.match((await editor.message()).text, /which is not a program/);
  assert.deepEqual([started, editor.unread], [[], []]);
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
