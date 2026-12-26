// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { rmSync } from "node:fs";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";

import { editor } from "./fakeVscode";
import { FakeDaemon, project } from "./fakeBhf";
import * as vscode from "vscode";
import { FindingsView } from "../findingsView";

let view: FindingsView;

beforeEach(() => {
  editor.reset();
  editor.settings = { daemonPath: new FakeDaemon().program };
  view = new FindingsView();
});

afterEach(() => view.dispose());

/** A project whose work directory holds one finding, at a line of a file. */
function projectWithFinding(id: string, file: string, line: number): string {
  const finding = { id, exception: { handler: { file, line, col: 1 } } };
  return project({ [`bhf_work/results/findings/${id}/finding.json`]: JSON.stringify(finding) });
}

function lensesIn(file: string): vscode.CodeLens[] {
  return view.provideCodeLenses({ uri: vscode.Uri.file(file) } as vscode.TextDocument);
}

test("the findings of every open folder are shown", async () => {
  const one = projectWithFinding("F-0000-aa", "src/one.c", 3);
  const two = projectWithFinding("F-0000-bb", "src/two.c", 8);
  editor.open(one, project(), two);
  await view.refresh();

  assert.deepEqual([...editor.diagnostics.keys()].sort(), [
    path.join(one, "src/one.c"),
    path.join(two, "src/two.c"),
  ].sort());
  const [problem] = editor.diagnostics.get(path.join(two, "src/two.c")) ?? [];
  assert.equal(problem.code, "F-0000-bb");
  assert.equal(problem.range.start.line, 7);
  assert.deepEqual(editor.unread, []);
});

test("an action above a finding names the folder that the finding is in", async () => {
  const [one, two] = [1, 2].map((line) => projectWithFinding("F-0000-aa", "src/same.c", line));
  editor.open(one, two);
  await view.refresh();

  const [replay] = lensesIn(path.join(two, "src/same.c"));
  assert.equal(replay.command?.command, "bhf.replayFinding");
  const [id, folder] = replay.command?.arguments ?? [];
  assert.equal(view.find(id, folder)?.folder, editor.folders[1]);
});

test("the findings of a closed folder or a deleted directory go away", async () => {
  const [one, two] = [
    projectWithFinding("F-0000-aa", "a.c", 1),
    projectWithFinding("F-0000-bb", "b.c", 1),
  ];
  editor.open(one, two);
  await view.refresh();
  assert.equal(editor.diagnostics.size, 2);

  editor.open(one);
  await view.refresh();
  assert.deepEqual([...editor.diagnostics.keys()], [path.join(one, "a.c")]);

  rmSync(path.join(one, "bhf_work"), { recursive: true });
  await view.refreshFolder(editor.folders[0] as unknown as vscode.WorkspaceFolder);
  assert.equal(editor.diagnostics.size, 0);
  assert.equal(view.find("F-0000-aa"), undefined);
});

test("a folder without findings starts no daemon", async () => {
  editor.settings = { daemonPath: "/nonexistent/bhf-daemon" };
  editor.open(project());
  await view.refresh();
  assert.deepEqual(editor.unread, []);
  assert.ok(!view.hasFindingsDirectory());
});
