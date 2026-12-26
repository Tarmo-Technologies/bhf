// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { chmodSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";

import { editor } from "./fakeVscode";
import { FakeDaemon, project } from "./fakeBhf";
import * as vscode from "vscode";
import type { BhfFinding } from "../findings";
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
  return projectWith({ [file]: "" }, { id, exception: { handler: { file, line, col: 1 } } });
}

/** A project with the files, whose work directory holds the findings. */
function projectWith(files: Record<string, string>, ...findings: BhfFinding[]): string {
  const records = findings.map((finding) => [
    `bhf_work/results/findings/${finding.id}/finding.json`,
    JSON.stringify(finding),
  ]);
  return project({ ...files, ...Object.fromEntries(records) });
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

test("there is no action above a finding in a workspace that is not trusted", async () => {
  editor.isTrusted = false;
  const root = projectWithFinding("F-0000-aa", "a.c", 1);
  editor.open(root);
  await view.refresh();
  assert.equal(shown().length, 1);
  assert.deepEqual(lensesIn(path.join(root, "a.c")), []);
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

test("a folder without findings needs no daemon", async () => {
  editor.settings = { daemonPath: "/nonexistent/bhf-daemon" };
  editor.open(project());
  await view.refresh();
  assert.deepEqual(editor.unread, []);
  assert.ok(!view.hasFindingsDirectory());
});

/** The findings that a user sees, as `file:line ID severity`. */
function shown(): string[] {
  return [...editor.diagnostics].flatMap(([file, problems]) =>
    problems.map(({ code, range, severity }) => `${file}:${range.start.line + 1} ${code} ${severity}`),
  );
}

test("without a daemon the same findings are read from their files", async () => {
  const root = projectWithFinding("F-0000-aa", "src/one.c", 3);
  editor.open(root);
  await view.refresh();
  const withDaemon = shown();
  assert.deepEqual(withDaemon, [`${path.join(root, "src/one.c")}:3 F-0000-aa 1`]);

  view.stopDaemons();
  editor.settings = { daemonPath: "bhf-daemon-that-is-not-installed" };
  await view.refresh();
  assert.deepEqual(shown(), withDaemon);
  assert.equal(lensesIn(path.join(root, "src/one.c")).length, 3);
  assert.deepEqual(editor.unread, []);
});

test("a wrong path of the daemon is told, and the findings are shown all the same", async () => {
  editor.settings = { daemonPath: "/nonexistent/bhf-daemon" };
  editor.open(projectWithFinding("F-0000-aa", "a.c", 1));
  await view.refresh();
  assert.equal(shown().length, 1);
  const { text, actions } = await editor.message();
  assert.match(text, /bhf\.daemonPath is set to "\/nonexistent\/bhf-daemon"/);
  assert.deepEqual(actions, ["Open Settings"]);
});

test("a daemon that fails is told, and the findings are shown all the same", async () => {
  const program = path.join(project(), "bhf-daemon");
  writeFileSync(program, "#!/bin/sh\nexit 7\n");
  chmodSync(program, 0o755);
  editor.settings = { daemonPath: program };
  editor.open(projectWithFinding("F-0000-aa", "a.c", 1));
  await view.refresh();
  assert.equal(shown().length, 1);
  assert.match((await editor.message()).text, /bhf-daemon.*(code=7|EPIPE)/);
});

test("a daemon that does not answer is given up after 30 seconds", { timeout: 10_000 }, async (t) => {
  const program = path.join(project(), "bhf-daemon");
  writeFileSync(program, "#!/bin/sh\nexec sleep 60\n");
  chmodSync(program, 0o755);
  editor.settings = { daemonPath: program };
  editor.open(projectWithFinding("F-0000-aa", "a.c", 1));

  t.mock.timers.enable({ apis: ["setTimeout"] });
  const refreshed = view.refresh();
  t.mock.timers.tick(29_999);
  await Promise.resolve();
  assert.deepEqual(editor.unread, []);
  t.mock.timers.tick(1);
  await refreshed;
  t.mock.timers.reset();

  assert.equal(shown().length, 1);
  assert.match((await editor.message()).text, /bhf-daemon.*did not answer in 30 seconds/);
});

test("of two loads at the same time the later one counts, whichever ends first", async () => {
  const root = projectWithFinding("F-0000-aa", "a.c", 1);
  const other = path.join(root, "other/results/findings/F-MEM-0000");
  mkdirSync(other, { recursive: true });
  writeFileSync(path.join(other, "finding.json"), "{}");
  editor.open(root);
  const slow = new FakeDaemon({ answersAfter: 300 }).program;
  for (const [first, second] of [[slow, "none"], ["none", slow]]) {
    editor.settings = { daemonPath: first };
    const overtaken = view.refreshFolder(editor.folders[0] as unknown as vscode.WorkspaceFolder);
    editor.settings = { daemonPath: second, workDir: "other" };
    const latest = view.refresh();
    assert.equal(await overtaken, 1);
    await latest;
    assert.deepEqual(shown(), []);
    view.dispose();
    view = new FindingsView();
  }
});

test("a finding without a place is shown at the function that its harness fuzzes", async () => {
  const table = { harness_id: "H-C0007-5B40C859", name: "make_table", line: 7 };
  const files = { "src/table.c": "", "notes.txt": "" };
  const root = projectWith(
    files,
    { id: "F-DIFF-0000", harness_id: "H-C0007-5B40C859", target: { source_path: "H-C0007", line: 0 } },
    { id: "F-JSINK-0000", harness_id: "H-J0002-00000000" },
    { id: "F-MEM-0000", harness_id: "H-C0007-5B40C859" },
    { id: "F-MEM-0001", harness_id: "../harnesses/H-C0007-5B40C859" },
    { id: "F-MEM-0002", harness_id: "H-LIST" },
    { id: "F-MEM-0003", harness_id: 5 } as unknown as BhfFinding,
  );
  const harnesses = path.join(root, "bhf_work/harnesses");
  for (const [id, record] of Object.entries({
    "H-C0007-5B40C859": { ...table, source_path: path.join(root, "src/table.c") },
    "H-LIST": [],
  })) {
    mkdirSync(path.join(harnesses, id), { recursive: true });
    writeFileSync(path.join(harnesses, id, "result.json"), JSON.stringify(record));
  }
  editor.open(root);
  const line = `${path.join(root, "src/table.c")}:7`;
  for (const daemonPath of [new FakeDaemon().program, "none"]) {
    editor.settings = { daemonPath };
    const withoutPlace = await view.refreshFolder(
      editor.folders[0] as unknown as vscode.WorkspaceFolder,
    );
    assert.equal(withoutPlace, 4);
    assert.deepEqual(shown(), [`${line} F-DIFF-0000 1`, `${line} F-MEM-0000 1`]);
  }
});

test("a directory is not the source of a finding", async () => {
  const root = projectWith({ "a.c": "", "src/b.c": "" }, {
    id: "F-0000-aa",
    exception: { handler: { file: "src", line: 1 } },
    target: { source_path: "a.c", line: 4 },
  });
  editor.open(root);
  await view.refresh();
  assert.deepEqual(shown(), [`${path.join(root, "a.c")}:4 F-0000-aa 1`]);
});

test("a folder opened through a symbolic link shows findings in the files that it opens", async () => {
  const link = path.join(project(), "link");
  const real = project({ "a.c": "" });
  const finding = { id: "F-0000-aa", target: { source_path: path.join(real, "a.c"), line: 4 } };
  symlinkSync(
    project({ "bhf_work/results/findings/F-0000-aa/finding.json": JSON.stringify(finding) }),
    path.join(real, "out"),
  );
  symlinkSync(real, link);
  editor.settings = { workDir: "out/bhf_work", daemonPath: "none" };
  editor.open(link);
  await view.refresh();
  assert.deepEqual(shown(), [`${path.join(link, "a.c")}:4 F-0000-aa 1`]);
});
