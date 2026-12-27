// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";

import { editor, until } from "./fakeVscode";
import { FakeBhf, FakeDaemon, project } from "./fakeBhf";
import * as vscode from "vscode";
import { activate } from "../extension";

const FINDING = {
  id: "F-0000-aa",
  harness_id: "H-C0001-5B40C859",
  target: { source_path: "a.c", line: 1 },
};

let context: vscode.ExtensionContext;
let root: string;

/** Opens a project with a saved finding. */
beforeEach(async () => {
  editor.reset();
  root = project({
    "a.c": "",
    "bhf_work/results/findings/F-0000-aa/finding.json": JSON.stringify(FINDING),
  });
  editor.open(root);
  editor.settings = { daemonPath: new FakeDaemon().program };
  context = { subscriptions: [] } as unknown as vscode.ExtensionContext;
  activate(context);
  await until(() => editor.diagnostics.size === 1);
});

afterEach(() => context.subscriptions.forEach((subscription) => subscription.dispose()));

test("a finding is replayed and minimized by its directory", async () => {
  const bhf = new FakeBhf({ exit: 0, report: false });
  editor.settings.cliPath = bhf.program;
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  await editor.commands.get("bhf.minimizeFinding")?.("F-0000-aa");
  await until(() => bhf.calls().length === 2);
  const directory = path.join(root, "bhf_work/results/findings/F-0000-aa");
  assert.deepEqual(bhf.calls().map(({ args }) => args).sort(), [
    ["minimize", "--finding", directory, "--strategy", "bytes"],
    ["replay", "--finding", directory],
  ]);
});

/**
 * Puts a harness for a function in `a.c` in the work directory: the record of
 * its run, and other files. Without an ID it is the harness of the finding.
 */
function addHarness(name: string, files: string[] = [], id = FINDING.harness_id): string {
  const directory = path.join(root, "bhf_work/harnesses", id);
  mkdirSync(directory, { recursive: true });
  const record = { name, source_path: path.join(root, "a.c"), line: 1 };
  writeFileSync(path.join(directory, "result.json"), JSON.stringify(record));
  files.forEach((file) => writeFileSync(path.join(directory, file), ""));
  return directory;
}

test("a finding whose program a later run removed leads to a new run on its function", async () => {
  const bhf = new FakeBhf({ exit: 0 });
  editor.settings.cliPath = bhf.program;
  addHarness("net::parse");
  for (const [command, action] of [["replay", "Replay"], ["minimize", "Minimize"]]) {
    await editor.commands.get(`bhf.${command}Finding`)?.("F-0000-aa");
    const { text, actions } = await editor.message();
    assert.match(text, new RegExp(`removed.* program of F-0000-aa.*Fuzz net::parse again.*${action}`));
    assert.deepEqual(actions, ["Fuzz Again"]);
  }
  assert.deepEqual(editor.started, []);

  editor.answer = () => "Fuzz Again";
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  await until(() => bhf.calls().length === 1);
  assert.deepEqual(bhf.calls()[0].args, [
    "auto", ".", "--work-dir", "bhf_work", "--target-file", "a.c", "--target", "::net::parse",
  ]);
  assert.match((await editor.message()).text, /removed/);
  assert.match((await editor.message()).text, /finished fuzzing net::parse:/);
});

test("a finding is replayed with the program of its run, or with the one in the settings", async () => {
  const bhf = new FakeBhf({ exit: 0, report: false });
  editor.settings.cliPath = bhf.program;
  addHarness("parse", ["main_afl"]);
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  await until(() => bhf.calls().length === 1);
  const directory = path.join(root, "bhf_work/results/findings/F-0000-aa");
  assert.deepEqual(bhf.calls()[0].args, ["replay", "--finding", directory]);

  addHarness("parse");
  rmSync(path.join(root, "bhf_work/harnesses", FINDING.harness_id, "main_afl"));
  editor.settings.harnessPath = "build/fuzz_parse";
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  await until(() => bhf.calls().length === 2);
  assert.deepEqual(bhf.calls()[1].args.slice(-2), ["--harness", "build/fuzz_parse"]);
  assert.deepEqual(editor.unread, []);
});

test("a function that has moved in its file is replayed with its new program", async () => {
  const bhf = new FakeBhf({ exit: 0, report: false });
  editor.settings.cliPath = bhf.program;
  addHarness("parse");
  addHarness("scan", ["main"], "H-C0009-00000001");
  const moved = addHarness("parse", ["main.c", "main_afl", "main"], "H-C0003-7F3A11C2");
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  await until(() => bhf.calls().length === 1);
  const directory = path.join(root, "bhf_work/results/findings/F-0000-aa");
  assert.deepEqual(bhf.calls()[0].args, [
    "replay", "--finding", directory, "--harness", path.join(moved, "main"),
  ]);
  assert.deepEqual(editor.unread, []);

  // With two functions of the name it is not known which one it was.
  addHarness("parse", ["main"], "H-C0005-9B0D4E21");
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  assert.match((await editor.message()).text, /removed/);
});

test("replay without bhf says what to do", async () => {
  editor.settings.cliPath = "bhf-that-is-not-installed";
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  const { actions } = await editor.message();
  assert.deepEqual(actions, ["Installation Guide", "Open Settings"]);
  assert.deepEqual(editor.started, []);
});

test("a finding is deleted with its files when the user confirms it", async () => {
  const directory = path.join(root, "bhf_work/results/findings/F-0000-aa");
  await editor.commands.get("bhf.deleteFinding")?.("F-0000-aa");
  const { text, actions, isModal } = await editor.message();
  assert.match(text, /Delete F-0000-aa/);
  assert.deepEqual([actions, isModal], [["Delete"], true]);
  assert.ok(existsSync(directory));
  assert.equal(editor.diagnostics.size, 1);

  editor.answer = () => "Delete";
  await editor.commands.get("bhf.deleteFinding")?.("F-0000-aa");
  assert.ok(!existsSync(directory));
  assert.ok(existsSync(path.dirname(directory)));
  assert.equal(editor.diagnostics.size, 0);
});

test("a finding whose ID leads out of the findings directory is not deleted", async () => {
  const file = path.join(root, "bhf_work/results/findings/F-0000-aa/finding.json");
  writeFileSync(file, JSON.stringify({ ...FINDING, id: "../../.." }));
  await editor.commands.get("bhf.refreshFindings")?.();
  editor.answer = () => "Delete";
  await editor.commands.get("bhf.deleteFinding")?.("../../..");
  assert.match((await editor.message()).text, /invalid ID/);
  assert.ok(existsSync(file));
});

test("an action on a finding that is gone says to refresh", async () => {
  await editor.commands.get("bhf.replayFinding")?.("F-0009-zz");
  assert.match((await editor.message()).text, /F-0009-zz is not loaded.*Refresh Findings/);
});

test("the actions on one finding are not offered without a finding", () => {
  const manifest = JSON.parse(
    readFileSync(path.join(__dirname, "..", "..", "package.json"), "utf8"),
  );
  const hidden = manifest.contributes.menus.commandPalette
    .filter(({ when }: { when: string }) => when === "false")
    .map(({ command }: { command: string }) => command);
  assert.deepEqual(hidden, [
    "bhf.replayFinding", "bhf.minimizeFinding", "bhf.openReproducer", "bhf.deleteFinding",
  ]);
});
