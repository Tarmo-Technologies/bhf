// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";

import { editor, until } from "./fakeVscode";
import { FakeBhf, project } from "./fakeBhf";
import * as vscode from "vscode";
import { activate } from "../extension";

const FINDING = { id: "F-0000-aa", target: { source_path: "a.c", line: 1 } };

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
  editor.settings = { daemonPath: "none" };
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

test("replay without bhf says what to do", async () => {
  editor.settings.cliPath = "bhf-that-is-not-installed";
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  const { actions } = await editor.message();
  assert.deepEqual(actions, ["Installation Guide", "Open Settings"]);
  assert.deepEqual(editor.started, []);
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
  assert.deepEqual(hidden, ["bhf.replayFinding", "bhf.minimizeFinding", "bhf.openReproducer"]);
});
