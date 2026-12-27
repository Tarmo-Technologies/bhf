// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";

import { editor, until } from "./fakeVscode";
import { FakeBhf, FakeDaemon, project } from "./fakeBhf";
import * as vscode from "vscode";
import { activate } from "../extension";
import { runToEnd, startDaemon, startTask } from "../processes";

const manifest = JSON.parse(
  readFileSync(path.join(__dirname, "..", "..", "package.json"), "utf8"),
);
const FINDING = { id: "F-0000-aa", exception: { handler: { file: "a.c", line: 1 } } };

let bhf: FakeBhf;
let daemon: FakeDaemon;
let context: vscode.ExtensionContext;

/** Opens a project with a saved finding, whose settings name the programs to run. */
beforeEach(() => {
  editor.reset();
  bhf = new FakeBhf({ exit: 0 });
  daemon = new FakeDaemon();
  editor.settings = { cliPath: bhf.program, daemonPath: daemon.program };
  const root = project({
    "a.c": "int parse(void);\n",
    "bhf_work/results/findings/F-0000-aa/finding.json": JSON.stringify(FINDING),
  });
  editor.open(root);
  editor.edit(path.join(root, "a.c"), "int parse(void);\n", "parse");
  context = { subscriptions: [] } as unknown as vscode.ExtensionContext;
});

afterEach(() => context.subscriptions.forEach((subscription) => subscription.dispose()));

test("no command runs anything in a workspace that is not trusted", async () => {
  editor.isTrusted = false;
  activate(context);
  const names = manifest.contributes.commands.map(({ command }: { command: string }) => command);
  assert.deepEqual([...editor.commands.keys()].sort(), [...names].sort());

  for (const name of names) {
    await editor.commands.get(name)?.("F-0000-aa");
  }
  assert.deepEqual(editor.started, []);
  assert.deepEqual(bhf.calls(), []);
  assert.ok(!daemon.wasStarted());
  const refusals = editor.unread.filter(({ text }) => /Trust the workspace/.test(text));
  assert.equal(refusals.length, names.length - ["refreshFindings", "stopFuzzing"].length);
});

test("nothing can start a program in a workspace that is not trusted", async () => {
  editor.isTrusted = false;
  const folder = editor.folders[0] as unknown as vscode.WorkspaceFolder;
  const command = { executable: bhf.program, args: ["auto"] };
  const definition = { type: "bhf" };
  await assert.rejects(runToEnd(command, folder), /not trusted/);
  await assert.rejects(
    startTask({ definition, folder, name: "Fuzz", command, presentation: {} }),
    /not trusted/,
  );
  assert.throws(() => startDaemon(daemon.program, folder.uri.fsPath), /not trusted/);
});

test("the refusal leads to the page where the workspace can be trusted", async () => {
  editor.isTrusted = false;
  editor.answer = () => "Manage Workspace Trust";
  activate(context);
  await editor.commands.get("bhf.fuzzWorkspace")?.();
  assert.deepEqual(editor.executedCommands, [["workbench.trust.manage"]]);
});

test("a folder whose name holds a variable is refused, as the editor would replace it", async () => {
  const { folders } = editor;
  editor.open(`${folders[0].uri.fsPath}/\${command:workbench.action.quit}`);
  activate(context);
  await editor.commands.get("bhf.fuzzWorkspace")?.();
  assert.match((await editor.message()).text, /could not start .*\$\{command:workbench/);
  assert.deepEqual(editor.started, []);
});

test("saved findings are shown without trust, and trust that is given later brings the rest", async () => {
  editor.isTrusted = false;
  activate(context);
  await editor.commands.get("bhf.refreshFindings")?.();
  assert.equal(editor.diagnostics.size, 1);
  assert.ok(!daemon.wasStarted());

  editor.trust();
  await until(() => daemon.wasStarted());
  await editor.commands.get("bhf.replayFinding")?.("F-0000-aa");
  await until(() => bhf.calls().length === 1);
  assert.equal(bhf.calls()[0].args[0], "replay");
});

test("the manifest turns off every command that runs something without trust", () => {
  for (const { command, enablement } of manifest.contributes.commands) {
    const isHarmless = ["bhf.refreshFindings", "bhf.stopFuzzing"].includes(command);
    assert.equal(enablement, isHarmless ? undefined : "isWorkspaceTrusted", command);
  }
});

test("an untrusted workspace cannot set programs, arguments or directories", () => {
  const { supported, restrictedConfigurations, description } =
    manifest.capabilities.untrustedWorkspaces;
  assert.equal(supported, "limited");
  assert.match(description, /runs nothing/);
  const settings: [string, any][] = Object.entries(
    manifest.contributes.configuration.properties,
  );
  const named = settings.map(([name]) => name).filter((name) => /(Path|Dir|Args)$/.test(name));
  assert.equal(named.length, 6);
  assert.deepEqual([...restrictedConfigurations].sort(), named.sort());
});

test("a path of a program belongs to the machine that it is on", () => {
  const settings: [string, any][] = Object.entries(
    manifest.contributes.configuration.properties,
  );
  for (const [name, { scope }] of settings) {
    assert.equal(scope, /Path$/.test(name) ? "machine-overridable" : "resource", name);
  }
});
