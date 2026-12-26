// SPDX-License-Identifier: Apache-2.0

/** What makes the extension load the findings again, and which daemon it asks then. */

import assert from "node:assert/strict";
import path from "node:path";
import test, { afterEach, beforeEach } from "node:test";

import { editor, until } from "./fakeVscode";
import { FakeDaemon, isRunning, project } from "./fakeBhf";
import * as vscode from "vscode";
import { activate } from "../extension";

let context: vscode.ExtensionContext;

beforeEach(() => {
  editor.reset();
  context = { subscriptions: [] } as unknown as vscode.ExtensionContext;
});

afterEach(() => context.subscriptions.forEach((subscription) => subscription.dispose()));

/** A project with a finding in `a.c` in each of the work directories. */
function projectWithFindings(findings: Record<string, string>): string {
  const files = Object.entries(findings).map(([workDir, id]) => [
    `${workDir}/results/findings/${id}/finding.json`,
    JSON.stringify({ id, target: { source_path: "a.c", line: 1 } }),
  ]);
  return project({ "a.c": "", ...Object.fromEntries(files) });
}

/** The IDs of the findings that the editor shows. */
function shown(): (string | undefined)[] {
  return [...editor.diagnostics.values()].flat().map(({ code }) => code);
}

test("a setting that changes ends the daemon, and the new one shows its findings", async () => {
  const [before, after] = [new FakeDaemon(), new FakeDaemon()];
  editor.settings = { daemonPath: before.program };
  editor.open(projectWithFindings({ bhf_work: "F-0000-aa", other: "F-0000-bb" }));
  activate(context);
  await until(() => shown().join() === "F-0000-aa");

  editor.configure({ daemonPath: after.program, workDir: "other" });
  await until(() => shown().join() === "F-0000-bb");
  await until(() => !isRunning(before.processes()[0]));
  assert.equal(after.processes().length, 1);
  assert.deepEqual(editor.unread, []);
});

test("a setting that changes while the daemon answers gives no warning and leaves no daemon", async () => {
  const [before, after] = [new FakeDaemon({ isSilent: true }), new FakeDaemon()];
  editor.settings = { daemonPath: before.program };
  editor.open(projectWithFindings({ bhf_work: "F-0000-aa", other: "F-0000-bb" }));
  activate(context);
  await until(() => before.wasStarted());

  editor.configure({ daemonPath: after.program, workDir: "other" });
  await until(() => shown().length > 0);
  await editor.commands.get("bhf.refreshFindings")?.();
  assert.deepEqual(shown(), ["F-0000-bb"]);
  assert.deepEqual(editor.unread, []);
  assert.equal(after.processes().length, 1);
  context.subscriptions.splice(0).forEach((subscription) => subscription.dispose());
  await until(() => ![...before.processes(), ...after.processes()].some(isRunning));
});

test("the settings of others do not make the extension load anything", async () => {
  const daemon = new FakeDaemon();
  editor.settings = { daemonPath: "none" };
  editor.open(projectWithFindings({ bhf_work: "F-0000-aa" }));
  activate(context);
  await until(() => shown().length === 1);

  editor.configure({ daemonPath: daemon.program }, "editor");
  await new Promise((resolve) => setTimeout(resolve, 200));
  assert.ok(!daemon.wasStarted());
});

test("the findings of a folder that is opened later are shown", async () => {
  editor.settings = { daemonPath: "none" };
  const [one, two] = ["F-0000-aa", "F-0000-bb"].map((id) => projectWithFindings({ bhf_work: id }));
  editor.open(one);
  activate(context);
  await until(() => shown().length === 1);

  editor.reopen(one, two);
  await until(() => shown().length === 2);
  assert.deepEqual([...editor.diagnostics.keys()].sort(), [one, two].map((root) => path.join(root, "a.c")).sort());
});

test("a daemon that has failed is started anew for the next question", async () => {
  const daemon = new FakeDaemon({ failsAtFirst: true });
  editor.settings = { daemonPath: daemon.program };
  editor.open(projectWithFindings({ bhf_work: "F-0000-aa" }));
  activate(context);
  assert.match((await editor.message()).text, /bhf-daemon failed/);

  await editor.commands.get("bhf.refreshFindings")?.();
  assert.equal(daemon.processes().length, 2);
  assert.deepEqual(editor.unread, []);
  assert.deepEqual(shown(), ["F-0000-aa"]);
});
