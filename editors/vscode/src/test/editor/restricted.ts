// SPDX-License-Identifier: Apache-2.0

/** Checks the extension in a folder that is not trusted and that names programs to run. */

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

import * as vscode from "vscode";

import { message, runTests, until } from "./harness";

const root = vscode.workspace.workspaceFolders?.[0].uri.fsPath ?? "";
const planted: Record<string, string> = JSON.parse(
  readFileSync(path.join(root, ".vscode/settings.json"), "utf8"),
);

async function runExtension(): Promise<vscode.Extension<unknown>> {
  const extension = vscode.extensions.getExtension("tarmo-technologies.bhf-vscode");
  assert.ok(extension);
  await extension.activate();
  return extension;
}

const tests: Record<string, () => Promise<void>> = {
  async "the folder is not trusted and the extension runs"() {
    assert.equal(vscode.workspace.isTrusted, false);
    assert.ok((await runExtension()).isActive);
  },

  async "programs, arguments and directories in the folder's settings are not used"() {
    const config = vscode.workspace.getConfiguration("bhf", vscode.Uri.file(root));
    assert.equal(config.get("cliPath"), "bhf");
    assert.equal(config.get("daemonPath"), "bhf-daemon");
    assert.equal(config.get("workDir"), "bhf_work");
    assert.deepEqual(config.get("extraArgs"), []);
    assert.equal(config.get("perTargetTime"), 5);
  },

  async "the findings that are saved in the folder are shown"() {
    const file = vscode.Uri.file(path.join(root, "a.c"));
    await until("the problem", () => vscode.languages.getDiagnostics(file).length === 1);
    assert.equal(vscode.languages.getDiagnostics(file)[0].code, "F-0000-aa");
  },

  async "no command runs a program"() {
    const { packageJSON } = await runExtension();
    await vscode.window.showTextDocument(vscode.Uri.file(path.join(root, "a.c")));
    for (const { command, enablement } of packageJSON.contributes.commands) {
      await vscode.commands.executeCommand(command, "F-0000-aa");
      if (enablement) {
        await message(/Trust the workspace/);
      }
    }
    assert.equal(vscode.tasks.taskExecutions.length, 0);
    assert.ok(!existsSync(path.join(path.dirname(planted["bhf.cliPath"]), "calls")));
    assert.ok(!existsSync(path.join(path.dirname(planted["bhf.daemonPath"]), "started")));
  },
};

export async function run(): Promise<void> {
  await runTests(tests);
}
