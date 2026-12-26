// SPDX-License-Identifier: Apache-2.0

/**
 * Starts the programs that the extension runs. Nothing else in the extension
 * starts one, so nothing runs in a workspace that is not trusted: a folder's
 * settings can name the program, and fuzzing runs the folder's code.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";

import * as vscode from "vscode";

import { literal, type ProcessCommand } from "./commands";
import { StdioJsonRpcClient } from "./jsonRpc";

export interface TaskRequest {
  definition: vscode.TaskDefinition;
  folder: vscode.WorkspaceFolder;
  name: string;
  command: ProcessCommand;
  presentation: vscode.TaskPresentationOptions;
}

/** Runs the command in the folder as a task, in a terminal and without a shell. */
export async function startTask(request: TaskRequest): Promise<void> {
  assertTrusted();
  const { executable, args } = request.command;
  const task = new vscode.Task(
    request.definition,
    request.folder,
    request.name,
    "BHF",
    new vscode.ProcessExecution(executable, args, { cwd: literal(request.folder.uri.fsPath) }),
  );
  task.presentationOptions = { reveal: vscode.TaskRevealKind.Always, ...request.presentation };
  await vscode.tasks.executeTask(task);
}

/** Runs a short command in the folder, without a terminal, until it ends. */
export async function runToEnd(
  { executable, args }: ProcessCommand,
  folder: vscode.WorkspaceFolder,
): Promise<void> {
  assertTrusted();
  await promisify(execFile)(executable, args, {
    cwd: folder.uri.fsPath,
    timeout: 60_000,
    windowsHide: true,
  });
}

export function startDaemon(program: string, directory: string): StdioJsonRpcClient {
  assertTrusted();
  return new StdioJsonRpcClient(program, [], directory);
}

/** Whether the workspace is trusted; when it is not, tells the user what to do. */
export async function requireTrust(): Promise<boolean> {
  if (vscode.workspace.isTrusted) {
    return true;
  }
  const action = await vscode.window.showWarningMessage(
    "BHF builds and runs the code of the workspace. Trust the workspace to use this command.",
    "Manage Workspace Trust",
  );
  if (action) {
    await vscode.commands.executeCommand("workbench.trust.manage");
  }
  return false;
}

function assertTrusted(): void {
  if (!vscode.workspace.isTrusted) {
    throw new Error("the workspace is not trusted");
  }
}
