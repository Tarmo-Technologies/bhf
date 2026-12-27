// SPDX-License-Identifier: Apache-2.0

/**
 * Starts the programs that the extension runs. Nothing else in the extension
 * starts one, so nothing runs in a workspace that is not trusted: a folder's
 * settings can name the program, and fuzzing runs the folder's code.
 */

import { execFile } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import os from "node:os";
import { promisify } from "node:util";

import * as vscode from "vscode";

import { literal, type ProcessCommand } from "./commands";
import type { ExtensionConfig } from "./configuration";
import { StdioJsonRpcClient } from "./jsonRpc";
import { show } from "./messages";
import { findProgram, isPath, missingProgram } from "./programs";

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

/** Runs a short command in the folder, without a terminal, and returns what it printed. */
export async function runToEnd(
  { executable, args }: ProcessCommand,
  folder: vscode.WorkspaceFolder,
): Promise<string> {
  assertTrusted();
  const { stdout } = await promisify(execFile)(executable, args, {
    cwd: folder.uri.fsPath,
    timeout: 60_000,
    maxBuffer: 64 * 1024 * 1024,
    windowsHide: true,
  });
  return stdout;
}

/** A client for the program, which is an absolute path. */
export function startDaemon(program: string, directory: string): StdioJsonRpcClient {
  assertTrusted();
  return new StdioJsonRpcClient(program, [], directory);
}

/** The absolute path of `bhf`; undefined, with a message that says what to do, when there is none. */
export async function requireBhf(config: ExtensionConfig): Promise<string | undefined> {
  const program = locate(config.cliPath, config.workspaceRoot);
  if (!program) {
    await show(missingProgram("bhf.cliPath", config.cliPath, process.platform));
  }
  return program;
}

/**
 * The absolute path of `bhf-daemon`, or undefined when there is none. The
 * extension does without it, so there is a message only for a wrong path.
 */
export function findDaemon(config: ExtensionConfig): string | undefined {
  const program = locate(config.daemonPath, config.workspaceRoot);
  if (!program && isPath(config.daemonPath, process.platform)) {
    void show(missingProgram("bhf.daemonPath", config.daemonPath, process.platform));
  }
  return program;
}

function locate(name: string, folder: string): string | undefined {
  return findProgram(name, folder, {
    platform: process.platform,
    env: process.env,
    home: os.homedir(),
    isProgram,
  });
}

function isProgram(file: string): boolean {
  try {
    accessSync(file, constants.X_OK);
    return statSync(file).isFile();
  } catch {
    return false;
  }
}

/** Whether the workspace is trusted; when it is not, tells the user what to do. */
export async function requireTrust(): Promise<boolean> {
  if (!vscode.workspace.isTrusted) {
    await show({
      level: "warning",
      text: "BHF builds and runs the code of the workspace. Trust the workspace to use this command.",
      actions: ["Manage Workspace Trust"],
    });
  }
  return vscode.workspace.isTrusted;
}

function assertTrusted(): void {
  if (!vscode.workspace.isTrusted) {
    throw new Error("the workspace is not trusted");
  }
}
