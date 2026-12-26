// SPDX-License-Identifier: Apache-2.0

import path from "node:path";

import * as vscode from "vscode";

import { DEFAULT_FINDINGS_DIR, type CommandConfig } from "./commands";
import { DEFAULT_WORK_DIR, type FuzzConfig } from "./fuzz";

export interface ExtensionConfig extends CommandConfig, FuzzConfig {
  daemonPath: string;
  resolvedFindingsDir: string;
}

/** The open folders that are directories on this system, not remote file systems. */
export function localFolders(): vscode.WorkspaceFolder[] {
  return (vscode.workspace.workspaceFolders ?? []).filter(({ uri }) => uri.scheme === "file");
}

export function readConfig(folder: vscode.WorkspaceFolder): ExtensionConfig {
  const root = folder.uri.fsPath;
  const config = vscode.workspace.getConfiguration("bhf", folder.uri);
  const findingsDir = config.get<string>("findingsDir", DEFAULT_FINDINGS_DIR);
  return {
    daemonPath: config.get<string>("daemonPath", "bhf-daemon"),
    cliPath: config.get<string>("cliPath", "bhf"),
    workDir: DEFAULT_WORK_DIR,
    findingsDir,
    resolvedFindingsDir: path.resolve(root, findingsDir),
    harnessPath: config.get<string>("harnessPath", ""),
    minimizeStrategy: config.get<"bytes" | "typed">("minimizeStrategy", "bytes"),
    workspaceRoot: root,
  };
}
