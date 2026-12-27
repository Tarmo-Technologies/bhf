// SPDX-License-Identifier: Apache-2.0

import path from "node:path";

import * as vscode from "vscode";

import type { CommandConfig } from "./commands";
import { DEFAULT_WORK_DIR, findingsOf, type FuzzConfig } from "./fuzz";

export interface ExtensionConfig extends CommandConfig, FuzzConfig {
  daemonPath: string;
  workspaceRoot: string;
}

/** The open folders that are directories on this system, not remote file systems. */
export function localFolders(): vscode.WorkspaceFolder[] {
  return (vscode.workspace.workspaceFolders ?? []).filter(({ uri }) => uri.scheme === "file");
}

export function readConfig(folder: vscode.WorkspaceFolder): ExtensionConfig {
  const root = folder.uri.fsPath;
  const config = vscode.workspace.getConfiguration("bhf", folder.uri);
  const workDir = config.get<string>("workDir") || DEFAULT_WORK_DIR;
  return {
    daemonPath: config.get<string>("daemonPath", "bhf-daemon"),
    cliPath: config.get<string>("cliPath") || "bhf",
    workDir,
    perTargetTime: config.get<number | null>("perTargetTime", null),
    campaignTime: config.get<number | null>("campaignTime", null),
    engine: config.get<string>("engine", ""),
    sanitizers: config.get<string[]>("sanitizers", []),
    jobs: config.get<number | null>("jobs", null),
    vscodeConfig: config.get<string>("vscodeConfig", ""),
    extraArgs: config.get<string[]>("extraArgs", []),
    findingsDir: path.resolve(root, config.get<string>("findingsDir") || findingsOf(workDir)),
    harnessPath: config.get<string>("harnessPath", ""),
    minimizeStrategy: config.get<"bytes" | "typed">("minimizeStrategy", "bytes"),
    workspaceRoot: root,
  };
}
