// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";

import * as vscode from "vscode";

import { readConfig, localFolders, type ExtensionConfig } from "./configuration";
import {
  codeLensDescriptors,
  diagnosticDescriptors,
  findingById,
  type BhfFinding,
  type DiagnosticSeverityName,
  type TextRange,
} from "./findings";
import type { StdioJsonRpcClient } from "./jsonRpc";
import { errorMessage } from "./messages";
import { startDaemon } from "./processes";

/** A finding with the folder whose findings directory it is in. */
export interface LoadedFinding {
  folder: vscode.WorkspaceFolder;
  finding: BhfFinding;
}

interface LoadedFolder {
  folder: vscode.WorkspaceFolder;
  findings: BhfFinding[];
}

/** Shows the findings of the open folders as problems, with actions above their lines. */
export class FindingsView implements vscode.CodeLensProvider, vscode.Disposable {
  private readonly diagnostics = vscode.languages.createDiagnosticCollection("bhf");
  private readonly lensesChanged = new vscode.EventEmitter<void>();
  private readonly loaded = new Map<string, LoadedFolder>();
  private readonly clients = new Map<string, StdioJsonRpcClient>();

  readonly onDidChangeCodeLenses = this.lensesChanged.event;

  dispose(): void {
    this.stopDaemons();
    this.diagnostics.dispose();
    this.lensesChanged.dispose();
  }

  /** Loads the findings of every open folder that has a findings directory. */
  async refresh(): Promise<void> {
    const folders = localFolders();
    const open = new Set(folders.map(keyOf));
    for (const key of [...this.loaded.keys()].filter((key) => !open.has(key))) {
      this.loaded.delete(key);
    }
    await Promise.all(folders.map((folder) => this.load(folder)));
    this.show();
  }

  async refreshFolder(folder: vscode.WorkspaceFolder): Promise<void> {
    await this.load(folder);
    this.show();
  }

  /** Whether any open folder had a findings directory at the last refresh. */
  hasFindingsDirectory(): boolean {
    return this.loaded.size > 0;
  }

  /** A loaded finding by its ID; IDs of two folders can be the same. */
  find(findingId: string, folderKey?: string): LoadedFinding | undefined {
    for (const [key, { folder, findings }] of this.loaded) {
      const finding = findingById(findings, findingId);
      if (finding && (folderKey === undefined || folderKey === key)) {
        return { folder, finding };
      }
    }
    return undefined;
  }

  provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
    if (!vscode.workspace.isTrusted) {
      return [];
    }
    return [...this.loaded].flatMap(([key, { folder, findings }]) =>
      codeLensDescriptors(findings, document.uri.fsPath, folder.uri.fsPath).map(
        ({ title, command, findingId, range }) =>
          new vscode.CodeLens(toRange(range), { title, command, arguments: [findingId, key] }),
      ),
    );
  }

  stopDaemons(): void {
    this.clients.forEach((client) => client.dispose());
    this.clients.clear();
  }

  private async load(folder: vscode.WorkspaceFolder): Promise<void> {
    const config = readConfig(folder);
    if (!vscode.workspace.isTrusted || !fs.existsSync(config.findingsDir)) {
      this.loaded.delete(keyOf(folder));
      return;
    }
    try {
      const { findings } = await this.clientFor(config).request<{ findings?: BhfFinding[] }>(
        "findings",
        { findings: config.findingsDir },
      );
      this.loaded.set(keyOf(folder), {
        folder,
        findings: Array.isArray(findings) ? findings : [],
      });
    } catch (error) {
      this.stopDaemons();
      vscode.window.showErrorMessage(`BHF refresh failed: ${errorMessage(error)}`);
    }
  }

  private clientFor({ daemonPath, workspaceRoot }: ExtensionConfig): StdioJsonRpcClient {
    const key = `${daemonPath}\0${workspaceRoot}`;
    const client = this.clients.get(key) ?? startDaemon(daemonPath, workspaceRoot);
    this.clients.set(key, client);
    return client;
  }

  private show(): void {
    const byFile = new Map<string, vscode.Diagnostic[]>();
    for (const { folder, findings } of this.loaded.values()) {
      for (const descriptor of diagnosticDescriptors(findings, folder.uri.fsPath)) {
        const diagnostic = new vscode.Diagnostic(
          toRange(descriptor.range),
          descriptor.message,
          toSeverity(descriptor.severity),
        );
        diagnostic.source = descriptor.source;
        diagnostic.code = descriptor.code;
        byFile.set(descriptor.file, [...(byFile.get(descriptor.file) ?? []), diagnostic]);
      }
    }
    this.diagnostics.clear();
    byFile.forEach((diagnostics, file) => {
      this.diagnostics.set(vscode.Uri.file(file), diagnostics);
    });
    this.lensesChanged.fire();
  }
}

function keyOf(folder: vscode.WorkspaceFolder): string {
  return folder.uri.toString();
}

function toRange({ start, end }: TextRange): vscode.Range {
  return new vscode.Range(start.line, start.character, end.line, end.character);
}

function toSeverity(severity: DiagnosticSeverityName): vscode.DiagnosticSeverity {
  switch (severity) {
    case "error":
      return vscode.DiagnosticSeverity.Error;
    case "information":
      return vscode.DiagnosticSeverity.Information;
    case "hint":
      return vscode.DiagnosticSeverity.Hint;
    case "warning":
    default:
      return vscode.DiagnosticSeverity.Warning;
  }
}
