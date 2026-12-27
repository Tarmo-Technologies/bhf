// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";

import * as vscode from "vscode";

import { readConfig, localFolders, type ExtensionConfig } from "./configuration";
import { readFindings, readFuzzedFunction } from "./findingFiles";
import {
  codeLensDescriptors,
  diagnosticDescriptors,
  findingById,
  type BhfFinding,
  type DiagnosticDescriptor,
  type DiagnosticSeverityName,
  type TextRange,
} from "./findings";
import type { StdioJsonRpcClient } from "./jsonRpc";
import { errorMessage } from "./messages";
import { findDaemon, startDaemon } from "./processes";

/** A finding with the folder whose findings directory it is in. */
export interface LoadedFinding {
  folder: vscode.WorkspaceFolder;
  finding: BhfFinding;
}

interface LoadedFolder {
  folder: vscode.WorkspaceFolder;
  findings: BhfFinding[];
  problems: DiagnosticDescriptor[];
}

/** Shows the findings of the open folders as problems, with actions above their lines. */
export class FindingsView implements vscode.CodeLensProvider, vscode.Disposable {
  private readonly diagnostics = vscode.languages.createDiagnosticCollection("bhf");
  private readonly lensesChanged = new vscode.EventEmitter<void>();
  private readonly loaded = new Map<string, LoadedFolder>();
  /** The latest load of each folder; the settings of an earlier one can be out of date. */
  private readonly loads = new Map<string, Promise<void>>();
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

  /** Loads the findings of one folder; returns how many of them have no place in a source file. */
  async refreshFolder(folder: vscode.WorkspaceFolder): Promise<number> {
    await this.load(folder);
    this.show();
    const { findings, problems } = this.loaded.get(keyOf(folder)) ?? { findings: [], problems: [] };
    return findings.length - problems.length;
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
    return [...this.loaded].flatMap(([key, { problems }]) =>
      codeLensDescriptors(problems, document.uri.fsPath).map(
        ({ title, command, findingId, range }) =>
          new vscode.CodeLens(toRange(range), { title, command, arguments: [findingId, key] }),
      ),
    );
  }

  stopDaemons(): void {
    this.clients.forEach((client) => client.dispose());
    this.clients.clear();
  }

  /** Reads the findings of a folder. A load that is overtaken by another one leaves the result to it. */
  private load(folder: vscode.WorkspaceFolder): Promise<void> {
    const key = keyOf(folder);
    const load = this.read(folder).then((loaded): Promise<void> | undefined => {
      const latest = this.loads.get(key);
      if (latest !== load) {
        return latest;
      }
      if (loaded) {
        this.loaded.set(key, loaded);
      } else {
        this.loaded.delete(key);
      }
    });
    this.loads.set(key, load);
    return load;
  }

  /** The findings of a folder; undefined when it has no directory for them. */
  private async read(folder: vscode.WorkspaceFolder): Promise<LoadedFolder | undefined> {
    const config = readConfig(folder);
    if (!fs.existsSync(config.findingsDir)) {
      return undefined;
    }
    try {
      const findings = (await this.askDaemon(config)) ?? (await readFindings(config.findingsDir));
      const root = config.workspaceRoot;
      const problems = diagnosticDescriptors(findings, {
        root,
        realRoot: fs.realpathSync.native(root),
        exists: isFile,
        fuzzedBy: (harness) => readFuzzedFunction(config.findingsDir, harness),
      });
      return { folder, findings, problems };
    } catch (error) {
      vscode.window.showErrorMessage(`BHF could not read the findings: ${errorMessage(error)}`);
      return this.loaded.get(keyOf(folder));
    }
  }

  /** The findings by way of the daemon; undefined when it is not there, not allowed or fails. */
  private async askDaemon(config: ExtensionConfig): Promise<BhfFinding[] | undefined> {
    const program = vscode.workspace.isTrusted ? findDaemon(config) : undefined;
    if (!program) {
      return undefined;
    }
    const key = `${program}\0${config.workspaceRoot}`;
    const client = this.clients.get(key) ?? startDaemon(program, config.workspaceRoot);
    this.clients.set(key, client);
    try {
      const { findings } = await client.request<{ findings?: BhfFinding[] }>("findings", {
        findings: config.findingsDir,
      });
      return findings;
    } catch (error) {
      client.dispose();
      // Another one is there, or none, when the daemon was stopped on purpose.
      if (this.clients.get(key) === client) {
        this.clients.delete(key);
        vscode.window.showWarningMessage(
          `bhf-daemon failed, so the findings were read without it: ${errorMessage(error)}`,
        );
      }
      return undefined;
    }
  }

  private show(): void {
    const byFile = new Map<string, vscode.Diagnostic[]>();
    for (const { file, range, message, severity, source, code } of [
      ...this.loaded.values(),
    ].flatMap(({ problems }) => problems)) {
      const diagnostic = new vscode.Diagnostic(toRange(range), message, toSeverity(severity));
      diagnostic.source = source;
      diagnostic.code = code;
      byFile.set(file, [...(byFile.get(file) ?? []), diagnostic]);
    }
    this.diagnostics.clear();
    byFile.forEach((diagnostics, file) => {
      this.diagnostics.set(vscode.Uri.file(file), diagnostics);
    });
    this.lensesChanged.fire();
  }
}

function isFile(file: string): boolean {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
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
