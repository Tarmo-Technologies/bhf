// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";

import * as vscode from "vscode";

import {
  buildMinimizeProcess,
  buildReplayProcess,
  findingPath,
  resolveReproducerPath,
  type CommandConfig,
  type ProcessCommand,
} from "./commands";
import { localFolders, readConfig } from "./configuration";
import { functionWithoutProgram, programOf } from "./findingFiles";
import type { BhfFinding } from "./findings";
import { FindingsView, type LoadedFinding } from "./findingsView";
import { fuzzFile, fuzzFunction, fuzzWorkspace } from "./fuzzCommands";
import { FuzzRuns } from "./fuzzRuns";
import { displayName } from "./listing";
import { errorMessage, show } from "./messages";
import { editorPath, type FuzzedFunction } from "./places";
import { requireBhf, requireTrust, startTask } from "./processes";

type Command = (...args: any[]) => Promise<void>;

export function activate(context: vscode.ExtensionContext): void {
  const view = new FindingsView();
  const runs = new FuzzRuns((folder) => view.refreshFolder(folder));

  const commands: Record<string, Command> = {
    "bhf.fuzzWorkspace": ifTrusted(() => fuzzWorkspace(runs)),
    "bhf.fuzzFile": ifTrusted((clicked?: vscode.Uri, selected?: unknown) =>
      fuzzFile(runs, clicked, selected),
    ),
    "bhf.fuzzFunction": ifTrusted(() => fuzzFunction(runs)),
    "bhf.stopFuzzing": () => runs.stop(),
    "bhf.refreshFindings": () => refreshFindings(view),
    "bhf.replayFinding": ifTrusted((findingId: string, folder?: string) =>
      withFinding(view, findingId, folder, (loaded) =>
        runProcessAction(runs, loaded, "Replay", buildReplayProcess),
      ),
    ),
    "bhf.minimizeFinding": ifTrusted((findingId: string, folder?: string) =>
      withFinding(view, findingId, folder, (loaded) =>
        runProcessAction(runs, loaded, "Minimize", buildMinimizeProcess),
      ),
    ),
    "bhf.openReproducer": ifTrusted((findingId: string, folder?: string) =>
      withFinding(view, findingId, folder, openReproducer),
    ),
    "bhf.deleteFinding": ifTrusted((findingId: string, folder?: string) =>
      withFinding(view, findingId, folder, (loaded) => deleteFinding(view, loaded)),
    ),
  };

  context.subscriptions.push(
    view,
    runs,
    ...Object.entries(commands).map(([name, run]) => vscode.commands.registerCommand(name, run)),
    vscode.languages.registerCodeLensProvider({ scheme: "file" }, view),
    vscode.workspace.onDidChangeWorkspaceFolders(() => view.refresh()),
    vscode.workspace.onDidGrantWorkspaceTrust(() => view.refresh()),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration("bhf")) {
        view.stopDaemons();
        void view.refresh();
      }
    }),
  );

  void view.refresh();
}

/**
 * Keeps a command from a workspace that is not trusted. The manifest turns it
 * off there too, but only in menus and for keys.
 */
function ifTrusted(command: Command): Command {
  return async (...args) => {
    if (await requireTrust()) {
      await command(...args);
    }
  };
}

async function refreshFindings(view: FindingsView): Promise<void> {
  if (localFolders().length === 0) {
    vscode.window.showInformationMessage("Open a workspace folder to use BHF.");
    return;
  }
  await view.refresh();
  if (!view.hasFindingsDirectory()) {
    vscode.window.showInformationMessage(
      "BHF has no findings to show. Fuzz the workspace first, or set bhf.findingsDir to the directory that they are in.",
    );
  }
}

async function withFinding(
  view: FindingsView,
  findingId: string,
  folder: string | undefined,
  action: (loaded: LoadedFinding) => Promise<void>,
): Promise<void> {
  const loaded = view.find(findingId, folder);
  if (!loaded) {
    vscode.window.showWarningMessage(
      `BHF finding ${findingId} is not loaded. Run "BHF: Refresh Findings" to see those that there are now.`,
    );
    return;
  }
  try {
    await action(loaded);
  } catch (error) {
    vscode.window.showErrorMessage(`BHF action failed: ${errorMessage(error)}`);
  }
}

async function runProcessAction(
  runs: FuzzRuns,
  loaded: LoadedFinding,
  action: string,
  buildCommand: (finding: BhfFinding, config: CommandConfig) => ProcessCommand,
): Promise<void> {
  const { folder, finding } = loaded;
  const config = readConfig(folder);
  const orphaned = config.harnessPath.trim()
    ? undefined
    : functionWithoutProgram(config.findingsDir, finding);
  const harnessPath = orphaned ? programOf(config.findingsDir, orphaned) : config.harnessPath;
  if (orphaned && !harnessPath) {
    return offerNewProgram(runs, loaded, orphaned, action);
  }
  const cliPath = await requireBhf(config);
  if (!cliPath) {
    return;
  }
  await startTask({
    definition: { type: "bhf", action: action.toLowerCase(), findingId: finding.id },
    folder,
    name: `BHF ${action} ${finding.id}`,
    command: buildCommand(finding, { ...config, cliPath, harnessPath: harnessPath ?? "" }),
    presentation: { panel: vscode.TaskPanelKind.New },
  });
}

/** Offers the run that builds the program of a finding again. */
async function offerNewProgram(
  runs: FuzzRuns,
  { folder, finding }: LoadedFinding,
  fuzzed: FuzzedFunction,
  action: string,
): Promise<void> {
  const root = folder.uri.fsPath;
  const name = String(fuzzed.name);
  const source = editorPath(String(fuzzed.source_path), {
    root,
    realRoot: fs.realpathSync.native(root),
  });
  const file = path.relative(root, source);
  const what = displayName({ name, line: 0 }, file);
  const answer = await show({
    level: "warning",
    text: `A later run of BHF has removed the program of ${finding.id}. Fuzz ${what} again to build it, then choose ${action} again.`,
    actions: ["Fuzz Again"],
  });
  if (answer) {
    await runs.start(folder, { what, files: [file], targets: [`::${name}`] });
  }
}

/** Deletes the directory of a finding, for one that is fixed: a run keeps the findings before it. */
async function deleteFinding(
  view: FindingsView,
  { folder, finding }: LoadedFinding,
): Promise<void> {
  const directory = findingPath(finding, readConfig(folder));
  const answer = await vscode.window.showWarningMessage(
    `Delete ${finding.id} with its input and its logs?`,
    { modal: true },
    "Delete",
  );
  if (answer) {
    await vscode.workspace.fs.delete(vscode.Uri.file(directory), { recursive: true });
    await view.refreshFolder(folder);
  }
}

async function openReproducer({ folder, finding }: LoadedFinding): Promise<void> {
  const file = resolveReproducerPath(finding, readConfig(folder));
  if (!file) {
    vscode.window.showWarningMessage(`BHF finding has no repro.adb: ${finding.id}`);
    return;
  }
  await vscode.window.showTextDocument(vscode.Uri.file(file));
}
