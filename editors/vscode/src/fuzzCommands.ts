// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";

import * as vscode from "vscode";

import { localFolders, readConfig } from "./configuration";
import type { FuzzRuns } from "./fuzzRuns";
import { functionWord, isFuzzable, targetNames } from "./languages";
import {
  buildListProcess,
  displayName,
  exactTarget,
  findListed,
  parseListing,
  type ListedFunction,
} from "./listing";
import { requireBhf, runToEnd } from "./processes";
import { functionAtCursor, functionFiles, targetFiles } from "./targets";

/** How long a language extension may take to name the functions of a file. */
const SYMBOLS_TIMEOUT_MS = 5000;

type Runs = Pick<FuzzRuns, "start">;

/** Source files of one folder, by absolute path. */
interface SourceFiles {
  folder: vscode.WorkspaceFolder;
  files: string[];
}

export async function fuzzWorkspace(runs: Runs): Promise<void> {
  const folders = localFolders();
  if (folders.length === 0) {
    vscode.window.showWarningMessage("Open the folder of the project that you want to fuzz.");
    return;
  }
  const folder =
    folders.length === 1
      ? folders[0]
      : await vscode.window.showWorkspaceFolderPick({ placeHolder: "Folder to fuzz" });
  if (folder) {
    await runs.start(folder, { what: folder.name, files: [], targets: [] });
  }
}

/** Fuzzes the files selected in the explorer, or the file in the editor. */
export async function fuzzFile(
  runs: Runs,
  clicked?: vscode.Uri,
  selected?: unknown,
): Promise<void> {
  const open = clicked ?? vscode.window.activeTextEditor?.document.uri;
  const sources = sourceFiles(Array.isArray(selected) ? selected : open ? [open] : []);
  if (!sources) {
    return;
  }
  const root = sources.folder.uri.fsPath;
  const names = sources.files.map((file) => path.relative(root, file));
  await runs.start(sources.folder, {
    what: names.length === 1 ? names[0] : `${names.length} files`,
    files: [...new Set(names.flatMap((name) => targetFiles(name, existsIn(root))))],
    targets: [],
  });
}

export async function fuzzFunction(runs: Runs): Promise<void> {
  const active = vscode.window.activeTextEditor;
  const sources = sourceFiles(active ? [active.document.uri] : []);
  if (!active || !sources) {
    return;
  }
  const { document } = active;
  // bhf reads the file from the disk, and what formats it on saving can move the cursor.
  if (document.isDirty && !(await document.save())) {
    return;
  }
  const position = active.selection.active;
  const root = sources.folder.uri.fsPath;
  const file = path.relative(root, sources.files[0]);
  const word = document.getWordRangeAtPosition(position, functionWord(file));
  const fn = functionAtCursor({
    file,
    position,
    symbols: await symbolsOf(document.uri),
    word: word && document.getText(word),
    textBefore: () => document.getText(new vscode.Range(0, 0, position.line, position.character)),
  });
  if (!fn) {
    vscode.window.showWarningMessage(
      "Put the cursor in the function that you want to fuzz, or on its name.",
    );
    return;
  }
  const cliPath = await requireBhf(readConfig(sources.folder));
  if (!cliPath) {
    return;
  }
  const names = targetNames(file, fn);
  const listed = await listFunctions(cliPath, file, sources.folder);
  const found = findListed(fn, listed);
  await runs.start(sources.folder, {
    what: found ? displayName(found, names[0]) : names[0],
    files: functionFiles(file, found !== undefined, existsIn(root)),
    targets: found ? [exactTarget(found, listed)] : names,
  });
}

/** What bhf finds in the file; nothing when it fails, as the run then says why. */
async function listFunctions(
  cliPath: string,
  file: string,
  folder: vscode.WorkspaceFolder,
): Promise<ListedFunction[]> {
  try {
    return parseListing(await runToEnd(buildListProcess(cliPath, file), folder));
  } catch {
    return [];
  }
}

/** The files among `uris` that one run can fuzz; undefined, with a message, when there are none. */
function sourceFiles(uris: vscode.Uri[]): SourceFiles | undefined {
  if (uris.length === 0) {
    vscode.window.showWarningMessage("Open a source file to fuzz it.");
    return undefined;
  }
  const sources = uris.filter((uri) => uri.scheme === "file" && isFuzzable(uri.fsPath));
  const first = path.basename((sources[0] ?? uris[0]).fsPath);
  if (sources.length === 0) {
    vscode.window.showWarningMessage(
      `BHF cannot fuzz ${first}: it is not a source file on disk in a language that BHF reads.`,
    );
    return undefined;
  }
  const folder = vscode.workspace.getWorkspaceFolder(sources[0]);
  if (!folder) {
    vscode.window.showWarningMessage(
      `${first} is not in an open folder. Open the folder of its project, then fuzz it again.`,
    );
    return undefined;
  }
  if (sources.some((uri) => vscode.workspace.getWorkspaceFolder(uri) !== folder)) {
    vscode.window.showWarningMessage("Choose files of one folder: a run of BHF covers one.");
    return undefined;
  }
  return { folder, files: sources.map((uri) => uri.fsPath) };
}

function existsIn(root: string): (file: string) => boolean {
  return (file) => fs.existsSync(path.join(root, file));
}

/** What the language extension knows about the file; undefined when it does not answer in time. */
async function symbolsOf(uri: vscode.Uri): Promise<vscode.DocumentSymbol[] | undefined> {
  const answer = vscode.commands.executeCommand<vscode.DocumentSymbol[] | undefined>(
    "vscode.executeDocumentSymbolProvider",
    uri,
  );
  const timeout = new Promise<undefined>((resolve) => {
    setTimeout(resolve, SYMBOLS_TIMEOUT_MS, undefined).unref();
  });
  try {
    return await Promise.race([answer, timeout]);
  } catch {
    return undefined;
  }
}
