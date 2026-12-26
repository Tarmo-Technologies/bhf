// SPDX-License-Identifier: Apache-2.0

import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";

import * as vscode from "vscode";

import { readConfig } from "./configuration";
import {
  buildFuzzProcess,
  buildReportProcess,
  endMessage,
  findingsOf,
  reportOf,
  stopKey,
  wasCutOff,
  workDirProblem,
  type FuzzSelection,
  type UserMessage,
} from "./fuzz";
import { errorMessage } from "./messages";

const FUZZ_TASK = { type: "bhf", action: "fuzz" };
const TASK_NAME_PREFIX = "Fuzz ";

/** What is in a work directory before a run, to tell what the run adds. */
interface Snapshot {
  findings: string[];
  reportTime: number | undefined;
}

interface FuzzRun {
  execution: vscode.TaskExecution;
  processId: number;
  folder: vscode.WorkspaceFolder;
  what: string;
  cliPath: string;
  workDir: string;
  before: Snapshot;
  stopRequests: number;
}

/**
 * Starts and stops `bhf auto` as a task, one at a time, and tells how it ended.
 * A run is recognized by its task, so one that the editor starts again counts.
 */
export class FuzzRuns implements vscode.Disposable {
  private run: FuzzRun | undefined;
  /** Taken before the task starts, as a short run can end before the editor tells of its start. */
  private before: Snapshot | undefined;
  private readonly subscriptions: vscode.Disposable[];

  constructor(private readonly loadFindings: (folder: vscode.WorkspaceFolder) => Promise<void>) {
    this.subscriptions = [
      vscode.tasks.onDidStartTaskProcess((event) => this.began(event)),
      vscode.tasks.onDidEndTaskProcess((event) => void this.ended(event.execution, event.exitCode)),
      vscode.tasks.onDidEndTask((event) => void this.ended(event.execution, undefined)),
    ];
  }

  dispose(): void {
    this.subscriptions.forEach((subscription) => subscription.dispose());
  }

  async start(folder: vscode.WorkspaceFolder, selection: FuzzSelection): Promise<void> {
    if (this.run) {
      return this.explainRunning(this.run);
    }
    const root = folder.uri.fsPath;
    const config = readConfig(folder);
    const workDir = path.resolve(root, config.workDir);
    try {
      const { executable, args } = buildFuzzProcess(selection, config);
      const problem = workDirProblem(root, workDir);
      if (problem) {
        throw new Error(problem);
      }
      makeWorkDir(root, workDir);
      this.before = snapshot(workDir);
      const task = new vscode.Task(
        FUZZ_TASK,
        folder,
        TASK_NAME_PREFIX + selection.what,
        "BHF",
        new vscode.ProcessExecution(executable, args, { cwd: root }),
      );
      task.presentationOptions = {
        reveal: vscode.TaskRevealKind.Always,
        panel: vscode.TaskPanelKind.Dedicated,
        clear: true,
      };
      await vscode.tasks.executeTask(task);
    } catch (error) {
      this.before = undefined;
      const action = await vscode.window.showErrorMessage(
        `BHF could not start fuzzing: ${errorMessage(error)}`,
        "Open Settings",
      );
      if (action) {
        await openSettings();
      }
    }
  }

  async stop(): Promise<void> {
    const run = this.run;
    if (!run) {
      vscode.window.showInformationMessage("BHF is not fuzzing in this window.");
      return;
    }
    const key = stopKey(process.platform, run.stopRequests++);
    const terminal = key && (await terminalOf(run));
    if (!key || !terminal) {
      run.execution.terminate();
      return;
    }
    terminal.show(true);
    terminal.sendText(key, false);
    if (key === "q") {
      const action = await vscode.window.showInformationMessage(
        "BHF finishes the targets it has started and writes its report, then it ends.",
        "Stop Now",
      );
      if (action && this.run === run) {
        await this.stop();
      }
    }
  }

  private async explainRunning(run: FuzzRun): Promise<void> {
    const action = await vscode.window.showWarningMessage(
      `BHF is already fuzzing ${run.what}. Stop that run, or let it end, before you start another.`,
      "Show Terminal",
      "Stop Fuzzing",
    );
    if (action === "Show Terminal") {
      (await terminalOf(run))?.show();
    } else if (action && this.run === run) {
      await this.stop();
    }
  }

  private began({ execution, processId }: vscode.TaskProcessStartEvent): void {
    const { definition, execution: command, name, scope } = execution.task;
    if (
      definition.type !== FUZZ_TASK.type ||
      definition.action !== FUZZ_TASK.action ||
      !(command instanceof vscode.ProcessExecution) ||
      typeof scope !== "object"
    ) {
      return;
    }
    const workDir = path.resolve(
      scope.uri.fsPath,
      command.args[command.args.indexOf("--work-dir") + 1],
    );
    this.run = {
      execution,
      processId,
      folder: scope,
      what: name.slice(TASK_NAME_PREFIX.length),
      cliPath: command.process,
      workDir,
      before: this.before ?? snapshot(workDir),
      stopRequests: 0,
    };
    this.before = undefined;
  }

  private async ended(
    execution: vscode.TaskExecution,
    exitCode: number | undefined,
  ): Promise<void> {
    const run = this.run;
    if (!run || run.execution !== execution) {
      return;
    }
    this.run = undefined;

    const isReported = () => snapshot(run.workDir).reportTime !== run.before.reportTime;
    const stopped = run.stopRequests > 0 || wasCutOff(exitCode, isReported());
    if (stopped && !isReported()) {
      await writeReport(run);
    }
    await this.loadFindings(run.folder);
    await present(
      run,
      endMessage({
        what: run.what,
        exitCode,
        stopped,
        before: run.before.findings,
        after: snapshot(run.workDir).findings,
        hasReport: isReported(),
        areShown: isSame(findingsOf(run.workDir), readConfig(run.folder).findingsDir),
      }),
    );
  }
}

/**
 * Makes a work directory inside the folder with an ignore file in it, so that
 * source control does not list the hundreds of files that a run writes.
 */
function makeWorkDir(root: string, workDir: string): void {
  const inside = path.relative(root, workDir);
  if (inside.startsWith("..") || path.isAbsolute(inside) || fs.existsSync(workDir)) {
    return;
  }
  fs.mkdirSync(workDir, { recursive: true });
  fs.writeFileSync(path.join(workDir, ".gitignore"), "*\n");
}

function isSame(one: string, other: string): boolean {
  return path.relative(one, other) === "";
}

function snapshot(workDir: string): Snapshot {
  const findings = findingsOf(workDir);
  return {
    findings: fs.existsSync(findings)
      ? fs.readdirSync(findings).filter((name) => name.startsWith("F-"))
      : [],
    reportTime: fs.statSync(reportOf(workDir), { throwIfNoEntry: false })?.mtimeMs,
  };
}

async function writeReport(run: FuzzRun): Promise<void> {
  const { executable, args } = buildReportProcess(run.cliPath, run.workDir);
  try {
    await promisify(execFile)(executable, args, {
      cwd: run.folder.uri.fsPath,
      timeout: 60_000,
      windowsHide: true,
    });
  } catch {
    // The findings are on disk without the report, and the message tells of them.
  }
}

async function present(run: FuzzRun, message: UserMessage): Promise<void> {
  const show = {
    information: vscode.window.showInformationMessage,
    warning: vscode.window.showWarningMessage,
    error: vscode.window.showErrorMessage,
  }[message.level];
  switch (await show(message.text, ...message.actions)) {
    case "Open Report":
      await openReport(vscode.Uri.file(reportOf(run.workDir)));
      break;
    case "Show Problems":
      await vscode.commands.executeCommand("workbench.actions.view.problems");
      break;
    case "Show Terminal":
      (await terminalOf(run))?.show();
      break;
    case "Open Settings":
      await openSettings();
      break;
  }
}

async function openSettings(): Promise<void> {
  await vscode.commands.executeCommand(
    "workbench.action.openSettings",
    "@ext:tarmo-technologies.bhf-vscode",
  );
}

async function openReport(report: vscode.Uri): Promise<void> {
  try {
    await vscode.commands.executeCommand("markdown.showPreview", report);
  } catch {
    await vscode.window.showTextDocument(report);
  }
}

/** The terminal that the run shows its progress in, if it is still open. */
async function terminalOf(run: FuzzRun): Promise<vscode.Terminal | undefined> {
  const matches = vscode.window.terminals.map(async (terminal) => {
    if ((await terminal.processId) !== run.processId) {
      throw new Error("another terminal");
    }
    return terminal;
  });
  // A terminal without a process never tells its ID.
  const timeout = new Promise<undefined>((resolve) => setTimeout(resolve, 1000, undefined));
  return Promise.race([Promise.any(matches), timeout]).catch(() => undefined);
}
