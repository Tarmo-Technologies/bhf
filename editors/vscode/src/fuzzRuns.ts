// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";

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
} from "./fuzz";
import { errorMessage, show, type UserMessage } from "./messages";
import { isSamePath, pathWithin } from "./paths";
import { requireBhf, runToEnd, startTask } from "./processes";

const FUZZ_TASK = { type: "bhf", action: "fuzz" };
const TASK_NAME_PREFIX = "Fuzz ";

/**
 * How long a run that has no process yet keeps others from starting. The editor
 * does not tell of a task that it could not start.
 */
const START_TIMEOUT_MS = 10_000;

/** What is in a work directory before a run, to tell what the run adds. */
interface Snapshot {
  findings: string[];
  reportTime: number | undefined;
}

interface FuzzRun {
  folder: vscode.WorkspaceFolder;
  what: string;
  cliPath: string;
  workDir: string;
  /** Taken before the task starts, as a short run can end before the editor tells of its start. */
  before: Snapshot;
  orderedAt: number;
  /** Missing until the editor tells that the process has started. */
  started?: { execution: vscode.TaskExecution; processId: number };
  stopRequests: number;
}

/**
 * Starts and stops `bhf auto` as a task, one at a time, and tells how it ended.
 * A run is recognized by its task, so one that the editor starts again counts.
 */
export class FuzzRuns implements vscode.Disposable {
  private run: FuzzRun | undefined;
  private readonly subscriptions: vscode.Disposable[];

  /** `loadFindings` shows the findings of a folder and returns how many of them have no place to show. */
  constructor(
    private readonly loadFindings: (folder: vscode.WorkspaceFolder) => Promise<number>,
  ) {
    this.subscriptions = [
      vscode.tasks.onDidStartTaskProcess((event) => this.began(event)),
      vscode.tasks.onDidEndTaskProcess((event) => void this.ended(event.execution, event.exitCode)),
      vscode.tasks.onDidEndTask((event) => {
        this.cancelled(event.execution);
        void this.ended(event.execution, undefined);
      }),
    ];
  }

  dispose(): void {
    this.subscriptions.forEach((subscription) => subscription.dispose());
  }

  async start(folder: vscode.WorkspaceFolder, selection: FuzzSelection): Promise<void> {
    const root = folder.uri.fsPath;
    const config = readConfig(folder);
    const cliPath = await requireBhf(config);
    if (!cliPath) {
      return;
    }
    // Nothing waits between here and the order below, so the second of two starts sees the first.
    if (this.run && goesOn(this.run)) {
      return this.explainRunning(this.run);
    }
    const workDir = path.resolve(root, config.workDir);
    try {
      const command = buildFuzzProcess(selection, { ...config, cliPath });
      const problem = workDirProblem(root, workDir);
      if (problem) {
        throw new Error(problem);
      }
      makeWorkDir(root, workDir);
      this.run = {
        folder,
        what: selection.what,
        cliPath,
        workDir,
        before: snapshot(workDir),
        orderedAt: Date.now(),
        stopRequests: 0,
      };
      await startTask({
        definition: FUZZ_TASK,
        folder,
        name: TASK_NAME_PREFIX + selection.what,
        command,
        presentation: { panel: vscode.TaskPanelKind.Dedicated, clear: true },
      });
    } catch (error) {
      this.run = undefined;
      await show({
        level: "error",
        text: `BHF could not start fuzzing: ${errorMessage(error)}`,
        actions: ["Open Settings"],
      });
    }
  }

  async stop(): Promise<void> {
    const run = this.run;
    if (!run?.started) {
      vscode.window.showInformationMessage("BHF is not fuzzing in this window.");
      return;
    }
    const key = stopKey(process.platform, run.stopRequests++);
    const terminal = key && (await terminalOf(run));
    if (!key || !terminal) {
      run.started.execution.terminate();
      return;
    }
    terminal.show(true);
    terminal.sendText(key, false);
    if (key === "q") {
      const action = await show({
        level: "information",
        text: "BHF finishes the targets it has started and writes its report, then it ends.",
        actions: ["Stop Now"],
      });
      if (action && this.run === run) {
        await this.stop();
      }
    }
  }

  private async explainRunning(run: FuzzRun): Promise<void> {
    const action = await show({
      level: "warning",
      text: `BHF is already fuzzing ${run.what}. Stop that run, or let it end, before you start another.`,
      actions: ["Show Terminal", "Stop Fuzzing"],
    });
    if (action === "Show Terminal") {
      (await terminalOf(run))?.show();
    } else if (action && this.run === run) {
      await this.stop();
    }
  }

  private began({ execution, processId }: vscode.TaskProcessStartEvent): void {
    if (!isFuzzTask(execution.task)) {
      return;
    }
    // After a task that did not start, the editor gives that one for the next, so its own task
    // is read only for a run that the editor starts again.
    const run = this.run && !this.run.started ? this.run : runOf(execution.task);
    if (run) {
      run.started = { execution, processId };
      this.run = run;
    }
  }

  /** Forgets a run that ended before it had a process: the user closed a question of the editor. */
  private cancelled({ task }: vscode.TaskExecution): void {
    if (isFuzzTask(task) && !this.run?.started) {
      this.run = undefined;
    }
  }

  private async ended(
    execution: vscode.TaskExecution,
    exitCode: number | undefined,
  ): Promise<void> {
    const run = this.run;
    if (!run?.started || run.started.execution !== execution) {
      return;
    }
    this.run = undefined;

    const isReported = () => snapshot(run.workDir).reportTime !== run.before.reportTime;
    const stopped = run.stopRequests > 0 || wasCutOff(exitCode, isReported());
    if (stopped && !isReported()) {
      await writeReport(run);
    }
    const withoutPlace = await this.loadFindings(run.folder);
    await present(
      run,
      endMessage({
        what: run.what,
        exitCode,
        stopped,
        before: run.before.findings,
        after: snapshot(run.workDir).findings,
        hasReport: isReported(),
        areShown: isSamePath(findingsOf(run.workDir), readConfig(run.folder).findingsDir),
        withoutPlace,
      }),
    );
  }
}

function isFuzzTask({ definition }: vscode.Task): boolean {
  return definition.type === FUZZ_TASK.type && definition.action === FUZZ_TASK.action;
}

/** Whether the run has a process, or may still get one. */
function goesOn({ started, orderedAt }: FuzzRun): boolean {
  return started !== undefined || Date.now() - orderedAt < START_TIMEOUT_MS;
}

/** The run that a task of an earlier one starts again. */
function runOf({ execution: command, name, scope }: vscode.Task): FuzzRun | undefined {
  if (!(command instanceof vscode.ProcessExecution) || typeof scope !== "object") {
    return undefined;
  }
  const workDir = path.resolve(
    scope.uri.fsPath,
    command.args[command.args.indexOf("--work-dir") + 1],
  );
  return {
    folder: scope,
    what: name.slice(TASK_NAME_PREFIX.length),
    cliPath: command.process,
    workDir,
    before: snapshot(workDir),
    orderedAt: Date.now(),
    stopRequests: 0,
  };
}

/**
 * Makes a work directory inside the folder with an ignore file in it, so that
 * source control does not list the hundreds of files that a run writes.
 */
function makeWorkDir(root: string, workDir: string): void {
  if (pathWithin(root, workDir) === undefined || fs.existsSync(workDir)) {
    return;
  }
  fs.mkdirSync(workDir, { recursive: true });
  fs.writeFileSync(path.join(workDir, ".gitignore"), "*\n");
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
  try {
    await runToEnd(buildReportProcess(run.cliPath, run.workDir), run.folder);
  } catch {
    // The findings are on disk without the report, and the message tells of them.
  }
}

async function present(run: FuzzRun, message: UserMessage): Promise<void> {
  const action = await show(message);
  if (action === "Open Report") {
    await openReport(vscode.Uri.file(reportOf(run.workDir)));
  } else if (action === "Show Terminal") {
    (await terminalOf(run))?.show();
  }
}

async function openReport(report: vscode.Uri): Promise<void> {
  try {
    await vscode.commands.executeCommand("markdown.showPreview", report);
  } catch {
    await vscode.window.showTextDocument(report);
  }
}

/** The terminal that the run shows its progress in, if it is still open. */
async function terminalOf({ started }: FuzzRun): Promise<vscode.Terminal | undefined> {
  if (!started) {
    return undefined;
  }
  const matches = vscode.window.terminals.map(async (terminal) => {
    if ((await terminal.processId) !== started.processId) {
      throw new Error("another terminal");
    }
    return terminal;
  });
  // A terminal without a process never tells its ID.
  const timeout = new Promise<undefined>((resolve) => setTimeout(resolve, 1000, undefined));
  return Promise.race([Promise.any(matches), timeout]).catch(() => undefined);
}
