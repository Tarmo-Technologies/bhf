// SPDX-License-Identifier: Apache-2.0

import path from "node:path";

import type { ProcessCommand } from "./commands";

/** The work directory of `bhf auto`, which it leaves out when it looks for targets. */
export const DEFAULT_WORK_DIR = "bhf_work";

/** What a run fuzzes in its folder. */
export interface FuzzSelection {
  /** How messages call it. */
  what: string;
  /** Source files, relative to the folder; none means the whole folder. */
  files: string[];
  /** Function names as `bhf auto` lists them; none means every function of the files. */
  targets: string[];
}

export interface FuzzConfig {
  cliPath: string;
  workDir: string;
}

/** How a run ended, with the IDs of the findings in its work directory before and after it. */
export interface RunEnd {
  what: string;
  /** Undefined when the terminal was closed. */
  exitCode: number | undefined;
  stopped: boolean;
  before: string[];
  after: string[];
  hasReport: boolean;
}

export type MessageAction = "Open Report" | "Show Problems" | "Show Terminal" | "Open Settings";

export interface UserMessage {
  level: "information" | "warning" | "error";
  text: string;
  actions: MessageAction[];
}

export function buildFuzzProcess(selection: FuzzSelection, config: FuzzConfig): ProcessCommand {
  const args = ["auto", ".", "--work-dir", config.workDir];
  for (const file of selection.files) {
    args.push("--target-file", file.startsWith("-") ? `./${file}` : file);
  }
  for (const target of selection.targets) {
    args.push("--target", target);
  }
  return { executable: config.cliPath, args };
}

/** Writes the report of a run that did not get to it itself. */
export function buildReportProcess(config: FuzzConfig): ProcessCommand {
  return { executable: config.cliPath, args: ["report", "--work-dir", config.workDir] };
}

/** Where `bhf auto` saves findings in a work directory. */
export function findingsOf(workDir: string): string {
  return path.join(workDir, "results", "findings");
}

/** The page that `bhf auto` and `bhf report` write about a work directory. */
export function reportOf(workDir: string): string {
  return path.join(workDir, "results", "INDEX.md");
}

/**
 * What to type in the terminal of a run to end it, after `asked` earlier
 * attempts; undefined when only closing the terminal is left. `bhf auto` reads
 * `q` on Linux and macOS, where it then ends cleanly; Ctrl-C ends it at once.
 */
export function stopKey(platform: NodeJS.Platform, asked: number): string | undefined {
  const keys = platform === "win32" ? ["\x03"] : ["q", "\x03"];
  return keys[asked];
}

/**
 * Whether a run ended before its time: its terminal was closed, or a signal or
 * Ctrl-C ended it. The editor reports a signal as exit code 0, so a run that
 * ends that way without a report was cut off too.
 */
export function wasCutOff(exitCode: number | undefined, isReported: boolean): boolean {
  const windowsCtrlC = 0xc000013a;
  return (
    exitCode === undefined ||
    (exitCode === 0 && !isReported) ||
    exitCode >>> 0 === windowsCtrlC
  );
}

export function endMessage(end: RunEnd): UserMessage {
  const report: MessageAction[] = end.hasReport ? ["Open Report"] : [];
  if (!end.stopped) {
    switch (end.exitCode) {
      case 0:
        break;
      case 1:
        return {
          level: "warning",
          text: `BHF could not build or run any target in ${end.what}. The report and the terminal say why.`,
          actions: [...report, "Show Terminal"],
        };
      case 2:
        return {
          level: "warning",
          text: `BHF did not start: it found no target in ${end.what}, or it refused a setting. The terminal says which.`,
          actions: ["Show Terminal", "Open Settings"],
        };
      case 3:
        return {
          level: "warning",
          text: `BHF built ${end.what} but ran nothing, because the runtime of its sanitizers does not start on this system. The terminal says which one.`,
          actions: ["Show Terminal", "Open Settings"],
        };
      default:
        return {
          level: "error",
          text: `BHF ended with exit code ${end.exitCode} while fuzzing ${end.what}. The terminal says why.`,
          actions: ["Show Terminal", ...report],
        };
    }
  }
  return {
    level: "information",
    text: `BHF ${end.stopped ? "was stopped while" : "finished"} fuzzing ${end.what}: ${countFindings(end)}.`,
    actions: end.after.length > 0 ? [...report, "Show Problems"] : report,
  };
}

function countFindings({ before, after }: RunEnd): string {
  if (after.length === 0) {
    return "no findings";
  }
  const added = after.filter((id) => !before.includes(id)).length;
  if (added === after.length) {
    return `${added} finding${added === 1 ? "" : "s"}`;
  }
  const news = added === 0 ? "no new findings" : `${added} new finding${added === 1 ? "" : "s"}`;
  return `${news}, ${after.length} in all`;
}
