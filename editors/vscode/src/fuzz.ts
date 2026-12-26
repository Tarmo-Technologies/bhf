// SPDX-License-Identifier: Apache-2.0

import path from "node:path";

import { literal, type ProcessCommand } from "./commands";
import type { MessageAction, UserMessage } from "./messages";
import { pathWithin, type Paths } from "./paths";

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

/** The settings of a run; null or empty leaves the choice to `bhf auto` and its config file. */
export interface FuzzConfig {
  cliPath: string;
  workDir: string;
  /** In seconds, for each function. */
  perTargetTime: number | null;
  /** In seconds, for the whole run. */
  campaignTime: number | null;
  engine: string;
  sanitizers: string[];
  jobs: number | null;
  /** The configuration of the VS Code project to build with. */
  vscodeConfig: string;
  extraArgs: string[];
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
  /** Whether the Problems panel shows the findings of this work directory. */
  areShown: boolean;
  /** How many of these the panel leaves out, as they have no place in a source file. */
  withoutPlace: number;
}

/** Runs `bhf auto` on the current directory; every setting is an argument of its own. */
export function buildFuzzProcess(selection: FuzzSelection, config: FuzzConfig): ProcessCommand {
  const options = [
    ["--work-dir", literal(config.workDir)],
    ["--per-target-time", config.perTargetTime],
    ["--campaign-time", config.campaignTime],
    ["--engine", config.engine],
    ["--sanitizers", stringList("bhf.sanitizers", config.sanitizers).join(",")],
    ["--jobs", config.jobs],
    ["--vscode-config", config.vscodeConfig],
    ...selection.files
      .map(literal)
      .map((file) => ["--target-file", file.startsWith("-") ? `./${file}` : file]),
    ...selection.targets.map((target) => ["--target", literal(target)]),
  ];
  const args = options.filter(([, value]) => value !== null && value !== "").flat().map(String);
  return {
    executable: config.cliPath,
    args: ["auto", ".", ...args, ...stringList("bhf.extraArgs", config.extraArgs)],
  };
}

/** Writes the report of a run that did not get to it itself. */
export function buildReportProcess(cliPath: string, workDir: string): ProcessCommand {
  return { executable: cliPath, args: ["report", "--work-dir", workDir] };
}

/**
 * Why a run in the folder cannot use the work directory, if it cannot. bhf
 * leaves its work directory out when it looks for targets, but not one that
 * holds the whole folder: there it would fuzz what earlier runs wrote.
 */
export function workDirProblem(
  root: string,
  workDir: string,
  paths: Paths = path,
): string | undefined {
  return pathWithin(workDir, root, paths) === undefined
    ? undefined
    : "bhf.workDir is the folder to fuzz or one above it. Set it to a directory in the folder, or to one elsewhere.";
}

/** A string here would be a command line, which nothing takes apart. */
function stringList(setting: string, value: unknown): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    throw new Error(`${setting} has to be a list of strings, one for each argument.`);
  }
  return value;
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
          text: `BHF could not build or run any target in ${end.what}. The terminal says why.`,
          actions: ["Show Terminal", ...report],
        };
      case 2:
        return {
          level: "warning",
          text: `BHF did not start: it has no target for ${end.what}, or it refused a setting. The terminal says which.`,
          actions: ["Show Terminal", "Open Settings"],
        };
      case 3:
        return {
          level: "warning",
          text: `BHF built ${end.what} but ran nothing, because the runtime of its sanitizers does not start on this system. Set bhf.sanitizers to none, or use a compiler whose sanitizers work here.`,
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
  const text = `BHF ${end.stopped ? "was stopped while" : "finished"} fuzzing ${end.what}: ${countFindings(end)}.`;
  if (end.after.length === 0) {
    return { level: "information", text, actions: report };
  }
  if (!end.areShown) {
    return {
      level: "information",
      text: `${text} The Problems panel shows those of another directory, which bhf.findingsDir names.`,
      actions: [...report, "Open Settings"],
    };
  }
  if (end.withoutPlace === 0) {
    return { level: "information", text, actions: [...report, "Show Problems"] };
  }
  return {
    level: "information",
    text: `${text} ${explainMissing(end)}`,
    actions: end.withoutPlace < end.after.length ? [...report, "Show Problems"] : report,
  };
}

function explainMissing({ after, withoutPlace }: RunEnd): string {
  const which = after.length === 1 ? "It" : `${withoutPlace} of them`;
  const [have, them] = withoutPlace === 1 ? ["has", "it"] : ["have", "them"];
  return `${which} ${have} no place in a source file, so only the report shows ${them}.`;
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
