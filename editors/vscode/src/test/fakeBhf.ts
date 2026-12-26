// SPDX-License-Identifier: Apache-2.0

import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";

/** Holds everything that the tests of this process write. */
const temporary = realpathSync(mkdtempSync(path.join(os.tmpdir(), "bhf-vscode-")));
process.on("exit", () => rmSync(temporary, { recursive: true, force: true }));

/** What the stand-in for `bhf auto` does: save findings, then end, or wait for a key. */
export interface Scenario {
  /** Records, or only their IDs. */
  findings?: (string | { id: string; [key: string]: unknown })[];
  /** Ends at once with this code. */
  exit?: number;
  /** Whether a run that ends by itself has written its report. */
  report?: boolean;
  /** Keys other than Ctrl-C do nothing. */
  ignoresQuit?: boolean;
  /** The functions that `bhf list targets` finds in each file, with lines counted from 1. */
  functions?: Record<string, { name: string; line: number }[]>;
}

export interface Call {
  args: string[];
  cwd: string;
}

const PROGRAM = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const scenario = JSON.parse(fs.readFileSync(__dirname + "/scenario", "utf8"));
if (args[0] === "list") {
  const [, , file, ...options] = args;
  if (!fs.existsSync(file) || options.join(" ") !== "--format json --top 1000000") process.exit(1);
  const functions = scenario.functions?.[file.replace(/^\\.\\//, "")] ?? [];
  console.log(JSON.stringify(functions.map((target) => ({ file, target })), null, 2));
  process.exit(0);
}
fs.appendFileSync(__dirname + "/calls", JSON.stringify({ args, cwd: process.cwd() }) + "\\n");
const results = path.join(args[args.indexOf("--work-dir") + 1], "results");
const report = () => {
  fs.mkdirSync(results, { recursive: true });
  fs.writeFileSync(path.join(results, "INDEX.md"), "# BHF results\\n");
};
if (args[0] === "report") {
  report();
  process.exit(0);
}
for (const finding of scenario.findings ?? []) {
  const record = typeof finding === "string" ? { id: finding } : finding;
  const directory = path.join(results, "findings", record.id);
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(directory, "finding.json"), JSON.stringify(record));
}
if (scenario.exit !== undefined) {
  if (scenario.report !== false) report();
  process.exit(scenario.exit);
}
// In a terminal, keys come one by one instead of line by line.
process.stdin.setRawMode?.(true);
process.stdin.on("data", (keys) => {
  if (keys.includes("\\x03")) process.kill(process.pid, "SIGINT");
  if (keys.includes("q") && !scenario.ignoresQuit) {
    report();
    process.exit(0);
  }
});
fs.writeFileSync(__dirname + "/waiting", "");
`;

/** A `bhf` program in a directory of its own that records how it is called to fuzz and to report. */
export class FakeBhf {
  private readonly directory = temporaryDirectory();
  readonly program = path.join(this.directory, "bhf");

  constructor(scenario: Scenario) {
    writeFileSync(this.program, PROGRAM);
    chmodSync(this.program, 0o755);
    this.will(scenario);
  }

  will(scenario: Scenario): void {
    writeFileSync(path.join(this.directory, "scenario"), JSON.stringify(scenario));
  }

  /** Whether a run has saved its findings and waits for a key. */
  isWaiting(): boolean {
    return existsSync(path.join(this.directory, "waiting"));
  }

  calls(): Call[] {
    const file = path.join(this.directory, "calls");
    const lines = existsSync(file) ? readFileSync(file, "utf8").trim().split("\n") : [];
    return lines.map((line) => JSON.parse(line));
  }
}

const DAEMON = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const starts = __dirname + "/starts";
const isFirst = !fs.existsSync(starts);
fs.appendFileSync(starts, process.pid + "\\n");
const behavior = JSON.parse(fs.readFileSync(__dirname + "/behavior", "utf8"));
if (behavior.failsAtFirst && isFirst) process.exit(7);
const { encodeFrame, FrameDecoder } = require(${JSON.stringify(path.join(__dirname, "..", "jsonRpc.js"))});
const decoder = new FrameDecoder(({ id, params }) => {
  if (behavior.isSilent) return;
  const read = (name) => {
    const raw = JSON.parse(fs.readFileSync(path.join(params.findings, name, "finding.json"), "utf8"));
    const { harness_id, ...finding } = raw;
    return { id: name, ...finding, target: { ...finding.target, harness_id }, raw };
  };
  const findings = fs.readdirSync(params.findings).map(read);
  const answer = encodeFrame({ jsonrpc: "2.0", id, result: { findings } });
  setTimeout(() => process.stdout.write(answer), behavior.answersAfter ?? 0);
});
process.stdin.on("data", (chunk) => decoder.push(chunk));
`;

/** What a daemon does that is not as it should be. */
interface DaemonBehavior {
  failsAtFirst?: boolean;
  isSilent?: boolean;
  /** In milliseconds. */
  answersAfter?: number;
}

/**
 * A `bhf-daemon` that answers every request with the findings of a directory. As
 * the real one, it has the harness of a finding in the target, not beside it.
 */
export class FakeDaemon {
  private readonly directory = temporaryDirectory();
  readonly program = path.join(this.directory, "bhf-daemon");

  constructor(behavior: DaemonBehavior = {}) {
    writeFileSync(path.join(this.directory, "behavior"), JSON.stringify(behavior));
    writeFileSync(this.program, DAEMON);
    chmodSync(this.program, 0o755);
  }

  /** The IDs of the processes that were started. */
  processes(): number[] {
    const file = path.join(this.directory, "starts");
    return existsSync(file) ? readFileSync(file, "utf8").trim().split("\n").map(Number) : [];
  }

  wasStarted(): boolean {
    return this.processes().length > 0;
  }
}

/** Whether a process that this one started still runs. */
export function isRunning(processId: number): boolean {
  try {
    process.kill(processId, 0);
    return true;
  } catch {
    return false;
  }
}

/** A project directory with the given files, by relative path. */
export function project(files: Record<string, string> = {}): string {
  const root = temporaryDirectory();
  for (const [name, text] of Object.entries(files)) {
    const file = path.join(root, name);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, text);
  }
  return root;
}

function temporaryDirectory(): string {
  return mkdtempSync(path.join(temporary, "project-"));
}
