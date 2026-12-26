// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import {
  DEFAULT_WORK_DIR,
  buildFuzzProcess,
  buildReportProcess,
  endMessage,
  findingsOf,
  stopKey,
  wasCutOff,
  type RunEnd,
} from "../fuzz";

const config = { cliPath: "bhf", workDir: "bhf_work" };

test("a workspace run is bhf auto on the folder with its work directory", () => {
  assert.deepEqual(buildFuzzProcess({ what: "demo", files: [], targets: [] }, config), {
    executable: "bhf",
    args: ["auto", ".", "--work-dir", "bhf_work"],
  });
});

test("the files and functions of a run are arguments of their own", () => {
  const selection = {
    what: "decode",
    files: ["src/my codec.cpp", "C:\\work\\a & b.cpp"],
    targets: ["Codec::decode", "operator<"],
  };
  assert.deepEqual(buildFuzzProcess(selection, config).args, [
    "auto", ".", "--work-dir", "bhf_work",
    "--target-file", "src/my codec.cpp", "--target-file", "C:\\work\\a & b.cpp",
    "--target", "Codec::decode", "--target", "operator<",
  ]);
});

test("a file name that starts with a dash is not taken for an option", () => {
  const selection = { what: "-o.c", files: ["-o.c"], targets: [] };
  assert.deepEqual(buildFuzzProcess(selection, config).args.slice(-2), ["--target-file", "./-o.c"]);
});

test("the report of a run that was cut off comes from its work directory", () => {
  assert.deepEqual(buildReportProcess({ cliPath: "/opt/bhf", workDir: "out dir" }), {
    executable: "/opt/bhf",
    args: ["report", "--work-dir", "out dir"],
  });
});

test("the default work directory is the one of bhf auto", () => {
  const page = path.join(__dirname, "..", "..", "..", "..", "docs", "site", "auto.md");
  const row = readFileSync(page, "utf8")
    .split("\n")
    .find((line) => line.startsWith("| `--work-dir "));
  assert.ok(row);
  assert.equal(row.split("|")[2].trim(), `\`${DEFAULT_WORK_DIR}\``);
  assert.equal(findingsOf(DEFAULT_WORK_DIR), "bhf_work/results/findings");
});

test("a run stops cleanly first, then at once, then with its terminal", () => {
  for (const platform of ["linux", "darwin"] as const) {
    assert.deepEqual([0, 1, 2, 3].map((n) => stopKey(platform, n)), ["q", "\x03", undefined, undefined]);
  }
  assert.deepEqual([0, 1, 2].map((n) => stopKey("win32", n)), ["\x03", undefined, undefined]);
});

test("a run without a report or with the exit code of Ctrl-C was cut off", () => {
  assert.ok(wasCutOff(undefined, false));
  assert.ok(wasCutOff(0, false));
  assert.ok(wasCutOff(3221225786, false));
  assert.ok(wasCutOff(-1073741510, false));
  assert.ok(!wasCutOff(0, true));
  assert.ok(!wasCutOff(1, false));
  assert.ok(!wasCutOff(2, false));
});

const end: RunEnd = {
  what: "src/parse.c",
  exitCode: 0,
  stopped: false,
  before: [],
  after: [],
  hasReport: true,
};

test("the message at the end counts the new findings and offers the report", () => {
  const text = (before: string[], after: string[]) => endMessage({ ...end, before, after }).text;
  assert.equal(text([], []), "BHF finished fuzzing src/parse.c: no findings.");
  assert.equal(text([], ["F-1"]), "BHF finished fuzzing src/parse.c: 1 finding.");
  assert.equal(text([], ["F-1", "F-2"]), "BHF finished fuzzing src/parse.c: 2 findings.");
  assert.equal(text(["F-1"], ["F-1", "F-2"]), "BHF finished fuzzing src/parse.c: 1 new finding, 2 in all.");
  assert.equal(text(["F-1"], ["F-1"]), "BHF finished fuzzing src/parse.c: no new findings, 1 in all.");

  const { level, actions } = endMessage({ ...end, after: ["F-1"] });
  assert.equal(level, "information");
  assert.deepEqual(actions, ["Open Report", "Show Problems"]);
  assert.deepEqual(endMessage(end).actions, ["Open Report"]);
  assert.deepEqual(endMessage({ ...end, hasReport: false }).actions, []);
});

test("a run that was stopped says so and keeps what it found", () => {
  for (const exitCode of [0, 1, undefined, 3221225786]) {
    const message = endMessage({ ...end, exitCode, stopped: true, after: ["F-1"] });
    assert.equal(message.text, "BHF was stopped while fuzzing src/parse.c: 1 finding.");
    assert.equal(message.level, "information");
    assert.deepEqual(message.actions, ["Open Report", "Show Problems"]);
  }
});

test("each exit code of a failed run says what to do", () => {
  const nothingRan = endMessage({ ...end, exitCode: 1 });
  assert.equal(nothingRan.level, "warning");
  assert.match(nothingRan.text, /could not build or run any target in src\/parse\.c.*report/);
  assert.deepEqual(nothingRan.actions, ["Open Report", "Show Terminal"]);

  const refused = endMessage({ ...end, exitCode: 2 });
  assert.equal(refused.level, "warning");
  assert.match(refused.text, /found no target in src\/parse\.c.*refused.*terminal says/);
  assert.deepEqual(refused.actions, ["Show Terminal", "Open Settings"]);

  const runtime = endMessage({ ...end, exitCode: 3 });
  assert.equal(runtime.level, "warning");
  assert.match(runtime.text, /sanitizer/);

  const crashed = endMessage({ ...end, exitCode: 101 });
  assert.equal(crashed.level, "error");
  assert.match(crashed.text, /exit code 101/);
  assert.ok(crashed.actions.includes("Show Terminal"));
});
