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
  workDirProblem,
  type FuzzConfig,
  type RunEnd,
} from "../fuzz";

const config: FuzzConfig = {
  cliPath: "bhf",
  workDir: "bhf_work",
  perTargetTime: null,
  campaignTime: null,
  engine: "",
  sanitizers: [],
  jobs: null,
  vscodeConfig: "",
  extraArgs: [],
};
const everything = { what: "demo", files: [], targets: [] };

test("a workspace run is bhf auto on the folder with its work directory", () => {
  assert.deepEqual(buildFuzzProcess(everything, config), {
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

test("each setting becomes arguments of its own, and an empty one none", () => {
  const settings = {
    ...config,
    workDir: "/tmp/my work",
    perTargetTime: 30,
    campaignTime: 600,
    engine: "builtin,afl++",
    sanitizers: ["asan", "ubsan"],
    jobs: 2,
    vscodeConfig: "Win32 Debug",
    extraArgs: ["--include-dir", "tools", "--languages=c,cpp", "a b; echo $HOME"],
  };
  assert.deepEqual(buildFuzzProcess({ ...everything, targets: ["parse"] }, settings).args, [
    "auto", ".",
    "--work-dir", "/tmp/my work",
    "--per-target-time", "30",
    "--campaign-time", "600",
    "--engine", "builtin,afl++",
    "--sanitizers", "asan,ubsan",
    "--jobs", "2",
    "--vscode-config", "Win32 Debug",
    "--target", "parse",
    "--include-dir", "tools", "--languages=c,cpp", "a b; echo $HOME",
  ]);
});

test("a name from the project with a variable in it is refused, as the editor would run it", () => {
  const name = "${command:workbench.action.quit}";
  assert.throws(() => buildFuzzProcess({ ...everything, files: [`${name}.c`] }, config), /command:/);
  assert.throws(() => buildFuzzProcess({ ...everything, targets: [name] }, config), /command:/);
  assert.throws(() => buildFuzzProcess(everything, { ...config, workDir: name }), /command:/);
  const extraArgs = ["--seed-dir", "${workspaceFolder}/seeds"];
  assert.deepEqual(buildFuzzProcess(everything, { ...config, extraArgs }).args.slice(-2), extraArgs);
});

test("a list setting that is one string is refused instead of taken apart", () => {
  for (const name of ["extraArgs", "sanitizers"] as const) {
    for (const value of ["--force --jobs 2", [1], null]) {
      const settings = { ...config, [name]: value } as unknown as FuzzConfig;
      assert.throws(() => buildFuzzProcess(everything, settings), new RegExp(`bhf\\.${name}`));
    }
  }
});

test("a work directory that holds the folder is refused, as bhf would scan its results", () => {
  const refused = (paths: typeof path.posix, root: string, workDir: string) =>
    workDirProblem(root, workDir, paths) !== undefined;

  for (const workDir of ["/work/demo", "/work/demo/", "/work", "/"]) {
    assert.ok(refused(path.posix, "/work/demo", workDir), workDir);
  }
  for (const workDir of ["/work/demo/bhf_work", "/work/demo-fuzz", "/tmp", "/work/other", "/work/demo/..x"]) {
    assert.ok(!refused(path.posix, "/work/demo", workDir), workDir);
  }
  for (const workDir of ["c:\\Work\\Demo", "C:\\work", "C:\\"]) {
    assert.ok(refused(path.win32, "c:\\work\\demo", workDir), workDir);
  }
  for (const workDir of ["C:\\work\\demo\\bhf_work", "D:\\fuzz", "\\\\server\\fuzz"]) {
    assert.ok(!refused(path.win32, "c:\\work\\demo", workDir), workDir);
  }
});

test("a file name that starts with a dash is not taken for an option", () => {
  const selection = { what: "-o.c", files: ["-o.c"], targets: [] };
  assert.deepEqual(buildFuzzProcess(selection, config).args.slice(-2), ["--target-file", "./-o.c"]);
});

test("the report of a run that was cut off comes from its work directory", () => {
  assert.deepEqual(buildReportProcess("/opt/bhf", "out dir"), {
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
  areShown: true,
  withoutPlace: 0,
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

test("findings that the Problems panel does not show are not left unexplained", () => {
  const { text, actions } = endMessage({ ...end, after: ["F-1"], areShown: false });
  assert.match(text, /: 1 finding\. The Problems panel shows .* bhf\.findingsDir/);
  assert.deepEqual(actions, ["Open Report", "Open Settings"]);
  assert.equal(endMessage({ ...end, areShown: false }).text, endMessage(end).text);
});

test("findings without a place are said to be in the report only", () => {
  const after = ["F-1", "F-2", "F-3"];
  const some = endMessage({ ...end, after, withoutPlace: 1 });
  assert.match(some.text, /: 3 findings\. 1 of them has no place .* only the report shows it\.$/);
  assert.deepEqual(some.actions, ["Open Report", "Show Problems"]);

  const none = endMessage({ ...end, after, withoutPlace: 3 });
  assert.match(none.text, /: 3 findings\. 3 of them have no place .* only the report shows them\.$/);
  assert.deepEqual(none.actions, ["Open Report"]);

  const only = endMessage({ ...end, after: ["F-1"], withoutPlace: 1 });
  assert.match(only.text, /: 1 finding\. It has no place .* only the report shows it\.$/);
  assert.deepEqual(only.actions, ["Open Report"]);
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
  assert.match(nothingRan.text, /could not build or run any target in src\/parse\.c.*terminal says/);
  assert.deepEqual(nothingRan.actions, ["Show Terminal", "Open Report"]);

  const refused = endMessage({ ...end, exitCode: 2 });
  assert.equal(refused.level, "warning");
  assert.match(refused.text, /no target for src\/parse\.c.*refused.*terminal says/);
  assert.deepEqual(refused.actions, ["Show Terminal", "Open Settings"]);

  const runtime = endMessage({ ...end, exitCode: 3 });
  assert.equal(runtime.level, "warning");
  assert.match(runtime.text, /bhf\.sanitizers to none/);

  const crashed = endMessage({ ...end, exitCode: 101 });
  assert.equal(crashed.level, "error");
  assert.match(crashed.text, /exit code 101/);
  assert.ok(crashed.actions.includes("Show Terminal"));
});
