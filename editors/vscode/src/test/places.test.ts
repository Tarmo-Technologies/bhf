// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";

import type { BhfFinding } from "../findings";
import { placeOf } from "../places";

const LINUX = "/work/demo";
const WINDOWS = "c:\\Work\\demo";

interface Case {
  root: string;
  realRoot?: string;
  /** The files that there are; without them every file is there. */
  files?: string[];
  /** The function that each harness fuzzes. */
  harnesses?: Record<string, { source_path: string; line: number }>;
}

/** The place of a finding as `file:line:column`, or as `file:line` when that is all that is known. */
function place(
  finding: Partial<BhfFinding>,
  { root, realRoot = root, files, harnesses = {} }: Case,
): string {
  const paths = root.startsWith("/") ? path.posix : path.win32;
  const folder = {
    root,
    realRoot,
    exists: (file: string) => files?.includes(file) ?? true,
    fuzzedBy: (harness: string) => harnesses[harness],
  };
  const found = placeOf({ id: "F-0000-aa", ...finding }, folder, paths);
  return found ? [found.file, found.line, found.column ?? []].flat().join(":") : "none";
}

function fixAt(file: string): Partial<BhfFinding> {
  return { actionability: { fix_location: { path: file, line: 25, reason: "exception_source" } } };
}

test("a path of bhf leads to the file as the editor names it", () => {
  const cases: [file: string, root: string, expected: string, realRoot?: string][] = [
    ["/work/demo/src/a.c", LINUX, "/work/demo/src/a.c"],
    ["src/a.c", LINUX, "/work/demo/src/a.c"],
    ["./src/../src/a.c", LINUX, "/work/demo/src/a.c"],
    ["/usr/include/a.h", LINUX, "/usr/include/a.h"],
    ["/work/demo2/a.c", LINUX, "/work/demo2/a.c"],
    ["..a/b.c", LINUX, "/work/demo/..a/b.c"],
    // bhf resolves symbolic links, the editor does not.
    ["/data/real/src/a.c", "/home/link", "/home/link/src/a.c", "/data/real"],

    ["C:\\Work\\demo\\src\\a.c", WINDOWS, "c:\\Work\\demo\\src\\a.c"],
    ["C:/Work/demo/src/a.c", WINDOWS, "c:\\Work\\demo\\src\\a.c"],
    ["c:\\work\\DEMO\\src\\a.c", WINDOWS, "c:\\Work\\demo\\src\\a.c"],
    ["\\\\?\\C:\\Work\\demo\\src\\a.c", WINDOWS, "c:\\Work\\demo\\src\\a.c"],
    ["src\\a.c", WINDOWS, "c:\\Work\\demo\\src\\a.c"],
    ["src/a.c", WINDOWS, "c:\\Work\\demo\\src\\a.c"],
    ["D:\\lib\\a.h", WINDOWS, "D:\\lib\\a.h"],
    ["\\\\srv\\code\\demo\\a.c", "\\\\srv\\code\\demo", "\\\\srv\\code\\demo\\a.c"],
    ["\\\\?\\UNC\\srv\\code\\demo\\a.c", "\\\\srv\\code\\demo", "\\\\srv\\code\\demo\\a.c"],
    ["\\\\?\\UNC\\srv\\code\\demo\\a.c", "z:\\demo", "z:\\demo\\a.c", "\\\\srv\\code\\demo"],
  ];
  for (const [file, root, expected, realRoot] of cases) {
    assert.equal(place(fixAt(file), { root, realRoot }), `${expected}:25`, file);
  }
});

test("a finding without a line to fix is shown at the function that was fuzzed", () => {
  const target = { source_path: "/work/demo/src/parse.c", line: 5, subprogram: "parse" };
  assert.equal(place({ target }, { root: LINUX }), "/work/demo/src/parse.c:5");
  // Without a source line, the location names a function in the place of the file.
  const fix = { path: "memcpy", reason: "sink_frame_no_source" };
  assert.equal(
    place({ target, actionability: { fix_location: fix } }, { root: LINUX }),
    "/work/demo/src/parse.c:5",
  );
  assert.equal(place({}, { root: LINUX }), "none");
});

test("a file without its directory is the one next to the source that was fuzzed", () => {
  const target = { source_path: "/work/demo/src/com/x/Frame.java", line: 2 };
  const finding = (file: string) => ({ target, ...fixAt(file) });
  const files = ["/work/demo/src/com/x/Frame.java", "/work/demo/src/com/x/Codec.java"];
  const demo = { root: LINUX, files };
  assert.equal(place(finding("Codec.java"), demo), "/work/demo/src/com/x/Codec.java:25");
  // A file of the runtime, or of a package that the record does not tell.
  assert.equal(place(finding("String.java"), demo), "/work/demo/src/com/x/Frame.java:2");

  const windows = {
    target: { source_path: "C:\\Work\\demo\\src\\Frame.java", line: 2 },
    ...fixAt("Frame.java"),
  };
  assert.equal(
    place(windows, { root: WINDOWS, files: ["c:\\Work\\demo\\src\\Frame.java"] }),
    "c:\\Work\\demo\\src\\Frame.java:25",
  );
});

/** A crash in `file` while the function in `source` is fuzzed, as bhf records it for Java. */
function javaCrash(source: string, file: string, line: number, inFunction: string) {
  return {
    target: { source_path: source, line: 3 },
    actionability: {
      fix_location: { path: file, line, reason: "sanitizer_top_non_runtime_frame" },
      sink: { file, line, function: inFunction },
    },
  };
}

test("a Java file is the one in the package of the function that failed", () => {
  const java = "/work/demo/app/src/main/java";
  const files = ["com/x/Codec.java", "com/x/Arrays.java", "com/x/Api.java", "com/y/Codec.java"].map(
    (file) => `${java}/${file}`,
  );
  const demo = { root: LINUX, files };
  const crash = (file: string, line: number, inFunction: string) =>
    place(javaCrash(`${java}/com/x/Codec.java`, file, line, inFunction), demo);

  assert.equal(crash("Codec.java", 9, "com.y.Codec.table"), `${java}/com/y/Codec.java:9`);
  assert.equal(crash("Codec.java", 9, "com.y.Codec$Inner.<init>"), `${java}/com/y/Codec.java:9`);
  assert.equal(crash("Codec.java", 5, "com.x.Codec.decode"), `${java}/com/x/Codec.java:5`);
  // Not the file of the same name next to the fuzzed one: this one is in the runtime.
  assert.equal(
    crash("Arrays.java", 3821, "java.base/java.util.Arrays.copyOf"),
    `${java}/com/x/Codec.java:3`,
  );

  const windows = javaCrash("C:\\Work\\demo\\src\\com\\x\\Api.java", "Table.java", 4, "com.y.Table.read");
  assert.equal(
    place(windows, { root: WINDOWS, files: ["c:\\Work\\demo\\src\\com\\y\\Table.java"] }),
    "c:\\Work\\demo\\src\\com\\y\\Table.java:4",
  );
});

test("a Java class without a package is next to the source that was fuzzed", () => {
  const files = ["/work/demo/src/Api.java", "/work/demo/src/Table.java"];
  const crash = javaCrash("/work/demo/src/Api.java", "Table.java", 4, "Table.read");
  assert.equal(place(crash, { root: LINUX, files }), "/work/demo/src/Table.java:4");
});

test("a COBOL finding is shown at the line that failed, not at the program", () => {
  const finding = {
    target: { source_path: "/work/demo/WIRE.cob", line: 2 },
    exception: { source_file: "/work/demo/WIRE.cob", source_line: 13 },
  };
  assert.equal(place(finding, { root: LINUX }), "/work/demo/WIRE.cob:13");
});

test("a finding of the static analyzer is shown where it is, not where its data comes from", () => {
  const location = { path: "/work/demo/copy.c", line: 30 };
  const finding = {
    target: { source_path: "/work/demo/copy.c", line: 30, location },
    exception: { source_file: "/work/demo/read.c", source_line: 4 },
  };
  assert.equal(place(finding, { root: LINUX }), "/work/demo/copy.c:30");
});

test("the raise of an Ada exception and the sink are places too", () => {
  const target = { source_path: "/work/demo/src/wire.ads", line: 3 };
  const raised = { target, exception: { explicit_raise: { file: "src/wire.adb", line: 12, col: 7 } } };
  assert.equal(place(raised, { root: LINUX }), "/work/demo/src/wire.adb:12:7");
  const reached = { target, actionability: { sink: { file: "src/wire.adb", line: 14 } } };
  assert.equal(place(reached, { root: LINUX }), "/work/demo/src/wire.adb:14");
});

test("a finding without a place of its own is shown at the function that its harness fuzzes", () => {
  const files = ["/work/demo/src/table.c"];
  const harnesses = { "H-C0007-5B40C859": { source_path: "/work/demo/src/table.c", line: 7 } };
  const demo = { root: LINUX, files, harnesses };
  assert.equal(place({ harness_id: "H-C0007-5B40C859" }, demo), "/work/demo/src/table.c:7");
  // The record of two builds that differ has the harness in the place of the source.
  const differs = {
    harness_id: "H-C0007-5B40C859",
    target: { source_path: "H-C0007-5B40C859", line: 0 },
  };
  assert.equal(place(differs, demo), "/work/demo/src/table.c:7");
  assert.equal(place(differs, { root: LINUX, files }), "none");
  assert.equal(place({ harness_id: "H-C0009-00000000" }, demo), "none");
});

test("a file that is gone gives way to one that is there", () => {
  const finding = { ...fixAt("/work/demo/src/old.c"), target: { source_path: "/work/demo/a.c", line: 7 } };
  assert.equal(place(finding, { root: LINUX, files: ["/work/demo/a.c"] }), "/work/demo/a.c:7");
  // A record from another system still says what it is about.
  const harnesses = { "H-C0007-5B40C859": { source_path: "/work/demo/a.c", line: 7 } };
  assert.equal(
    place({ ...finding, harness_id: "H-C0007-5B40C859" }, { root: LINUX, files: [], harnesses }),
    "/work/demo/src/old.c:25",
  );
});

test("only files of the folder are looked for", () => {
  const looked: string[] = [];
  const target = { source_path: "\\\\evil\\share\\Frame.java", line: 2 };
  const folder = {
    root: WINDOWS,
    realRoot: WINDOWS,
    exists: (file: string) => {
      looked.push(file);
      return false;
    },
    fuzzedBy: () => target,
  };
  for (const file of ["Frame.java", "..\\..\\x.c", "\\\\evil\\share\\x.c"]) {
    placeOf({ id: "F-0000-aa", target, ...fixAt(file) }, folder, path.win32);
  }
  placeOf(
    { id: "F-0000-aa", ...javaCrash(target.source_path, "Frame.java", 2, "com.x.Frame.read") },
    folder,
    path.win32,
  );
  assert.deepEqual([...new Set(looked)], [
    "c:\\Work\\demo\\Frame.java",
    "c:\\Work\\demo\\com\\x\\Frame.java",
  ]);
});

test("the column of the report counts for the same line only", () => {
  const at = (line: number) => ({
    ...fixAt("/work/demo/src/a.c"),
    exception: { location: { file: "/work/demo/src/a.c", line, column: 17 } },
  });
  assert.equal(place(at(25), { root: LINUX }), "/work/demo/src/a.c:25:17");
  assert.equal(place(at(24), { root: LINUX }), "/work/demo/src/a.c:25");
});

test("a record with values of other types does no harm", () => {
  const broken = {
    actionability: { fix_location: { path: 5, line: "x" } },
    exception: { handler: null, location: { file: "", line: 2 } },
    target: { source_path: "/work/demo/a.c", line: -4 },
  } as unknown as Partial<BhfFinding>;
  assert.equal(place(broken, { root: LINUX }), "/work/demo/a.c:1");
});
