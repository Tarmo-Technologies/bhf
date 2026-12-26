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
  files?: string[];
}

/** The place of a finding as `file:line:column`, or as `file:line` when that is all that is known. */
function place(finding: Partial<BhfFinding>, { root, realRoot = root, files = [] }: Case): string {
  const paths = root.startsWith("/") ? path.posix : path.win32;
  const exists = (file: string) => files.includes(file);
  const found = placeOf({ id: "F-0000-aa", ...finding }, { root, realRoot, exists }, paths);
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

test("only files of the folder are looked for", () => {
  const looked: string[] = [];
  const exists = (file: string) => looked.push(file) > 0;
  const target = { source_path: "\\\\evil\\share\\Frame.java", line: 2 };
  for (const file of ["Frame.java", "..\\..\\x.c"]) {
    placeOf(
      { id: "F-0000-aa", target, ...fixAt(file) },
      { root: WINDOWS, realRoot: WINDOWS, exists: (name) => exists(name) && false },
      path.win32,
    );
  }
  assert.deepEqual(looked, ["c:\\Work\\demo\\Frame.java"]);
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
