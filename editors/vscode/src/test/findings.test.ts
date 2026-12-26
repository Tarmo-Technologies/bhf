// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";

import {
  codeLensDescriptors,
  diagnosticDescriptors,
  type BhfFinding,
} from "../findings";
import type { FindingFolder } from "../places";

const folder: FindingFolder = {
  root: "/work/project",
  realRoot: "/work/project",
  exists: () => true,
  fuzzedBy: () => undefined,
};

const finding: BhfFinding = {
  id: "F-0001-alpha",
  severity: "high",
  classification: "swallowed_predefined",
  signature: "aabbccdd",
  exception: {
    handler: {
      file: "src/pkg.adb",
      line: 5,
      col: 7,
    },
    last_breadcrumb: {
      file: "src/pkg.adb",
      line: 3,
      col: 2,
    },
  },
  generated_repro_ada: "F-0001-alpha/repro.adb",
  replay: {
    command: "bhf replay --finding F-0001-alpha",
  },
};

test("diagnosticDescriptors maps a finding to a workspace source diagnostic", () => {
  const diagnostics = diagnosticDescriptors([finding], folder);

  assert.equal(diagnostics.length, 1);
  assert.equal(diagnostics[0].file, "/work/project/src/pkg.adb");
  assert.deepEqual(diagnostics[0].range, {
    start: { line: 4, character: 6 },
    end: { line: 4, character: 7 },
  });
  assert.equal(diagnostics[0].severity, "error");
  assert.equal(diagnostics[0].source, "bhf");
  assert.match(diagnostics[0].message, /F-0001-alpha/);
  assert.match(diagnostics[0].message, /swallowed_predefined/);
  assert.match(diagnostics[0].message, /aabbccdd/);
});

test("diagnosticDescriptors prefers actionability fix location", () => {
  const diagnostics = diagnosticDescriptors(
    [
      {
        ...finding,
        actionability: {
          verdict: "real_reachable",
          confidence: "high",
          fix_location: {
            path: "src/fix.adb",
            line: 42,
            col: 4,
            reason: "explicit_raise_site",
          },
        },
      },
    ],
    folder,
  );

  assert.equal(diagnostics[0].file, "/work/project/src/fix.adb");
  assert.deepEqual(diagnostics[0].range.start, { line: 41, character: 3 });
  assert.match(diagnostics[0].message, /real_reachable/);
  assert.match(diagnostics[0].message, /high/);
});

test("diagnosticDescriptors falls back to last breadcrumb when no handler exists", () => {
  const diagnostics = diagnosticDescriptors(
    [
      {
        ...finding,
        exception: {
          last_breadcrumb: {
            file: "src/pkg.adb",
            line: 3,
            col: 2,
          },
        },
      },
    ],
    folder,
  );

  assert.deepEqual(diagnostics[0].range, {
    start: { line: 2, character: 1 },
    end: { line: 2, character: 2 },
  });
});

test("a finding whose column is not known marks its whole line", () => {
  const exception = { handler: { file: "src/pkg.adb", line: 5 } };
  const [{ range }] = diagnosticDescriptors([{ ...finding, exception }], folder);

  assert.deepEqual(range, {
    start: { line: 4, character: 0 },
    end: { line: 4, character: Number.MAX_VALUE },
  });
});

test("a problem says first what went wrong", () => {
  const signature = "b87d647f".repeat(8);
  const handler = { file: "src/parse.c", line: 9 };
  const crash = { id: "F-0001-b87d647f", classification: "unhandled", signature };
  const actionability = {
    cwe_name: "Heap-based Buffer Overflow",
    verdict: "likely_reachable",
    confidence: "medium",
  };
  const name = "ASAN_HEAP_BUFFER_OVERFLOW";
  const cases: [record: BhfFinding, expected: string][] = [
    [
      { ...crash, exception: { name, handler }, actionability },
      `Heap-based Buffer Overflow: ${name}, unhandled, likely_reachable, medium confidence, ${crash.id}, ${signature}`,
    ],
    [{ ...crash, exception: { name, handler } }, `${name}: unhandled, ${crash.id}, ${signature}`],
    [{ id: crash.id, exception: { handler } }, `BHF finding: ${crash.id}`],
  ];
  for (const [record, expected] of cases) {
    assert.equal(diagnosticDescriptors([record], folder)[0].message, expected);
  }
});

test("a finding has actions to replay, minimize and delete it, and to open its reproducer", () => {
  const diagnostics = diagnosticDescriptors([finding], folder);
  assert.deepEqual(codeLensDescriptors(diagnostics, "/work/project/src/other.adb"), []);
  const lenses = codeLensDescriptors(diagnostics, "/work/project/src/pkg.adb");

  assert.deepEqual(
    lenses.map((lens) => lens.title),
    ["Replay this finding", "Minimize", "Open repro.adb", "Delete"],
  );
  assert.deepEqual(
    lenses.map((lens) => lens.command),
    [
      "bhf.replayFinding",
      "bhf.minimizeFinding",
      "bhf.openReproducer",
      "bhf.deleteFinding",
    ],
  );
  assert.deepEqual(lenses[0].range.start, { line: 4, character: 6 });
  assert.equal(lenses[0].findingId, "F-0001-alpha");
});

test("a finding has the severity that the reports of bhf give it", () => {
  const cases: [impact: string | undefined, severity: string | undefined, expected: string][] = [
    ["critical", undefined, "error"],
    ["high", "low", "error"],
    ["medium", "high", "warning"],
    ["low", undefined, "information"],
    ["unknown", "HIGH", "error"],
    [undefined, "informational", "information"],
    [undefined, "unknown", "warning"],
    [undefined, undefined, "warning"],
  ];
  for (const [impact, severity, expected] of cases) {
    const [diagnostic] = diagnosticDescriptors(
      [{ ...finding, severity, actionability: impact ? { impact } : undefined }],
      folder,
    );
    assert.equal(diagnostic.severity, expected, `impact ${impact}, severity ${severity}`);
  }
});

test("on Windows the actions show in a file that the editor spells in another case", () => {
  const diagnostics = diagnosticDescriptors(
    [{ id: "F-0000-aa", target: { source_path: "C:/Lib/Src/a.c", line: 3 } }],
    { ...folder, root: "c:\\work", realRoot: "C:\\work" },
    path.win32,
  );
  const lenses = codeLensDescriptors(diagnostics, "c:\\lib\\src\\a.c", path.win32);
  assert.deepEqual(
    lenses.map(({ title, findingId, range }) => [title, findingId, range.start.line]),
    ["Replay this finding", "Minimize", "Delete"].map((title) => [title, "F-0000-aa", 2]),
  );
});
