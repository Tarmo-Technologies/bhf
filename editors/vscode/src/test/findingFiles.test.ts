// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdirSync, renameSync, symlinkSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import { project } from "./fakeBhf";
import { readFindings } from "../findingFiles";

test("the findings are read from their records", async () => {
  const findings = project({
    "F-0001-bb/finding.json": JSON.stringify({ id: "F-0001-bb", classification: "unhandled" }),
    "F-0000-aa/finding.json": JSON.stringify({ signature: "aa" }),
    "F-0000-aa/repro.adb": "",
  });
  assert.deepEqual(await readFindings(findings), [
    { id: "F-0000-aa", signature: "aa", generated_repro_ada: path.join("F-0000-aa", "repro.adb") },
    { id: "F-0001-bb", classification: "unhandled" },
  ]);
});

test("what is not a record is left out", async () => {
  const elsewhere = project({ "finding.json": JSON.stringify({ id: "F-0009-link" }) });
  const findings = project({
    "F-0000-aa/finding.json": JSON.stringify({ id: "F-0000-aa" }),
    "F-0001-half/finding.json": '{"id": "F-0001-ha',
    "F-0002-list/finding.json": "[]",
    "F-0003-null/finding.json": "null",
    "F-0004-empty/testcase.bin": "",
    "finding.json": JSON.stringify({ id: "F-0005-file" }),
  });
  symlinkSync(elsewhere, path.join(findings, "F-0006-link"));
  mkdirSync(path.join(findings, "F-0007-link"));
  symlinkSync(
    path.join(elsewhere, "finding.json"),
    path.join(findings, "F-0007-link", "finding.json"),
  );
  assert.deepEqual((await readFindings(findings)).map(({ id }) => id), ["F-0000-aa"]);
});

test("more records than fit in memory are refused, not cut off in silence", async () => {
  const record = JSON.stringify({ id: "F-0000-aa", text: "x".repeat(1000) });
  const findings = project({ "F-0000-aa/finding.json": record, "F-0001-bb/finding.json": record });
  assert.equal((await readFindings(findings, 2 * record.length)).length, 2);
  await assert.rejects(readFindings(findings, 2 * record.length - 1), /larger than/);
});

test("a directory that cannot be read is an error", async () => {
  const root = project({ "a/finding.json": "{}" });
  renameSync(path.join(root, "a"), path.join(root, "b"));
  await assert.rejects(readFindings(path.join(root, "a")), /ENOENT/);
});
