// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import { SOURCE_EXTENSIONS, isFuzzable, targetNames } from "../languages";

const extensionRoot = path.join(__dirname, "..", "..");

function manifest(): any {
  return JSON.parse(readFileSync(path.join(extensionRoot, "package.json"), "utf8"));
}

/** The file extensions in the first column of the table of languages in the docs. */
function documentedExtensions(): string[] {
  const page = path.join(extensionRoot, "..", "..", "docs", "site", "auto.md");
  const rows = readFileSync(page, "utf8").match(/^\| `\.\w+`[^|]*\|/gm) ?? [];
  const extensions = rows.flatMap((row) => row.match(/\.\w+/g) ?? []);
  return [...new Set(extensions.map((extension) => extension.toLowerCase()))].sort();
}

test("the languages are the ones that bhf auto documents", () => {
  assert.ok(documentedExtensions().length > 30);
  assert.deepEqual([...SOURCE_EXTENSIONS].sort(), documentedExtensions());
});

test("the context menus offer the fuzz commands on the files that bhf reads", () => {
  const { menus } = manifest().contributes;
  const items = [...menus["explorer/context"], ...menus["editor/context"]];
  assert.deepEqual(
    items.map((item: { command: string }) => item.command),
    ["bhf.fuzzFile", "bhf.fuzzFile", "bhf.fuzzFunction"],
  );
  for (const item of items) {
    const [, source, flags] = /resourceExtname =~ \/(.+)\/(\w*)$/.exec(item.when) ?? [];
    const offered = new RegExp(source, flags);
    for (const extension of SOURCE_EXTENSIONS) {
      assert.match(extension, offered);
      assert.match(extension.toUpperCase(), offered);
    }
    for (const other of ["", ".md", ".json", ".cmake", ".hs", ".pyc", ".adb.bak"]) {
      assert.doesNotMatch(other, offered);
    }
  }
});

test("a file is fuzzable by its extension in any case", () => {
  assert.ok(isFuzzable("src/parse.c"));
  assert.ok(isFuzzable("SRC/SOLVER.F90"));
  assert.ok(isFuzzable("C:\\work\\Decoder.cs"));
  assert.ok(!isFuzzable("README.md"));
  assert.ok(!isFuzzable("Makefile"));
});

test("a function gets the names that bhf auto lists it under", () => {
  const names = (file: string, name: string, owner?: string, namespace?: string) =>
    targetNames(file, { name, owner, namespace });

  assert.deepEqual(names("a.c", "parse"), ["parse"]);
  assert.deepEqual(names("a.cpp", "decode", "Codec"), ["Codec::decode"]);
  assert.deepEqual(names("a.cpp", "Codec::decode", "Codec"), ["Codec::decode"]);
  assert.deepEqual(names("a.cs", "Decode", "Parser"), ["Parser.Decode"]);
  assert.deepEqual(names("a.py", "decode", "Codec"), ["Codec.decode"]);
  assert.deepEqual(names("a.ts", "decode", "Codec"), ["Codec#decode", "Codec.decode"]);
  assert.deepEqual(names("a.js", "parse"), ["parse"]);
  assert.deepEqual(names("a.rb", "decode", "Codec"), ["Codec#decode", "Codec.decode"]);
  assert.deepEqual(names("a.php", "decode", "Codec", "Acme\\Wire"), [
    "Acme\\Wire\\Codec#decode",
    "Acme\\Wire\\Codec::decode",
  ]);
  assert.deepEqual(names("a.php", "parse", undefined, "Acme"), ["Acme\\parse"]);
  assert.deepEqual(names("a.php", "parse"), ["parse"]);
  assert.deepEqual(names("a.lua", "M:decode"), ["M:decode"]);
  for (const file of ["a.rs", "a.go", "a.java", "a.adb", "a.f90", "a.pm", "a.cob"]) {
    assert.deepEqual(names(file, "decode", "Codec"), ["decode"], file);
  }
});
