// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";

import {
  functionFiles,
  targetFiles,
  targetsAtCursor,
  type SourceSymbol,
} from "../targets";

const MODULE = 1;
const NAMESPACE = 2;
const CLASS = 4;
const METHOD = 5;
const FUNCTION = 11;
const VARIABLE = 12;
const CONSTANT = 13;

/** A symbol over the lines `first..last`, with those inside it. */
function symbol(
  name: string,
  kind: number,
  first: number,
  last: number,
  children: SourceSymbol[] = [],
): SourceSymbol {
  return {
    name,
    kind,
    range: { start: { line: first, character: 0 }, end: { line: last, character: 80 } },
    children,
  };
}

function atLine(
  file: string,
  line: number,
  symbols: SourceSymbol[] | undefined,
  word?: string,
  textBefore = "",
): string[] {
  return targetsAtCursor({
    file,
    position: { line, character: 4 },
    symbols,
    word,
    textBefore: () => textBefore,
  });
}

test("the function around the cursor wins over the word at it", () => {
  const symbols = [symbol("parse", FUNCTION, 0, 9), symbol("store", FUNCTION, 10, 20)];
  assert.deepEqual(atLine("a.c", 12, symbols, "memcpy"), ["store"]);
});

test("the parameters and types that a language extension shows are not in the name", () => {
  const at = (file: string, name: string, kind = METHOD) =>
    atLine(file, 1, [symbol(name, kind, 0, 9)]);
  assert.deepEqual(at("a.c", "parse(const uint8_t *, size_t)"), ["parse"]);
  assert.deepEqual(at("a.cpp", "Codec::operator()(int)"), ["Codec::operator()"]);
  assert.deepEqual(at("a.cpp", "Codec::operator<(const Codec &)"), ["Codec::operator<"]);
  assert.deepEqual(at("a.java", "decode(byte[], int) : int"), ["decode"]);
  assert.deepEqual(at("a.cs", "Decode<T>(byte[] data)"), ["Decode"]);
  assert.deepEqual(at("a.go", "(*Codec).Decode"), ["Decode"]);
  assert.deepEqual(at("a.go", "(Codec[T]).Decode"), ["Decode"]);
  assert.deepEqual(at("a.rb", "self.load"), ["load"]);
});

test("a method carries the innermost class, not the namespace", () => {
  const inNamespace = [
    symbol("net", NAMESPACE, 0, 40, [
      symbol("Outer", CLASS, 1, 30, [
        symbol("Codec", CLASS, 2, 20, [symbol("decode(int)", METHOD, 3, 6)]),
      ]),
      symbol("checksum(int)", FUNCTION, 31, 39),
    ]),
  ];
  assert.deepEqual(atLine("a.cpp", 4, inNamespace), ["Codec::decode"]);
  assert.deepEqual(atLine("a.cpp", 35, inNamespace), ["checksum"]);
});

test("a Ruby module owns the functions in it", () => {
  const symbols = [symbol("Wire", MODULE, 0, 9, [symbol("self.load", METHOD, 1, 3)])];
  assert.deepEqual(atLine("a.rb", 2, symbols), ["Wire#load", "Wire.load"]);
});

test("a function inside a function gives the outer one, which can be called", () => {
  const symbols = [
    symbol("parse", FUNCTION, 0, 20, [
      symbol("Reader", CLASS, 2, 10, [symbol("next", METHOD, 3, 5)]),
      symbol("helper", FUNCTION, 11, 15),
    ]),
  ];
  assert.deepEqual(atLine("a.py", 4, symbols), ["parse"]);
  assert.deepEqual(atLine("a.py", 12, symbols), ["parse"]);
});

test("an anonymous function gives way to the named one in it", () => {
  const symbols = [
    symbol("<function>", FUNCTION, 0, 20, [symbol("parse", FUNCTION, 2, 10)]),
  ];
  assert.deepEqual(atLine("a.js", 4, symbols), ["parse"]);
});

test("a function kept in a constant or an object literal is found", () => {
  assert.deepEqual(atLine("a.ts", 1, [symbol("scan", CONSTANT, 0, 3)], "data"), ["scan"]);
  const literal = [symbol("exports", VARIABLE, 0, 9, [symbol("parse", METHOD, 1, 3)])];
  assert.deepEqual(atLine("a.js", 2, literal), ["parse"]);
});

test("a list of symbols without nesting works too", () => {
  const symbols = [symbol("Codec", CLASS, 0, 20), symbol("decode", METHOD, 2, 6)];
  assert.deepEqual(atLine("a.py", 4, symbols), ["Codec.decode"]);
});

test("the word at the cursor is the function when no symbol is around it", () => {
  assert.deepEqual(atLine("a.c", 5, undefined, "parse"), ["parse"]);
  assert.deepEqual(atLine("a.cpp", 5, [], "Codec::decode"), ["Codec::decode"]);
  assert.deepEqual(atLine("a.lua", 5, [], "M:decode"), ["M:decode"]);
  assert.deepEqual(atLine("a.cpp", 5, [symbol("net", NAMESPACE, 0, 9)], "decode"), ["decode"]);
  assert.deepEqual(atLine("a.c", 5, [symbol("parse", FUNCTION, 7, 9)]), []);
});

test("a PHP function carries the last namespace before the cursor", () => {
  const text = "<?php\nnamespace Acme\\Old;\nfunction x() {}\n  namespace Acme\\Wire {\n";
  assert.deepEqual(atLine("a.php", 5, [symbol("parse", FUNCTION, 4, 9)], undefined, text), [
    "Acme\\Wire\\parse",
  ]);
  assert.deepEqual(atLine("a.php", 5, undefined, "parse", "<?php\n// namespace X;\n"), ["parse"]);
});

test("the targets of an Ada body are looked for in its specification too", () => {
  const specs = new Set(["src/wire.ads", "SRC/WIRE.ADS"]);
  const exists = (file: string) => specs.has(file);
  assert.deepEqual(targetFiles("src/wire.adb", exists), ["src/wire.adb", "src/wire.ads"]);
  assert.deepEqual(targetFiles("SRC/WIRE.ADB", exists), ["SRC/WIRE.ADB", "SRC/WIRE.ADS"]);
  assert.deepEqual(targetFiles("src/main.adb", exists), ["src/main.adb"]);
  assert.deepEqual(targetFiles("src/parse.c", exists), ["src/parse.c"]);
});

test("a function declared in a header is looked for in every file", () => {
  const exists = () => false;
  assert.deepEqual(functionFiles("include/parse.h", exists), []);
  assert.deepEqual(functionFiles("include/parse.HPP", exists), []);
  assert.deepEqual(functionFiles("src/parse.c", exists), ["src/parse.c"]);
});
