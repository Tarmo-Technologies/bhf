// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import test from "node:test";

import {
  buildListProcess,
  displayName,
  exactTarget,
  findListed,
  parseListing,
  type ListedFunction,
} from "../listing";
import type { FunctionAtCursor } from "../targets";

/** Functions by name, each with its line. */
function listing(functions: Record<string, number>): ListedFunction[] {
  return Object.entries(functions).map(([name, line]) => ({ name, line }));
}

/** A function with its symbol over the lines `first..last` and its name in the line `named`. */
function around(name: string, first: number, named: number, last: number): FunctionAtCursor {
  return { name, lines: { first, last }, head: { first, last: named } };
}

/** A word that may be the name of a function. */
function word(name: string, line: number): FunctionAtCursor {
  return { name, lines: { first: line, last: line } };
}

test("every function of the one file is asked for", () => {
  assert.deepEqual(buildListProcess("/opt/bhf", "src/a.c"), {
    executable: "/opt/bhf",
    args: ["list", "targets", "src/a.c", "--format", "json", "--top", "1000000"],
  });
  assert.equal(buildListProcess("/opt/bhf", "-a.c").args[2], "./-a.c");
});

test("the lines of the listing are counted as the editor does", () => {
  const text = `[
  {
    "file": "a.c",
    "target": { "harness_id": "H-C0001-5B40C859", "language": "c", "line": 1, "name": "parse", "score": 75 }
  }
]`;
  assert.deepEqual(parseListing(text), [{ name: "parse", line: 0 }]);
  assert.throws(() => parseListing("FILE  HARNESS_ID"));
  assert.throws(() => parseListing('{"targets": []}'));
});

test("the function is the one of its name in its lines", () => {
  const listed = listing({ "net::decode": 30, decode: 3, "Frame::decode(int)": 12, scan: 13 });
  const found = (fn: FunctionAtCursor) => findListed(fn, listed)?.name;
  assert.equal(found(around("decode", 2, 3, 9)), "decode");
  assert.equal(found(around("decode", 11, 12, 20)), "Frame::decode(int)");
  assert.equal(found(around("Frame::decode", 11, 12, 20)), "Frame::decode(int)");
  assert.equal(found(around("decode", 29, 30, 40)), "net::decode");
  // A declaration, which bhf does not list.
  assert.equal(found(around("decode", 50, 50, 50)), undefined);
  assert.equal(found(around("code", 2, 2, 2)), undefined);
});

test("a function that bhf has another name for is found at its start", () => {
  const listed = listing({ "default#next": 11, default: 2, "#read": 21, inner: 6 });
  const found = (fn: FunctionAtCursor) => findListed(fn, listed)?.name;
  assert.equal(found(around("parse", 1, 2, 8)), "default");
  assert.equal(found(around("next", 11, 11, 14)), "default#next");
  assert.equal(found(around("read", 21, 21, 23)), "#read");
  // One inside another is not taken for it.
  assert.equal(found(around("outer", 5, 5, 8)), undefined);
});

test("a word is the function in its line, or the only one of the name", () => {
  const listed = listing({ "a::decode": 3, "b::decode": 13, "a::scan": 23, size: 30 });
  const found = (fn: FunctionAtCursor) => findListed(fn, listed)?.name;
  assert.equal(found(word("decode", 13)), "b::decode");
  assert.equal(found(word("scan", 5)), "a::scan");
  assert.equal(found(word("b::scan", 5)), undefined);
  assert.equal(found(word("decode", 5)), undefined);
  // The line of a function can call others.
  assert.equal(found(word("abs", 30)), undefined);
});

test("a name that others end with is given as the whole name", () => {
  const listed = listing({ decode: 1, "net::decode": 5, "net::Codec::operator()": 9, "x::operator()": 12 });
  const target = (name: string) => exactTarget({ name, line: 0 }, listed);
  assert.equal(target("decode"), "::decode");
  assert.equal(target("net::decode"), "net::decode");
  assert.equal(target("net::Codec::operator()"), "net::Codec::operator()");
  const overloads = listing({ "parse(int)": 1, "parse(const char *)": 2 });
  assert.equal(exactTarget(overloads[0], overloads), "parse(int)");
});

test("messages do not call a function by the name of every default export", () => {
  const shown = (name: string) => displayName({ name, line: 0 }, "Reader#next");
  assert.deepEqual(["default", "default#next", "default.of", "#next"].map(shown), [
    "Reader#next", "Reader#next", "Reader#next", "Reader#next",
  ]);
  assert.deepEqual(["net::decode", "defaults", "default_size"].map(shown), [
    "net::decode", "defaults", "default_size",
  ]);
});
