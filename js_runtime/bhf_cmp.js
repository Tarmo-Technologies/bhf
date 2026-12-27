// SPDX-License-Identifier: Apache-2.0
//
// What a JavaScript target compares, for the engine to put into its inputs.
//
// The engine arms the comparison ring (path in BHF_CMP_SHM, layout in
// c_runtime/bhf_driver.c) for one run of each entry of its queue. As bhf_cov.js
// puts its counters into the target's source, the operands of comparisons are
// passed through a function here that returns what it is given, and tells the
// ring of it in such a run. That costs a little in all others, so a comparison
// with a constant of one byte, which inputs pass by chance, is left as it is.

'use strict';
const fs = require('fs');
const { isMap, isProxy, isSet, isUint8Array } = require('util').types;
const vm = require('vm');

const RING_BYTES = 1 << 18;
const HEADER = 8;
const RECORDS = 0x80000000;
const [IS_INT, CONSTANT_A, CONSTANT_B] = [1, 2, 4];
const LONGEST = 32;
// A loop's comparisons would take the room of all that follow it, and the time.
const PAIRS_PER_SITE = 16;
const LOOKS_PER_SITE = 256;
const MOST_LOOKS = 20000;
// How far into a map or a list something is compared with what is in there, and
// how far into a text it is looked for.
const MOST_ELEMENTS = 1024;
const SEARCHED = 4096;

let ring = -1;
let recorder = null; // of the run that is on, when the engine asks
let turn = 0; // which of the recorded inputs this is

// What an operand passes through, by its number: a constant of the global scope,
// which every file finds and which is no property of the global object. V8 shows
// the number when an operand is part of what it could not call.
const PASS = '__bhf_pass';
let pass = null;
// By the same number: what the operand is compared with (`constants`, or the one
// with the number `other`), the record's flags, the name of the method that
// compares, and how V8 shows the operand.
const operands = [];

function first(number, value) {
  if (recorder !== null) recorder.others.set(number, value);
  return value;
}

function second(number, value) {
  if (recorder !== null) recorder.second(operands[number], number, value);
  return value;
}

function known(number, value) {
  if (recorder !== null) recorder.known(operands[number], number, value);
  return value;
}

// --- the ring ---------------------------------------------------------------------

class Recorder {
  constructor() {
    this.bytes = Buffer.alloc(RING_BYTES);
    this.used = 0;
    this.left = MOST_LOOKS;
    this.looks = new Map();
    this.others = new Map(); // the first operand, until the second is known
    this.seen = new Set();
    this.pairs = new Map();
  }

  put(site, flags, a, b) {
    [a, b] = [a.subarray(0, LONGEST), b.subarray(0, LONGEST)];
    const pairs = this.pairs.get(site) || 0;
    const pair = `${site} ${a.length} ${a.toString('latin1')}${b.toString('latin1')}`;
    if (a.equals(b) || pairs === PAIRS_PER_SITE || this.seen.has(pair)) return;
    this.seen.add(pair);
    this.pairs.set(site, pairs + 1);
    const start = HEADER + this.used;
    const size = (8 + a.length + b.length + 3) & ~3;
    if (start + size > RING_BYTES) return;
    // A string's comparison is not known by its place in the program.
    if (flags & IS_INT) this.number(start, site + 1);
    this.bytes.set([flags, a.length, b.length], start + 4);
    this.bytes.set(a, start + 8);
    this.bytes.set(b, start + 8 + a.length);
    this.used += size;
  }

  number(offset, value) {
    new Uint32Array(this.bytes.buffer, this.bytes.byteOffset + offset, 1)[0] = value;
  }

  close() {
    this.number(4, RECORDS + this.used);
    fs.writeSync(ring, this.bytes, 4, HEADER - 4 + this.used, 4);
  }

  // --- what of a comparison can stand in an input ---

  integers(site, flags, a, b) {
    const size = (n) => (n < 0n ? -n : n);
    // A zero is found all over an input, and a small edit makes the rest.
    if ((a === 0n || b === 0n) && size(a) + size(b) <= 0xffn) return;
    if ((a >= 0n && a < 10n) || (b >= 0n && b < 10n)) {
      // The engine looks for larger ones written in digits by itself.
      this.put(site, flags, Buffer.from(String(a)), Buffer.from(String(b)));
    }
    for (const width of [1, 2, 4, 8]) {
      const bits = BigInt(8 * width);
      const fits = (n) => n >= -(1n << (bits - 1n)) && n < 1n << bits;
      if (!fits(a) || !fits(b)) continue;
      const bytes = (n) => {
        const all = Buffer.alloc(8);
        all.writeBigUInt64LE(BigInt.asUintN(64, n));
        return all.subarray(0, width);
      };
      this.put(site, flags | IS_INT, bytes(a), bytes(b));
      return;
    }
  }

  compared(site, flags, a, b) {
    if (typeof a === 'string' && typeof b === 'string') {
      [a, b] = [a.slice(0, LONGEST), b.slice(0, LONGEST)];
      this.put(site, flags, Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
      if (/[\x80-\xff]/.test(a + b)) {
        // A parser of bytes that reads them as Latin-1 compares these.
        this.put(site, flags, Buffer.from(a, 'latin1'), Buffer.from(b, 'latin1'));
      }
    } else if (isUint8Array(a) && isUint8Array(b)) {
      this.put(site, flags, startOf(a, LONGEST), startOf(b, LONGEST));
    } else {
      const whole = (n) => typeof n === 'bigint' || Number.isSafeInteger(n);
      if (whole(a) && whole(b)) this.integers(site, flags, BigInt(a), BigInt(b));
    }
  }

  // Each input that is recorded tells of the next elements, as many as there is
  // room for.
  comparedWithEach(site, flags, one, others) {
    const size = Math.min(others.length, MOST_ELEMENTS);
    for (let n = 0; n < Math.min(size, PAIRS_PER_SITE); n++) {
      this.compared(site, flags, one, others[(turn * PAIRS_PER_SITE + n) % size]);
    }
  }

  lookedFor(site, flags, one, list) {
    const some = [];
    for (const other of list) if (some.push(other) === MOST_ELEMENTS) break;
    this.comparedWithEach(site, flags, one, some);
  }

  // `of[method](value)`
  called(site, flags, method, of, value) {
    if (typeof value === 'string' && isUint8Array(of)) value = Buffer.from(value);
    if (typeof of === 'string' ? typeof value === 'string' : isUint8Array(of) && isUint8Array(value)) {
      if (method === 'equals') {
        this.compared(site, flags, value, of);
      } else if (method === 'startsWith') {
        this.compared(site, flags, value, startOf(of, value.length));
      } else if (method === 'endsWith') {
        this.compared(site, flags, value, of.slice(Math.max(of.length - value.length, 0)));
      } else if (startOf(of, SEARCHED).indexOf(value) < 0) {
        // It can be in any place: at the end, after all there is, or at the start.
        this.compared(site, flags, value, startOf(of, 0));
        this.compared(site, flags, value, startOf(of, value.length));
      }
    } else if (isMap(of)) {
      this.lookedFor(site, flags, value, Map.prototype.keys.call(of));
    } else if (isSet(of)) {
      this.lookedFor(site, flags, value, Set.prototype.values.call(of));
    } else if (Array.isArray(of) && !isProxy(of)) {
      this.comparedWithEach(site, flags, value, of);
    }
  }

  // --- what an operand passes through ---

  note(site, compare) {
    const looks = this.looks.get(site) || 0;
    if (looks === LOOKS_PER_SITE) return;
    if (this.left === 0) {
      // What follows runs without a look at its operands.
      recorder = null;
      this.close();
      return;
    }
    this.looks.set(site, looks + 1);
    this.left--;
    try {
      compare();
    } catch (_) {
      /* an operand that does not do what its type says */
    }
  }

  second({ other, flags, method }, number, value) {
    if (!this.others.has(other)) return;
    const of = this.others.get(other);
    this.others.delete(other);
    if (method === undefined) {
      this.note(number, () => this.compared(number, flags, of, value));
      // The cases of a `switch` are compared with one value.
      if (operands[other].cases) this.others.set(other, of);
    } else {
      this.note(number, () => this.called(number, flags, method, of, value));
    }
  }

  known({ constants, flags }, number, value) {
    this.note(number, () => this.comparedWithEach(number, flags, value, constants));
  }
}

function startOf(value, size) {
  if (typeof value === 'string') return value.slice(0, size);
  return Buffer.from(value.buffer, value.byteOffset, Math.min(value.byteLength, size));
}

// --- what bhf_cov.js calls ------------------------------------------------------------

// Before the target loads: whether the engine asks for comparisons. The file may
// not be there yet.
function install() {
  const path = process.env.BHF_CMP_SHM;
  if (!path) return false;
  try {
    ring = fs.openSync(path, fs.constants.O_RDWR | fs.constants.O_CREAT, 0o600);
    if (fs.fstatSync(ring).size < RING_BYTES) fs.ftruncateSync(ring, RING_BYTES);
    pass = vm.runInThisContext(`const ${PASS} = []; ${PASS}`);
  } catch (_) {
    return false;
  }
  return true;
}

const armed = Buffer.alloc(1);
function begin() {
  if (pass === null) return;
  try {
    fs.readSync(ring, armed, 0, 1, 0);
  } catch (_) {
    return;
  }
  if (armed[0] === 0) return;
  turn++;
  recorder = new Recorder();
}

function end() {
  if (recorder === null) return;
  try {
    recorder.close();
  } catch (_) {
    /* the engine has none of them */
  }
  recorder = null;
}

// What V8 says of an operand, as it is in the source.
function restore(text) {
  const passed = new RegExp(`${PASS}\\[(\\d+)\\]\\(\\.\\.\\.\\)`, 'g');
  return text.replace(passed, (all, number) => (operands[number] || { shown: all }).shown);
}

function shown(node) {
  switch (node.type) {
    case 'Identifier':
      return node.name;
    case 'ThisExpression':
      return 'this';
    case 'Literal':
      return typeof node.value === 'string' ? `"${node.value}"` : node.raw;
    case 'CallExpression':
      return `${shown(node.callee)}(...)`;
    case 'MemberExpression': {
      const { object, property, computed } = node;
      if (!computed) return `${shown(object)}.${property.name}`;
      if (typeof property.value === 'string') return `${shown(object)}.${property.value}`;
      return `${shown(object)}[${shown(property)}]`;
    }
    default:
      return '(intermediate value)';
  }
}

// --- the comparisons in a source ------------------------------------------------------

const EQUALITY = new Set(['===', '!==', '==', '!=']);
const ORDER = new Set(['<', '<=', '>', '>=']);
const METHODS = new Set([
  'startsWith', 'endsWith', 'includes', 'indexOf', 'lastIndexOf', 'split', 'equals', 'has', 'get',
]);

// The value of a constant, or undefined for what is none.
function constant(node) {
  if (node.type === 'Literal' && !node.regex) return node.bigint ? BigInt(node.bigint) : node.value;
  if (node.type === 'UnaryExpression' && node.operator === '-') {
    const value = constant(node.argument);
    return typeof value === 'number' || typeof value === 'bigint' ? -value : undefined;
  }
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis[0].value.cooked;
  }
  return undefined;
}

// Whether inputs pass a comparison with this constant only by its value.
function matters(value) {
  if (typeof value === 'string') return value.length > 1;
  if (typeof value === 'bigint') return value > 255n || value < -128n;
  return Number.isSafeInteger(value) && (value > 255 || value < -128);
}

// What is no part of an input: `typeof x === 'string'`, `x === undefined`.
function tellsNothing(node) {
  return (
    (node.type === 'UnaryExpression' && ['typeof', 'void', '!'].includes(node.operator)) ||
    (node.type === 'Identifier' && node.name === 'undefined')
  );
}

// Whether `node`, of which a method is called, can stand alone: `a?.b` in
// `a?.b.get(c)` ends the whole of it when there is no `a`.
function standsAlone(node) {
  if (node.type === 'Super') return false;
  for (let part = node; part; part = part.object || part.callee) if (part.optional) return false;
  return true;
}

// Give an operand its number, and have it pass through `through`; `visit` goes
// through the operand, and `put` puts a text at an offset, which can be the end of
// a name that a property follows.
function passed(node, through, what, visit, put) {
  const number = operands.push({ shown: shown(node), ...what }) - 1;
  pass.push(through);
  // What is before it can be a word: `return[a] === b`.
  put(node.start, ` ${PASS}[${number}](${number},(`);
  visit(node);
  put(node.end, '))', what.isOwner && node.type !== 'CallExpression');
  return number;
}

// Go through `node`, if it is a comparison of interest, and say whether it is.
function compare(node, visit, put) {
  if (node.type === 'BinaryExpression') return compareTwo(node, visit, put);
  return node.type === 'CallExpression' && compareInMethod(node, visit, put);
}

function compareTwo({ left, right, operator }, visit, put) {
  if (!EQUALITY.has(operator) && !ORDER.has(operator)) return false;
  if (tellsNothing(left) || tellsNothing(right)) return false;
  const [a, b] = [constant(left), constant(right)];
  if (a === undefined && b === undefined) {
    // Two variables in order are, as a rule, those of a loop.
    if (!EQUALITY.has(operator)) return false;
    const other = passed(left, first, {}, visit, put);
    passed(right, second, { other, flags: 0 }, visit, put);
    return true;
  }
  const one = a === undefined ? b : a;
  if ((a !== undefined && b !== undefined) || !matters(one)) return false;
  const operand = (part, value) => {
    if (value !== undefined) visit(part);
    else passed(part, known, { constants: [one], flags: CONSTANT_B }, visit, put);
  };
  operand(left, a);
  operand(right, b);
  return true;
}

function compareInMethod({ callee, arguments: [value, ...rest] }, visit, put) {
  if (callee.type !== 'MemberExpression' || callee.computed) return false;
  if (!METHODS.has(callee.property.name) || !standsAlone(callee.object)) return false;
  if (!value || value.type === 'SpreadElement') return false;
  const wanted = constant(value);
  if (wanted !== undefined && !matters(wanted)) return false;
  const method = callee.property.name;
  const other = passed(callee.object, first, { isOwner: !callee.optional }, visit, put);
  const flags = wanted === undefined ? 0 : CONSTANT_A;
  passed(value, second, { other, flags, method }, visit, put);
  rest.forEach(visit);
  return true;
}

// Go through what a `switch` is over; what this returns goes through the value of
// one of its cases.
function discriminant(node, visit, put) {
  const tests = node.cases.map((one) => one.test).filter((test) => test !== null);
  const constants = tests.map(constant).filter((value) => value !== undefined && matters(value));
  let other = -1;
  const inner = (part) => {
    if (tests.every((test) => constant(test) !== undefined)) visit(part);
    else other = passed(part, first, { cases: true }, visit, put);
  };
  if (constants.length === 0) inner(node.discriminant);
  else passed(node.discriminant, known, { constants, flags: CONSTANT_B }, inner, put);
  return (test) => {
    if (constant(test) !== undefined) visit(test);
    else passed(test, second, { other, flags: 0 }, visit, put);
  };
}

module.exports = { install, begin, end, compare, discriminant, restore };
