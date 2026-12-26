// SPDX-License-Identifier: Apache-2.0
//
// Which edges of a target's JavaScript an input reaches, in the 64 KiB map the
// engine shares with the harness (BHF_COV_SHM).
//
// Each CommonJS file the target loads is given a counter for every function and
// for every way a branch goes, before V8 compiles it, as a compiler does for a
// native harness. V8 can tell the same through its inspector, but only of all
// there is at once: after each input that took many times as long as a small
// target's own work. And for as long as it is asked, V8 lets go of no function
// it has compiled, so a target that compiles text of its input is slower with
// every one. V8 is asked where there is no other way: for an ES module, and for
// a file that the parser cannot read. The parser is the one Node has in it.

'use strict';
const fs = require('fs');
const Module = require('module');
const { fileURLToPath, pathToFileURL } = require('url');
const vm = require('vm');
const comparisons = require('./bhf_cmp.js');

const COV_BITS = 1 << 16; // matches BHF_COV_BITS and the AFL map

// --- the shared map -----------------------------------------------------------
// The edges this process has hit, those of them that are not in the map's file
// yet, and one that this process put there. The processes of a run share the
// file, so each writes only the edges it hit, and each of them once.
const covMap = new Uint8Array(COV_BITS);
let covNew = [];
let covWritten = -1;
let covFd = -1;

function covHit(edge) {
  if (covMap[edge] !== 0) return;
  covMap[edge] = 1;
  covNew.push(edge);
}

function openMap(path) {
  for (const flags of ['r+', 'w+']) {
    try {
      covFd = fs.openSync(path, flags);
      return true;
    } catch (_) {
      /* the next, or none */
    }
  }
  return false;
}

// Before an input: when the engine has cleared the file, to see what this input
// hits, no edge is in it any more.
const covByte = Buffer.alloc(1);
function begin() {
  comparisons.begin();
  if (covWritten < 0) return;
  try {
    fs.readSync(covFd, covByte, 0, 1, covWritten);
  } catch (_) {
    return;
  }
  if (covByte[0] !== 0) return;
  covMap.fill(0);
  covNew = [];
}

function flushMap() {
  if (covFd < 0 || covNew.length === 0) return;
  try {
    for (const edge of covNew) {
      fs.writeSync(covFd, covMap, edge, 1, edge);
      covWritten = edge;
    }
  } catch (_) {
    /* ignore */
  }
  covNew = [];
}

// --- counters in the target's source ------------------------------------------
// A site is a place of the source with a counter. A function's sites have
// numbers in a row, its entry first, so that those of a function that did not
// run are passed over at once.
const MOST_SITES = 1 << 20;
// The tree of a file takes some thirty times its size in memory.
const LONGEST_SOURCE = 12 << 20;
// What the source of a site writes to. A constant of the global scope is found
// from every file, is no property of the global object, and costs nothing to
// look up.
const HITS = '__bhf_hits';
let hits = null;
const taken = new Uint16Array(MOST_SITES); // the edge a site is
const never = new Int32Array(MOST_SITES); // the one that a run without it is, or -1
let sites = 0;
let functions = []; // the first site of each, and then the end of the last

let parser = null;
// Whether the engine asks for what is compared.
let compares = false;
// By path: its source, the source with counters, and what was put in where.
const files = new Map();

// Node's own copy of acorn.
function loadParser() {
  const source = process.binding('natives')['internal/deps/acorn/acorn/dist/acorn'];
  const module = { exports: {} };
  vm.compileFunction(source, ['exports', 'module'])(module.exports, module);
  return module.exports;
}

function hash(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 0x01000193);
  return (h ^ (h >>> 15)) >>> 0;
}

// The source of `path` with its counters, or null when V8 has to count for it.
function withCounters(source, path) {
  const known = files.get(path);
  if (known !== undefined && known.source === source) return known.code;
  if (source.length > LONGEST_SOURCE) return null;
  try {
    const file = instrument(source, path);
    if (file === null) return null;
    // Compiled here first: what V8 does not take is not given to the loader.
    vm.compileFunction(file.code, ['exports', 'require', 'module', '__filename', '__dirname']);
    files.set(path, file);
    return file.code;
  } catch (_) {
    // It is no script, or its tree is too deep to walk.
    return null;
  }
}

function instrument(source, path) {
  const tree = parser.parse(source, {
    ecmaVersion: 'latest',
    sourceType: 'script',
    allowHashBang: true,
    allowReturnOutsideFunction: true,
  });
  let imports = false;
  // What to put in: [offset, text] or [offset, text, site, text].
  const cuts = [];
  // Where a name ends that has become a call, and a property follows.
  const named = new Set();
  const own = []; // the sites of each function, its entry first
  let current = null;

  const site = (missed) => {
    const one = { missed, number: 0 };
    current.push(one);
    return one;
  };
  const count = (offset, before, one, after) => cuts.push([offset, before, one, after]);
  const put = (offset, text, isName) => {
    cuts.push([offset, text]);
    if (isName) named.add(offset);
  };

  // A statement that runs when a branch goes this way.
  const branch = (node, one) => {
    if (node.type === 'BlockStatement') {
      count(node.start + 1, '', one, ';');
      visit(node);
    } else {
      count(node.start, '{', one, ';');
      visit(node);
      put(node.end, '}');
    }
  };
  // An expression that is evaluated when it does.
  const value = (node, one) => {
    count(node.start, '(', one, ',');
    visit(node);
    put(node.end, ')');
  };
  const isAnonymous = (node) =>
    node.type === 'ArrowFunctionExpression' ||
    ((node.type === 'FunctionExpression' || node.type === 'ClassExpression') && !node.id);

  const enter = (node) => {
    const body = node.body;
    let after = null;
    for (const statement of body.type === 'BlockStatement' ? body.body : []) {
      if (statement.directive === undefined) break;
      // Its body is not for V8's JavaScript compiler.
      if (statement.directive === 'use asm') return;
      after = statement;
    }
    const outer = current;
    current = [];
    own.push(current);
    const entry = site(false);
    node.params.forEach(visit);
    if (body.type !== 'BlockStatement') {
      value(body, entry);
    } else {
      if (after === null) count(body.start + 1, '', entry, ';');
      else count(after.end, ';', entry, ';');
      visit(body);
    }
    current = outer;
  };

  // By type, how to go through a node that branches.
  const branching = {
    __proto__: null,
    IfStatement(node) {
      visit(node.test);
      branch(node.consequent, site(false));
      if (node.alternate) branch(node.alternate, site(false));
      else count(node.consequent.end, 'else{', site(false), '}');
    },
    ConditionalExpression(node) {
      visit(node.test);
      value(node.consequent, site(false));
      value(node.alternate, site(false));
    },
    LogicalExpression(node) {
      visit(node.left);
      value(node.right, site(true));
    },
    AssignmentExpression(node) {
      visit(node.left);
      // `f ||= () => {}` gives the function its name.
      const branches = ['||=', '&&=', '??='].includes(node.operator);
      if (branches && !isAnonymous(node.right)) value(node.right, site(true));
      else visit(node.right);
    },
    SwitchStatement(node) {
      let test = visit;
      if (compares) test = comparisons.discriminant(node, visit, put);
      else visit(node.discriminant);
      for (const one of node.cases) {
        if (one.test) test(one.test);
        // One without statements goes on with the next, which has its own.
        const [first] = one.consequent;
        count(first ? first.start : one.end, '', site(!first), ';');
        one.consequent.forEach(visit);
      }
      if (node.cases.some((one) => one.test === null)) return;
      const last = node.cases.length > 0 ? ';break;' : '';
      count(node.end - 1, `${last}default:`, site(false), ';');
    },
    CatchClause(node) {
      if (node.param) visit(node.param);
      branch(node.body, site(false));
    },
  };
  const loop = (node) => {
    for (const part of [node.init, node.left, node.right, node.test, node.update]) {
      if (part) visit(part);
    }
    branch(node.body, site(true));
  };
  for (const type of [
    'ForStatement', 'ForInStatement', 'ForOfStatement', 'WhileStatement', 'DoWhileStatement',
  ]) {
    branching[type] = loop;
  }

  // In the order of the source, so that what goes to one place is put there in
  // the order it is found. What a file does as it loads is no input's.
  const visit = (node) => {
    const type = node.type;
    if (
      type === 'FunctionDeclaration' ||
      type === 'FunctionExpression' ||
      type === 'ArrowFunctionExpression'
    ) {
      enter(node);
      return;
    }
    if (type === 'ImportExpression') imports = true;
    if (current !== null && branching[type] !== undefined) {
      branching[type](node);
      return;
    }
    if (current !== null && compares && comparisons.compare(node, visit, put)) return;
    for (const key in node) {
      const child = node[key];
      if (child === null || typeof child !== 'object') continue;
      if (Array.isArray(child)) {
        for (const one of child) if (one && one.type) visit(one);
      } else if (child.type) {
        visit(child);
      }
    }
  };
  visit(tree);

  if (sites + own.reduce((all, some) => all + some.length, 0) > MOST_SITES) return null;
  // The edges of a file are in a row as well, so no two of them are the same.
  let edge = hash(path);
  functions.pop();
  for (const some of own) {
    functions.push(sites);
    for (const one of some) {
      one.number = sites;
      taken[sites] = edge++ & (COV_BITS - 1);
      never[sites] = one.missed ? edge++ & (COV_BITS - 1) : -1;
      sites++;
    }
  }
  functions.push(sites);
  // What it imports is compiled out of reach.
  if (imports) askV8();
  return assemble(source, path, cuts, named);
}

function assemble(source, path, cuts, named) {
  // Sorting keeps the order of those at one offset.
  cuts.sort((one, other) => one[0] - other[0]);
  const parts = [];
  const put = []; // offset, length
  let from = 0;
  for (const [offset, before, one, after] of cuts) {
    const text = one === undefined ? before : `${before}${HITS}[${one.number}]=1${after}`;
    parts.push(source.slice(from, offset), text);
    put.push(offset, text.length);
    from = offset;
  }
  parts.push(source.slice(from));
  const file = { source, code: parts.join(''), put, named, lines: null };
  if (process.execArgv.includes('--enable-source-maps')) moveSourceMap(file, path);
  return file;
}

// The columns that the counters moved, by line: [column, length] of what was put
// in, in the source as it was, and whether that follows a name.
function movedColumns(file) {
  if (file.lines !== null) return file.lines;
  file.lines = new Map();
  let line = 1;
  let start = 0; // of the line
  for (let i = 0; i < file.put.length; i += 2) {
    const offset = file.put[i];
    for (;;) {
      const end = file.source.indexOf('\n', start);
      if (end < 0 || end >= offset) break;
      line++;
      start = end + 1;
    }
    if (!file.lines.has(line)) file.lines.set(line, []);
    file.lines.get(line).push([offset - start, file.put[i + 1], file.named.has(offset)]);
  }
  return file.lines;
}

// The column, from 0, that the source has where the one with counters has `column`.
function columnBefore(file, line, column) {
  let moved = 0;
  for (const [at, length, isName] of movedColumns(file).get(line) || []) {
    // In what was put in there, or before it.
    if (at + moved + length > column) return Math.min(column - moved, at);
    moved += length;
    // V8 has a property's place at its name, but after a call at the period.
    if (isName && at + moved === column) return at + 1;
  }
  return column - moved;
}

// Node puts the original source's places into the stacks of a file with a source
// map: the columns move in the map as they did in the file.
function moveSourceMap(file, path) {
  const comment = '//# sourceMappingURL=';
  const at = file.code.lastIndexOf(comment);
  if (at < 0) return;
  const [link] = file.code.slice(at + comment.length).split(/\s/, 1);
  let map;
  let base = pathToFileURL(path);
  try {
    if (link.startsWith('data:')) {
      map = JSON.parse(Buffer.from(link.slice(link.indexOf(',') + 1), 'base64').toString());
    } else {
      base = new URL(link, base);
      map = JSON.parse(fs.readFileSync(base, 'utf8'));
    }
    if (typeof map.mappings !== 'string') return;
    map.sources = map.sources.map((name) => new URL((map.sourceRoot || '') + name, base).href);
  } catch (_) {
    return; // Node does without it too.
  }
  delete map.sourceRoot;
  const lines = map.mappings.split(';');
  for (const [line, moves] of movedColumns(file)) {
    if (lines[line - 1]) lines[line - 1] = moveSegments(lines[line - 1], moves);
  }
  map.mappings = lines.join(';');
  const data = Buffer.from(JSON.stringify(map)).toString('base64');
  file.code = `${file.code.slice(0, at)}${comment}data:application/json;base64,${data}\n`;
}

const DIGITS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

// The first number of each of a line's segments is its column, as the difference
// from the one before it, in digits of five bits, the lowest first, that say
// whether another follows; the lowest bit of the number is its sign.
function moveSegments(line, moves) {
  let [column, before, moved, next] = [0, 0, 0, 0];
  const segments = line.split(',').map((segment) => {
    let [number, digits, digit] = [0, 0, 0];
    do {
      digit = DIGITS.indexOf(segment[digits]);
      number |= (digit & 31) << (5 * digits++);
    } while (digit & 32);
    column += number & 1 ? -(number >> 1) : number >> 1;
    while (next < moves.length && moves[next][0] <= column) moved += moves[next++][1];
    const step = column + moved - before;
    before = column + moved;
    let left = step < 0 ? (-step << 1) | 1 : step << 1;
    let text = '';
    do {
      text += DIGITS[(left & 31) | (left > 31 ? 32 : 0)];
      left >>>= 5;
    } while (left > 0);
    return text + segment.slice(digits);
  });
  return segments.join(',');
}

// What an error says and its stack, as they are without the counters. A message can
// hold the input, so all of this takes a time that grows with the text's length only.
function restore(text) {
  if (!text.includes('__bhf_')) return restorePlaces(text);
  return restorePlaces(restoreNames(comparisons.restore(restoreSource(text))));
}

// What a function says its source is. A target can hand that on to where there are no
// counters: to a worker, to another context, to a browser.
const sourceText = Function.prototype.toString;
const texts = new Map(); // by what V8 says
const { toString } = {
  toString() {
    if (this === toString) return sourceText.call(sourceText);
    const text = sourceText.call(this);
    if (!text.includes('__bhf_')) return text;
    if (!texts.has(text)) texts.set(text, textBefore(text));
    return texts.get(text);
  },
};

// The part of a file that is `text` with its counters.
function textBefore(text) {
  for (const { code, put } of files.values()) {
    const start = code.indexOf(text);
    if (start < 0) continue;
    const parts = [];
    let from = start;
    let moved = 0;
    for (let i = 0; i < put.length; i += 2) {
      const at = put[i] + moved;
      moved += put[i + 1];
      if (at < start) continue;
      if (at >= start + text.length) break;
      parts.push(code.slice(from, at));
      from = at + put[i + 1];
    }
    parts.push(code.slice(from, start + text.length));
    return parts.join('');
  }
  return text;
}

// V8 shows what it could not call or go through as the source has it.
function restoreSource(text) {
  const counter = new RegExp(`\\(${HITS}\\[\\d+\\] , `);
  for (let found = counter.exec(text); found !== null; found = counter.exec(text)) {
    const inner = found.index + found[0].length;
    let end = inner;
    for (let open = 1; end < text.length; end++) {
      if (text[end] === '(') open++;
      if (text[end] === ')' && --open === 0) break;
    }
    text = text.slice(0, found.index) + text.slice(inner, end) + text.slice(end + 1);
  }
  return text;
}

// It names a function without a name by what that is assigned to and by the names
// that come after it there, and adds what it was called as if that is no part.
function restoreNames(text) {
  const counter = `${HITS}.<computed>`;
  const named = new RegExp(
    `(?<!\\S)(\\S*?${HITS}\\.<computed>\\S*)( \\[as (\\S+)\\])?(?: \\((.*:\\d+:\\d+)\\))?`,
    'g',
  );
  return text.replace(named, (all, name, as = '', method, place) => {
    const own = name.split(counter).join('').split('.').filter(Boolean).join('.');
    const whole = own + (own === method || own.endsWith(`.${method}`) ? '' : as);
    if (place === undefined) return whole;
    // The place of a function without a name stands alone.
    return whole === '' ? place : `${whole} (${place})`;
  });
}

// The places in the frames of a stack, which V8 writes as `    at f (file:3:5)`,
// `    at file:3:5` or `    at eval (eval at f (file:3:5), <anonymous>:1:1)`.
function restorePlaces(text) {
  return text.replace(/^ {4}at .*$/gm, (frame) => {
    let start = frame.startsWith('async ', 7) ? 13 : 7; // of the next place's file
    return frame.replace(/\(|:(\d+):(\d+)(?=\)|$)/g, (all, line, column, at) => {
      const name = frame.slice(start, at);
      start = at + all.length;
      const file = line === undefined ? undefined : fileNamed(name);
      if (file === undefined) return all;
      return `:${line}:${columnBefore(file, Number(line), Number(column) - 1) + 1}`;
    });
  });
}

function fileNamed(name) {
  try {
    return files.get(name.startsWith('file://') ? fileURLToPath(name) : name);
  } catch (_) {
    return undefined;
  }
}

function foldSites() {
  for (let f = 0; f + 1 < functions.length; f++) {
    let site = functions[f];
    if (hits[site] === 0) continue;
    for (const end = functions[f + 1]; site < end; site++) {
      if (hits[site] !== 0) {
        hits[site] = 0;
        covHit(taken[site]);
      } else if (never[site] >= 0) {
        covHit(never[site]);
      }
    }
  }
}

// --- V8's own count -------------------------------------------------------------
let session = null;

function askV8() {
  if (session !== null) return;
  const inspector = require('inspector');
  session = new inspector.Session();
  session.connect();
  session.post('Profiler.enable');
  // callCount:true + detailed:true => per-block execution counts (branch-level).
  // Each takePreciseCoverage returns the delta since the last take and resets the
  // counters (with callCount:false V8 only reports function-level coverage, which
  // gives no branch feedback).
  session.post('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
}

function isCounted(url) {
  if (!url || url.startsWith('node:') || /bhf_(driver|cov|cmp)/.test(url)) return true;
  if (!url.startsWith('file://')) return files.has(url);
  try {
    return files.has(fileURLToPath(url));
  } catch (_) {
    return false;
  }
}

// Fold the covered blocks of the target's scripts that have no counters (async:
// the inspector's reply arrives on the event loop, which runs while we await).
function foldV8() {
  return new Promise((resolve) => {
    session.post('Profiler.takePreciseCoverage', (err, res) => {
      for (const script of (!err && res && res.result) || []) {
        if (isCounted(script.url)) continue;
        const uh = hash(script.url);
        for (const fn of script.functions) {
          for (const r of fn.ranges) {
            // V8 detailed block coverage collapses *taken* contiguous blocks into
            // the parent range, so the branch-discriminating signal lives in the
            // *not-taken* (count==0) ranges. Fold EVERY range keyed on its span
            // plus a taken/not-taken bit: the set of (block, taken?) pairs is a
            // path signature that changes as different branches are exercised.
            let h =
              Math.imul(uh, 0x9e3779b1) ^
              Math.imul(r.startOffset | 0, 0x85ebca6b) ^
              Math.imul(r.endOffset | 0, 0x27d4eb2f);
            if (r.count === 0) h ^= 0x5bd1e995;
            h = (h ^ (h >>> 15)) >>> 0;
            covHit(h % COV_BITS);
          }
        }
      }
      resolve();
    });
  });
}

// --- what the driver calls --------------------------------------------------------

// Before the target loads. Without a map there is nobody to tell.
function install() {
  const path = process.env.BHF_COV_SHM;
  if (!path || !openMap(path)) return;
  try {
    parser = loadParser();
    hits = vm.runInThisContext(`const ${HITS} = new Uint8Array(${MOST_SITES}); ${HITS}`);
    compares = comparisons.install();
  } catch (_) {
    askV8();
    return;
  }
  const attributes = Object.getOwnPropertyDescriptor(Function.prototype, 'toString');
  Object.defineProperty(Function.prototype, 'toString', { ...attributes, value: toString });
  const compile = Module.prototype._compile;
  Module.prototype._compile = function (content, filename, ...rest) {
    const counted = withCounters(content, filename);
    // V8 counts only in what it compiles from then on.
    if (counted === null) askV8();
    return compile.call(this, counted === null ? content : counted, filename, ...rest);
  };
}

// The target is there: `path` is its module. What its files did as they were
// loaded is no input's.
function loaded(path) {
  if (covFd < 0) return;
  if (hits !== null) hits.fill(0, 0, sites);
  if (!files.has(path)) askV8();
}

// After an input.
function fold() {
  comparisons.end();
  if (hits !== null) foldSites();
  if (session === null) {
    flushMap();
    return undefined;
  }
  return foldV8().then(flushMap);
}

module.exports = { install, loaded, begin, fold, restore };
