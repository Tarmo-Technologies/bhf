// SPDX-License-Identifier: Apache-2.0

//! The drivers of the interpreted languages as the engine's loop has them: a
//! process that is given one input after another, and what it leaves in the
//! files the two share.

#![cfg(unix)]

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

mod support;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

/// A language: how its launcher starts its driver, and a target that takes one
/// way with an input that begins with `a` and another with any other.
struct Lane {
    program: &'static str,
    /// Exits with 0 where the lane can run.
    probe: &'static [&'static str],
    flags: &'static [&'static str],
    driver: &'static str,
    extension: &'static str,
    two_ways: &'static str,
}

const PYTHON: Lane = Lane {
    program: "python3",
    probe: &["-c", "0"],
    flags: &["-B"],
    driver: "python_runtime/bhf_driver.py",
    extension: "py",
    two_ways: "\
def bhf_run_one(data):
    if data[:1] == b'a':
        count = 1
        count += 1
    else:
        count = 3
    return count
",
};

const JAVASCRIPT: Lane = Lane {
    program: "node",
    probe: &["-e", "0"],
    flags: &[],
    driver: "js_runtime/bhf_driver.js",
    extension: "js",
    two_ways: "\
exports.run = (data) => {
  let count = 0;
  if (data[0] === 'a') {
    count = 1;
    count += 1;
  } else {
    count = 3;
  }
  return count;
};
",
};

/// A module that the parser bhf has for JavaScript does not read, so that V8
/// counts for it: Node allows this in the function it makes of a module.
const JAVASCRIPT_BY_V8: Lane = Lane {
    two_ways: "\
if (new.target) throw new Error('constructed');
exports.run = (data) => {
  let count = 0;
  if (data[0] === 'a') {
    count = 1;
    count += 1;
  } else {
    count = 3;
  }
  return count;
};
",
    ..JAVASCRIPT
};

const RUBY: Lane = Lane {
    program: "ruby",
    probe: &["-e", "0"],
    flags: &["--disable-gems"],
    driver: "ruby_runtime/bhf_driver.rb",
    extension: "rb",
    two_ways: "\
def bhf_run_one(data)
  if data.start_with?('a')
    count = 1
    count += 1
  else
    count = 3
  end
  count
end
",
};

const PERL: Lane = Lane {
    program: "perl",
    probe: &["-e", "0"],
    flags: &["-d:BhfCov"],
    driver: "perl_runtime/bhf_driver.pl",
    extension: "pl",
    two_ways: "\
package bhfgen;
sub bhf_run_one {
    my ($data) = @_;
    my $count = 0;
    if ($data =~ /^a/) {
        $count = 1;
        $count++;
    } else {
        $count = 3;
    }
    return $count;
}
1;
",
};

const PHP: Lane = Lane {
    program: "php",
    probe: &[
        "-d",
        "pcov.enabled=1",
        "-r",
        "exit(function_exists('\\\\pcov\\\\start') ? 0 : 1);",
    ],
    flags: &["-d", "pcov.enabled=1", "-d", "pcov.directory=/"],
    driver: "php_runtime/bhf_driver.php",
    extension: "php",
    two_ways: "\
<?php
return function (string $data) {
    if (str_starts_with($data, 'a')) {
        $count = 1;
        $count++;
    } else {
        $count = 3;
    }
    return $count;
};
",
};

const LUA: Lane = Lane {
    program: "lua",
    probe: &["-e", "assert(_VERSION == 'Lua 5.4')"],
    flags: &[],
    driver: "lua_runtime/bhf_driver.lua",
    extension: "lua",
    two_ways: "\
return function(data)
  local count = 0
  if data:sub(1, 1) == 'a' then
    count = 1
    count = count + 1
  else
    count = 3
  end
  return count
end
",
};

const LANES: [&Lane; 7] = [
    &PYTHON,
    &JAVASCRIPT,
    &JAVASCRIPT_BY_V8,
    &RUBY,
    &PERL,
    &PHP,
    &LUA,
];

impl Lane {
    fn is_there(&self) -> bool {
        let probe = Command::new(self.program).args(self.probe).output();
        let present = probe.is_ok_and(|output| output.status.success());
        if !support::require_tool(present, self.program) {
            eprintln!("skipping {}: not installed", self.program);
        }
        present
    }

    /// The command that starts the driver in `dir` for the target of the source
    /// `target`.
    fn command(&self, dir: &Path, target: &str) -> Command {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let file = dir.join(format!("target.{}", self.extension));
        std::fs::write(&file, target).unwrap();
        let mut harness = file.clone();
        if self.program == "lua" {
            // A harness has no edges of its own there.
            harness = dir.join("harness.lua");
            std::fs::write(&harness, format!("return dofile({file:?})\n")).unwrap();
        }
        let mut command = Command::new(self.program);
        command
            .args(self.flags)
            .arg(root.join(self.driver))
            .env("BHF_TRACE_PREFIX", dir)
            .env("BHF_HARNESS", &harness)
            .env("BHF_HARNESS_MODULE", "target")
            .env("BHF_JS_MODULE", &harness)
            .env("BHF_JS_EXPORT", "run")
            .env("BHF_JS_ARG", "string")
            .env("PYTHONPATH", dir)
            .env("PERL5LIB", root.join("perl_runtime"));
        command
    }

    /// Start it for one input after another, with `map` as its edge map.
    fn start(&self, dir: &Path, target: &str, map: &Path) -> Driver {
        let mut child = self
            .command(dir, target)
            .env("BHF_FRAMED", "1")
            .env("BHF_COV_SHM", map)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        Driver(child)
    }
}

/// A driver at work.
struct Driver(Child);

impl Driver {
    /// Run `input`, and come back when the driver has.
    fn run(&mut self, input: &[u8]) {
        self.give(input);
        let answer = self.0.stdout.as_mut().unwrap().read_exact(&mut [0]);
        answer.expect("the driver answers");
    }

    fn give(&mut self, input: &[u8]) {
        let frames = self.0.stdin.as_mut().unwrap();
        let length = u32::try_from(input.len()).unwrap();
        frames.write_all(&length.to_le_bytes()).unwrap();
        frames.write_all(input).unwrap();
    }

    /// Its resident size, in KiB.
    #[cfg(target_os = "linux")]
    fn resident(&self) -> usize {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.0.id())).unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
        let size = line.and_then(|size| size.split_whitespace().next());
        size.unwrap().parse().unwrap()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

/// The edge map in `dir`, as the engine makes it.
fn edge_map(dir: &Path) -> PathBuf {
    let map = dir.join("coverage.shm");
    std::fs::write(&map, [0; 1 << 16]).unwrap();
    map
}

fn edges(map: &Path) -> BTreeSet<usize> {
    let bytes = std::fs::read(map).unwrap();
    assert_eq!(bytes.len(), 1 << 16);
    let set = bytes.iter().enumerate().filter(|(_, hits)| **hits != 0);
    set.map(|(edge, _)| edge).collect()
}

/// Clear the map in place, as the engine does before it runs an input again.
fn clear(map: &Path) {
    let mut file = std::fs::OpenOptions::new().write(true).open(map).unwrap();
    file.write_all(&[0; 1 << 16]).unwrap();
}

/// The harness of a run is started again after a finding or a hang: the edges
/// of the process before it stay in the map.
#[test]
fn a_new_process_leaves_the_edges_of_the_one_before_it() {
    for lane in LANES.into_iter().filter(|lane| lane.is_there()) {
        let dir = TestDir::new("driver-new-process");
        let map = edge_map(&dir);
        let mut first = lane.start(&dir, lane.two_ways, &map);
        first.run(b"a");
        first.run(b"b");
        let both = edges(&map);
        drop(first);
        lane.start(&dir, lane.two_ways, &map).run(b"b");
        assert!(edges(&map).is_superset(&both), "{}", lane.program);
    }
}

/// The engine clears the map to see which edges one input hits, however many
/// inputs the process has run before.
#[test]
fn a_cleared_map_has_the_edges_of_the_next_input() {
    for lane in LANES.into_iter().filter(|lane| lane.is_there()) {
        let dir = TestDir::new("driver-cleared-map");
        let map = edge_map(&dir);
        let mut driver = lane.start(&dir, lane.two_ways, &map);
        for _ in 0..300 {
            driver.run(b"a");
            driver.run(b"b");
        }
        let all = edges(&map);
        let mut hit_by = |input: &[u8]| {
            clear(&map);
            driver.run(input);
            edges(&map)
        };
        let (a, b, a_again) = (hit_by(b"a"), hit_by(b"b"), hit_by(b"a"));
        assert!(!a.is_empty(), "{}", lane.program);
        assert_eq!(a, a_again, "{}", lane.program);
        let both: BTreeSet<usize> = a.union(&b).copied().collect();
        assert!(
            a.len() < both.len() && b.len() < both.len(),
            "{}",
            lane.program
        );
        assert!(all.is_superset(&both), "{}", lane.program);
    }
}

/// A target that loads text of its input makes a chunk of each: nothing of them
/// stays.
#[cfg(target_os = "linux")]
#[test]
fn the_lua_driver_keeps_none_of_the_text_a_target_loads() {
    if !LUA.is_there() {
        return;
    }
    let dir = TestDir::new("driver-loaded-text");
    let target = "\
return function(data)
  return load('return ' .. string.format('%q', data))()
end
";
    let mut driver = LUA.start(&dir, target, &edge_map(&dir));
    let mut run = |inputs: std::ops::Range<u32>| {
        for n in inputs {
            let mut input = [b'x'; 4096];
            input[..4].copy_from_slice(&n.to_le_bytes());
            driver.run(&input);
        }
        driver.resident()
    };
    let before = run(0..1000);
    let after = run(1000..6000);
    assert!(after < before + 8192, "{before} KiB, then {after} KiB");
}

/// What the JavaScript driver says of a target that ends in an error, run on one
/// input with `map` as its edge map, and a ring for what it compares, or with
/// neither, and what the target prints.
fn javascript_error(
    dir: &Path,
    target: &str,
    flags: &[&str],
    map: Option<&Path>,
) -> (String, String) {
    let lane = Lane {
        flags: &[],
        ..JAVASCRIPT
    };
    let started = lane.command(dir, target);
    let mut command = Command::new("node");
    command.args(flags).args(started.get_args());
    for (name, value) in started.get_envs() {
        command.env(name, value.unwrap());
    }
    let input = dir.join("input");
    std::fs::write(&input, "x").unwrap();
    command.arg(&input).env_remove("BHF_COV_SHM");
    if let Some(map) = map {
        command.env("BHF_COV_SHM", map);
        command.env("BHF_CMP_SHM", comparison_ring(dir));
    }
    let output = command.output().unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(86), "{said}");
    (said, String::from_utf8(output.stdout).unwrap())
}

/// A JavaScript target has counters put into its source, and calls around what it
/// compares. It does with them what it does without, and what it throws says the
/// same: the message, the names of the functions, the lines and the columns.
#[test]
fn a_javascript_target_does_the_same_with_counters() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-counters");
    let (without, uncounted) = javascript_error(&dir, EVERY_SHAPE, &[], None);
    assert!(without.contains("chain 2 two"), "{without}");
    assert!(without.contains("at o.l (/"), "{without}");
    let (with, counted) = javascript_error(&dir, EVERY_SHAPE, &[], Some(&edge_map(&dir)));
    assert_eq!(with, without);
    // The target says whether there are counters, and shows its source without them.
    assert_eq!((&*uncounted, &*counted), ("false\n", "true\n"));
}

/// Every way that a branch is written, and every place that a function has its name
/// from. For an arrow function in parentheses V8 guesses one or none, from version to
/// version and by what is around it.
const EVERY_SHAPE: &str = r"#!/usr/bin/env node
'use strict'; 'and more'
const vm = require('vm'); const sourceOf = Function.prototype.toString;
const names = []; const boom = (what) => { throw new Error(what); };
const o = { a: (x) => x ? boom('arrow') : 1, b: function () { return boom('function'); }, ['c' + 1]: () => boom('computed'), get d() { return boom('getter'); }, set e(v) { boom('setter' + v); }, async f() { boom('async'); }, *g() { yield 1; boom('generator'); } };
function assignAll(x) {
  o.h = null || function () { boom('right of ||'); }; o.i = 0 ?? (() => boom('right of ??')); o.j = 1 && function () { boom('right of &&'); };
  o.k = o ? () => boom('arm') : () => x; o.l = o ? function () { boom('function arm'); } : x ? 1 : 2;
  let p; p ||= () => boom('if not set'); o.m ??= function () { boom('if null'); }; o.n = p; o.p = [() => boom('in a list'), x || 1][0];
}
class A { constructor(x) { this.x = x; if (x > 4) boom('constructor'); } static s(x) { return x ? A.t(x) : 0; } static t(x) { return x > 1 ? A.s(x - 1) : boom('static'); } #r = (x) => x || boom('field'); u(x) { return this.#r(x); } static { this.v = () => boom('static block'); } }
class B extends A { constructor() { super(1); this.w = (() => boom('in a constructor')); } u(x) { return super.u(x); } }
function noBlock(x) { if (x) boom('no block'); else return 1
  return 2 }
function dangling(a, b) { if (a) if (b) return 1; else return 2; return 3; }
function chain(x) { if (x === 1) return 'one'; else if (x === 2) return 'two'
  else if (x === 3) { return 'three' } else boom('chain'); }
function noSemicolon(x) { let r = 0
  if (x) r++
  while (r < x) r++
  do r--
  while (r > 3)
  for (const i in [1, 2]) r += i
  for (const i of [1, 2]) r += i; for (;;) if (r) break; else r = 1
  return r }
function cases(x) { switch (x) { case 1: case 2: return 'low'; case 3: { x = 4 } case 4: x += 1; default: x += 10; case 5: return x } }
function noDefault(x) { switch (x) { case 1: return 'one'
  case 2: x = 'fell' } return x }
function empty(x) { switch (x) { } switch (x) { case 1: } if (x); for (; x-- > 0;); return x }
function labels(x) { outer: for (let i = 0; i < 3; i++) inner: for (let j = 0; j < 3; j++) { if (j === x) continue outer; if (i === x) break outer; names.push(i * 3 + j); } return names.length }
function caught(x) { try { if (x) throw x; return 'none' } catch { return 'caught' } finally { names.push('f') } }
function named(x) { try { null.y } catch ({ message }) { return message + x } }
function strict() { 'use strict'
  return this === undefined }
const arrows = [(x) => ({ x }), (x) => (x, x + 1), (x) => (y) => x && y || -1, ({ a = 1 && 2, b: [c = a ? 3 : 4] = [] } = {}) => a + c, (...r) => r.length ? r : [], x => x in { 1: 1 } ? 'in' : 'out'];
function* gen(x) { const y = x && (yield x); const z = y ? yield* [y, 1] : yield; return z || y }
async function awaits(x) { for await (const y of [x, 2]) names.push(y); return x ? await x : (await 1, 3) }
function regex(x) { return x ? /a\/[/]b/g.test('a//b') : x / 2 / 1 }
function templates(x) { return `a${x ? `b${x && 1}` : 'c'}` + ((s, ...v) => s.raw.join(v))`x${x}\n` }
function chained(x) { return x?.y?.(1) ?? x?.[0] ?? 'nothing' }
function call(x) { return (0, x ? o.none : o.other)?.call(1) ?? (x && o.toString)() }
function assign(x) { let y = null, z = { n: 0 }; y ??= x && 1; z.n ||= x ? 5 : 6; z.n &&= z.n + 1; let f; f ??= () => 1; return [y, z, f.name] }
function deep(x) { return x ? deep(x - 1) + (x % 2 ? 1 : 2) : 0 }
const KEY = 'keyword'; const map = new Map([['alpha', 1], [300, 2]])
function compares(x) { const s = x ? KEY : 'other'
  s === 'keyword' && names.push('is')
  map.has(s) === false && names.push('has')
  return[s]=='keyword', [s == KEY, KEY !== s, x * 1000 < 4500, -300 === x, s.startsWith('keyw'), s?.endsWith('word'), map.get(x * 100), typeof s === 'string', (x > 4 ? null : map).get('alpha')] }
function evals(x) { if (x > 300) return 1; return x > 2 ? eval('x === 3 || null.y') : new Function('x', 'return x.y.z')(x) }
const owners = [(x) => map.none.get('alpha'), (x) => o.n.includes('abc'), (x) => o.a(0).includes(x), (x) => (x ? null : undefined).has('alpha'), (x) => o['n'].get('alpha'), (x) => o[x].get('alpha'), (x) => map.none?.a.get(x) === undefined && map.none?.a === KEY, (x) => o.missing() === 'keyword', (x) => names[x ? 'no' : 'none'](x === KEY)];
const table = { noBlock, dangling, chain, noSemicolon, cases, noDefault, empty, labels, caught, named, strict, gen, regex, templates, chained, call, assign, deep, compares, evals };
exports.run = async function run(data) {
  const log = [];
  const note = (name, f) => {
    let r;
    try { r = f(); if (r && r.next) r = [r.next(0), r.next(1), r.next(2), r.next(3)]; } catch (e) { r = e.stack; }
    log.push(name + ' ' + (typeof r === 'string' ? r : JSON.stringify(r)));
  };
  assignAll(data.length);
  for (const x of [0, 1, 2, 3, 4, 5]) {
    for (const [name, f] of Object.entries(table)) note(`${name} ${x}`, () => f(x, x - 1));
    for (const f of owners) note(`owner ${x}`, () => f(x));
    for (const f of arrows) note(`arrow ${x}`, () => { const r = f(x); return typeof r === 'function' ? [r(x), r(0)] : r; });
    log.push('awaits ' + await awaits(x));
    note(`A ${x}`, () => new A(x).u(x)); note(`B ${x}`, () => new B().w()); note(`s ${x}`, () => A.s(x)); note('v', () => A.v());
  }
  note('d', () => o.d); note('e', () => { o.e = 1; }); note('g', () => [...o.g()]); note('a', () => o.a(1)); note('b', () => o.b()); note('c', () => o.c1());
  for (const k of 'hijklmnp') note(k, () => o[k]());
  try { await o.f(); } catch (e) { log.push(e.stack); }
  try { [1].forEach((x) => { [x].map(function () { boom('nested'); }); }); } catch (e) { log.push(e.stack); }
  log.push(names.join(), [...'hijklmnp'].map((k) => o[k].name).join());
  log.push(String(run), `${compares}`, sourceOf.call(B), String(sourceOf), `${o.l} ${Math.max}`, String(table) + o.a);
  log.push(vm.runInNewContext(`(${dangling})(1) + (${noDefault})(1)`));
  console.log(typeof __bhf_hits === 'object' && __bhf_hits.some(Boolean));
  throw new Error(log.join('\n'));
};
";

/// The stack of a file with a source map names the places of the original source,
/// which are told apart by the columns of the file when that has long lines.
#[test]
fn a_transpiled_target_has_the_places_of_its_source_with_counters() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-source-map");
    // What esbuild --minify --sourcemap makes of
    //
    //     export const run = (text: string) => {
    //       if (text.length > 2) {
    //         const last = (at: number): string =>
    //           at > 0 && text[at] === 'x'
    //             ? fail('x at ' + at)
    //             : text[at];
    //         return last(0) || last(1) ||
    //           last(2);
    //       }
    //     };
    //     function fail(what: string): never {
    //       const why = what
    //         .toUpperCase();
    //       throw new Error(why);
    //     }
    //
    // and a line that gives it an input that fails.
    let target = "\
var e=Object.defineProperty;var i=Object.getOwnPropertyDescriptor;var c=Object.getOwnPropertyNames;var g=Object.prototype.hasOwnProperty;var u=(r,n)=>{for(var o in n)e(r,o,{get:n[o],enumerable:!0})},f=(r,n,o,t)=>{if(n&&typeof n==\"object\"||typeof n==\"function\")for(let s of c(n))!g.call(r,s)&&s!==o&&e(r,s,{get:()=>n[s],enumerable:!(t=i(n,s))||t.enumerable});return r};var h=r=>f(e({},\"__esModule\",{value:!0}),r);var w={};u(w,{run:()=>l});module.exports=h(w);var l=r=>{if(r.length>2){let n=o=>o>0&&r[o]===\"x\"?p(\"x at \"+o):r[o];return n(0)||n(1)||n(2)}};function p(r){let n=r.toUpperCase();throw new Error(n)}0&&(module.exports={run});
module.exports = { run: () => { console.log(typeof __bhf_hits === 'object' && __bhf_hits.some(Boolean)); l('0x') || l(['', '', 'x']); } };
//# sourceMappingURL=target.js.map
";
    std::fs::write(
        dir.join("target.js.map"),
        r#"{"version": 3, "sources": ["target.ts"], "mappings": "4ZAAA,IAAAA,EAAA,GAAAC,EAAAD,EAAA,SAAAE,IAAA,eAAAC,EAAAH,GAAO,IAAME,EAAOE,GAAiB,CACnC,GAAIA,EAAK,OAAS,EAAG,CACnB,IAAMC,EAAQC,GACZA,EAAK,GAAKF,EAAKE,CAAE,IAAM,IACnBC,EAAK,QAAUD,CAAE,EACjBF,EAAKE,CAAE,EACb,OAAOD,EAAK,CAAC,GAAKA,EAAK,CAAC,GACtBA,EAAK,CAAC,CACV,CACF,EACA,SAASE,EAAKC,EAAqB,CACjC,IAAMC,EAAMD,EACT,YAAY,EACf,MAAM,IAAI,MAAMC,CAAG,CACrB", "names": []}"#,
    )
    .unwrap();
    let maps = ["--enable-source-maps"];
    let (without, uncounted) = javascript_error(&dir, target, &maps, None);
    for place in ["target.ts:14:9", "target.ts:5:11", "target.ts:8:7"] {
        assert!(without.contains(place), "{without}");
    }
    let (with, counted) = javascript_error(&dir, target, &maps, Some(&edge_map(&dir)));
    assert_eq!(with, without);
    assert_eq!((&*uncounted, &*counted), ("false\n", "true\n"));
}

/// A target can put its input into a message. The report has it as it is, whatever it
/// looks like, and is there at once: it is part of the time that the input has.
#[test]
fn a_javascript_error_with_a_long_message_is_told_of_at_once() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-long-message");
    for piece in [
        "x",
        "word ",
        "\\n",
        " ",
        "(",
        "1:1:",
        ":1:1)",
        "    at f (/a/b.js:1:1)\\n",
        "    at :1:1) (",
    ] {
        let target = format!(
            "exports.run = () => {{ throw new Error('unexpected ' + '{piece}'.repeat({})); }};\n",
            (1 << 16) / piece.len()
        );
        let began = std::time::Instant::now();
        let (with, _) = javascript_error(&dir, &target, &[], Some(&edge_map(&dir)));
        let took = began.elapsed();
        assert!(
            took < std::time::Duration::from_secs(5),
            "{piece:?}: {took:?}"
        );
        let (without, _) = javascript_error(&dir, &target, &[], None);
        assert!(with == without, "{piece:?} is not as it was");
    }
}

/// Either way that a branch goes has an edge the other has not, however the source
/// writes it.
#[test]
fn a_javascript_branch_has_an_edge_for_either_way() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-branches");
    let shapes = [
        "if (way) count = 1;",
        "if (way) { count = 1; } else if (count === 0) count = 2;",
        "count = way ? 1 : 2;",
        "count = way && 1;",
        "count = way || 1;",
        "count = (way ? null : 0) ?? 1;",
        "for (let at = 0; at < way; at++) count++;",
        "for (const one of 'x'.repeat(way)) count++;",
        "for (const one in 'x'.repeat(way)) count++;",
        "let left = way; while (left > 0) left--;",
        "switch (way) { case 1: count = 1; }",
        "switch (way) { case 0: case 1: count = 1; }",
        "try { if (way) throw way; } catch { count = 1; }",
        "count ||= way; count &&= 2;",
        "count = [() => 1, () => 2][way]();",
    ];
    let bodies: Vec<String> = shapes
        .iter()
        .map(|shape| format!("  (way) => {{ let count = 0; {shape} return count; }},\n"))
        .collect();
    let target = format!(
        "const shapes = [\n{}];\nexports.run = (data) => shapes[data.charCodeAt(0) - 65](data.charCodeAt(1) - 48);\n",
        bodies.concat()
    );
    let map = edge_map(&dir);
    let mut driver = JAVASCRIPT.start(&dir, &target, &map);
    for (shape, letter) in shapes.iter().zip(b'A'..) {
        let mut hit = |way| {
            clear(&map);
            driver.run(&[letter, way]);
            edges(&map)
        };
        let ways = [hit(b'0'), hit(b'1')];
        assert!(
            ways[0].difference(&ways[1]).count() > 0,
            "{shape}: {ways:?}"
        );
        assert!(
            ways[1].difference(&ways[0]).count() > 0,
            "{shape}: {ways:?}"
        );
    }
}

fn python_has_monitoring() -> bool {
    let check = "import sys; sys.exit(not hasattr(sys, 'monitoring'))";
    PYTHON.is_there()
        && Command::new("python3")
            .args(["-c", check])
            .status()
            .unwrap()
            .success()
}

/// So has a branch in Python, where the interpreter can report one, on a line of
/// its own or not. A loop that runs has one that a loop that does not has not:
/// both end.
#[test]
fn a_python_branch_has_an_edge_for_either_way() {
    if !python_has_monitoring() {
        return;
    }
    let dir = TestDir::new("driver-python-branches");
    let shapes = [
        "count = 1 if way else 2",
        "count = way and 1",
        "count = way or 1",
        "count = len([one for one in [1] if one == way])",
        "count = sum(range(way)) if 0 < way < 9 else 0",
        "if way: count = 1",
        "for one in range(way): count += one",
        "while way: way = 0",
    ];
    let bodies: Vec<String> = shapes
        .iter()
        .map(|shape| format!("def shape(way):\n    count = 0\n    {shape}\n    return count\nshapes.append(shape)\n"))
        .collect();
    let target = format!(
        "shapes = []\n{}def bhf_run_one(data):\n    return shapes[data[0] - 65](data[1] - 48)\n",
        bodies.concat()
    );
    let map = edge_map(&dir);
    let mut driver = PYTHON.start(&dir, &target, &map);
    for (shape, letter) in shapes.iter().zip(b'A'..) {
        let mut hit = |way| {
            clear(&map);
            driver.run(&[letter, way]);
            edges(&map)
        };
        let ways = [hit(b'0'), hit(b'1')];
        let is_loop = shape.starts_with("for") || shape.starts_with("while");
        assert!(
            is_loop || ways[0].difference(&ways[1]).count() > 0,
            "{shape}: {ways:?}"
        );
        assert!(
            ways[1].difference(&ways[0]).count() > 0,
            "{shape}: {ways:?}"
        );
    }
}

/// Code that has been reported runs at its own speed: the target times a loop
/// that is followed against the same one in a file that is not.
#[test]
fn a_python_loop_that_ran_before_is_not_slowed() {
    if !python_has_monitoring() {
        return;
    }
    let dir = TestDir::new("driver-python-loop");
    let target = "\
import time
LOOP = '''
def loop(n):
    total = 0
    for one in range(n):
        if one & 1:
            total += one
        else:
            total -= 1
    return total
'''
exec(compile(LOOP, __file__, 'exec'))
followed = loop
exec(compile(LOOP, '<elsewhere>', 'exec'))
def least(f):
    took = []
    for _ in range(9):
        began = time.process_time()
        f(30000)
        took.append(time.process_time() - began)
    return min(took)
def bhf_run_one(data):
    assert least(followed) < 3 * least(loop)
";
    let mut driver = PYTHON.start(&dir, target, &edge_map(&dir));
    driver.run(b"first");
    driver.run(b"second");
}

/// An input takes as long as the target is at it, however much else is loaded.
#[test]
fn a_large_javascript_program_does_not_slow_an_input() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-large");
    let target = "\
const all = [];
for (let n = 0; n < 40; n++) all.push(new Function('x', 'return x;'));
"
    .to_owned()
        + &"all.push((x) => x ? 1 : 0); all[all.length - 1](1);\n".repeat(20_000)
        + "exports.run = (data) => data.length > 3 ? 1 : 2;\n";
    let mut driver = JAVASCRIPT.start(&dir, &target, &edge_map(&dir));
    let took = (0..50).map(|_| {
        let began = std::time::Instant::now();
        driver.run(b"abcd");
        began.elapsed()
    });
    let least = took.min().unwrap();
    assert!(least < std::time::Duration::from_millis(3), "{least:?}");
}

/// A Python new enough for `match`, in a target whose comparisons are recorded.
fn python_records() -> bool {
    let check = "import sys; sys.exit(sys.version_info < (3, 10))";
    PYTHON.is_there()
        && Command::new("python3")
            .args(["-c", check])
            .status()
            .unwrap()
            .success()
}

/// The ring for what a target compares in `dir`. The driver makes its file: `bhf
/// auto` starts the harness first, and makes a file that is not there later.
fn comparison_ring(dir: &Path) -> PathBuf {
    dir.join("comparisons.shm")
}

/// Start the driver of `lane` with a ring for the comparisons in `dir`.
fn start_recording(lane: &Lane, dir: &Path, target: &str) -> (Driver, PathBuf) {
    let ring = comparison_ring(dir);
    let mut child = lane
        .command(dir, target)
        .env("BHF_FRAMED", "1")
        .env("BHF_COV_SHM", edge_map(dir))
        .env("BHF_CMP_SHM", &ring)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
    (Driver(child), ring)
}

/// Run `input` with the ring armed or not: the pairs that were compared, a number
/// in its bytes from the lowest on.
fn compared(
    driver: &mut Driver,
    ring: &Path,
    input: &[u8],
    armed: bool,
) -> BTreeSet<(Vec<u8>, Vec<u8>)> {
    let mut file = std::fs::OpenOptions::new().write(true).open(ring).unwrap();
    file.write_all(&[u8::from(armed), 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    driver.run(input);
    let bytes = std::fs::read(ring).unwrap();
    let used = u32::from_ne_bytes(bytes[4..8].try_into().unwrap());
    assert_eq!(used >> 31, u32::from(armed), "it says that it recorded");
    let mut records = &bytes[8..8 + (used & !(1 << 31)) as usize];
    let mut pairs = BTreeSet::new();
    while !records.is_empty() {
        let (a, b) = (usize::from(records[5]), usize::from(records[6]));
        let operands = &records[8..8 + a + b];
        pairs.insert((operands[..a].to_vec(), operands[a..].to_vec()));
        records = &records[(8 + a + b).next_multiple_of(4)..];
    }
    pairs
}

/// Python has no event for a comparison: an input whose comparisons the engine asks
/// for tells of them, however the source writes them.
#[test]
fn a_python_target_tells_what_it_compares() {
    if !python_records() {
        return;
    }
    let dir = TestDir::new("driver-python-comparisons");
    let shapes: [(&str, &[u8], &[u8]); 28] = [
        ("return data[:4] == b'\\x89FRM'", b"move", b"\x89FRM"),
        ("return b'\\x89FRM' != data[:4]", b"\x89FRM", b"move"),
        ("return word == 'snapshot'", b"move", b"snapshot"),
        ("return word < WORDS[0]", b"move", b"GET"),
        (
            "return size == 0x1CEB00DA",
            b"\x02\x01\0\0",
            b"\xda\0\xeb\x1c",
        ),
        ("return 10 < size < limit()", b"\x02\x01", b"\x88\x13"),
        ("return size == -2", b"\x02\x01", b"\xfe\xff"),
        ("return digit == 700", b"7", b"700"),
        ("return size == Kind.HELLO", b"\x02\x01", b"BA"),
        ("return 'needle' in text", b"needle", b"move \x01"),
        ("return word in ('GET', 'POST')", b"move", b"POST"),
        ("return word not in {'GET': 1}", b"move", b"GET"),
        ("return text.startswith('BEGIN')", b"BEGIN", b"move "),
        ("return text.endswith(('END', 'FIN'))", b"FIN", b"\x02 7"),
        ("return data.find(b'\\x01\\x01')", b"\x01\x01", b"mo"),
        ("return data.partition(b'=')", b"=", b""),
        ("return ', ' in text", b", ", b""),
        ("return TABLE.get(word, 3)", b"move", b"alpha"),
        ("return TABLE[word]", b"move", b"beta"),
        ("return [one for one in data if one == 200]", b"7", b"\xc8"),
        ("return (lambda one: one == 'four')(word)", b"move", b"four"),
        ("return Box(word).is_it()", b"move", b"inner"),
        // A loop leaves room for what follows it.
        (
            "for one in range(50000): one == 70000\n    return word == 'after'",
            b"move",
            b"after",
        ),
        (
            "match word:\n        case 'quit' | 'exit': return 1",
            b"move",
            b"exit",
        ),
        (
            "match text.split(' '):\n        case ['go', _]: return 1",
            b"move",
            b"go",
        ),
        (
            "match {'kind': word}:\n        case {'kind': 'k'}: return 1",
            b"move",
            b"k",
        ),
        (
            "match {-1: word}:\n        case {-1: 'minus'}: return 1",
            b"move",
            b"minus",
        ),
        (
            "match size:\n        case Kind.HELLO: return 1",
            b"\x02\x01",
            b"BA",
        ),
    ];
    let bodies: Vec<String> = shapes
        .iter()
        .map(|(shape, _, _)| {
            format!(
                "def shape(data, text, word, size, digit):\n    {shape}\nshapes.append(shape)\n"
            )
        })
        .collect();
    let target = format!(
        "\
import enum
class Kind(enum.IntEnum):
    HELLO = 0x4142
class Box:
    __inner = 'inner'
    def __init__(self, word): self.word = word
    def is_it(self): return self.word == self.__inner
TABLE = {{'alpha': 1, 'beta': 2}}
WORDS = ['GET', 'POST']
def limit(): return 5000
shapes = []
{}
def bhf_run_one(data):
    data, shape = data[1:], shapes[data[0] - 65]
    text = data.decode('latin-1')
    return shape(data, text, text.split(' ')[0], int.from_bytes(data[5:7], 'big'), int(text[8]))
",
        bodies.concat()
    );
    let (mut driver, ring) = start_recording(&PYTHON, &dir, &target);
    let reports_each_line = !python_has_monitoring();
    for ((shape, a, b), letter) in shapes.iter().zip(b'A'..) {
        if reports_each_line && shape.starts_with("for ") {
            // An input that takes this long is not run again to be recorded.
            continue;
        }
        let input = [&[letter], &b"move \x01\x02 7"[..]].concat();
        assert!(compared(&mut driver, &ring, &input, false).is_empty());
        let pairs = compared(&mut driver, &ring, &input, true);
        assert!(
            pairs.contains(&(a.to_vec(), b.to_vec())),
            "{shape}: {pairs:?}"
        );
    }
}

/// `bhf auto .` puts its work directory, and with it the driver, into the directory of
/// the target. The driver is no part of the target there either.
#[test]
fn the_python_driver_is_no_part_of_the_target_that_it_is_in() {
    if !python_records() {
        return;
    }
    let dir = TestDir::new("driver-python-inside");
    let place = dir.join("bhf_work");
    std::fs::create_dir(&place).unwrap();
    let runtime = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../python_runtime");
    for file in ["bhf_driver.py", "bhf_cov.py", "bhf_cmp.py"] {
        std::fs::copy(runtime.join(file), place.join(file)).unwrap();
    }
    let inside = Lane {
        driver: String::leak(place.join("bhf_driver.py").to_str().unwrap().to_owned()),
        ..PYTHON
    };
    let mut seen = Vec::new();
    for lane in [&PYTHON, &inside] {
        let (mut driver, ring) = start_recording(lane, &dir, PYTHON.two_ways);
        let pairs = compared(&mut driver, &ring, b"b", true);
        driver.run(b"a");
        seen.push((pairs, edges(&dir.join("coverage.shm"))));
    }
    assert_eq!(seen[0].0, [(b"b".to_vec(), b"a".to_vec())].into());
    assert_eq!(seen[0], seen[1]);
}

/// A target does the same when its comparisons are recorded: what it compares in
/// which order, results that are no bool, and errors with the lines they come from.
#[test]
fn a_python_target_does_the_same_when_its_comparisons_are_recorded() {
    if !python_records() {
        return;
    }
    let dir = TestDir::new("driver-python-recorded");
    let (mut driver, ring) = start_recording(&PYTHON, &dir, EVERY_COMPARISON);
    let pairs = compared(&mut driver, &ring, b"x", true);
    assert!(
        pairs.contains(&(b"x".to_vec(), b"last".to_vec())),
        "{pairs:?}"
    );
    let results = std::fs::read_to_string(dir.join("results")).unwrap();
    let runs: Vec<&str> = results.lines().collect();
    // The run that is judged, and the one that is recorded.
    assert_eq!(runs.len(), 2);
    assert!(runs[0].contains("('fails', 'KeyError', 59, "), "{results}");
    assert_eq!(runs[0], runs[1]);
    // The next input finds the functions as they were.
    assert!(compared(&mut driver, &ring, b"x", false).is_empty());
    let results = std::fs::read_to_string(dir.join("results")).unwrap();
    assert_eq!(results.lines().count(), 3);
    assert_eq!(results.lines().next(), results.lines().last());
}

/// What a comparison can be in Python.
const EVERY_COMPARISON: &str = r#"
import os, sys
log = []

class Odd:
    """Its comparisons are no bools, and are told of."""
    def __init__(self, n): self.n = n
    def __eq__(self, other): log.append(('eq', self.n)); return [self.n]
    def __lt__(self, other): log.append(('lt', self.n)); return self.n and Odd(self.n - 1)
    def __contains__(self, one): log.append(('in', one)); return 'yes'
    def __bool__(self): log.append(('bool', self.n)); return self.n > 1
    def __getitem__(self, key): log.append(('item', key)); return key
    def __getattr__(self, name): log.append(('attribute', name)); raise AttributeError(name)
    def startswith(self, *args, **named): return args, named
    def __repr__(self): return 'Odd(%d)' % self.n

def told(name, value):
    log.append(name)
    return value

def order():
    return told('a', 1) < told('b', 2) < told('c', 1) < told('d', 4)

def odd():
    o = Odd(3)
    return o == 1, o < 2 < 9, 5 in o, 'k' not in o, o['key'], o.startswith('x', end=3, site=4, bound=5), (o < 1) is None

def closure(n):
    def inner(x):
        return x == n, [y for y in range(n) if y != x], lambda z: z in (n, x)
    one, two, three = inner(3)
    return one, two, three(3), three(9)

def generator(n):
    got = yield n == 1
    while got != 'stop':
        got = yield (got in ('a', 'b'), got)
    return 'done' == got

def generated():
    made = generator(1)
    out = [next(made), made.send('a'), made.send('z')]
    try:
        made.send('stop')
    except StopIteration as end:
        out.append(end.value)
    return out

def fails(kind, x):
    if kind == 'type': return x < 'a'
    if kind == 'attribute':
        return (
            x
            == 1
            and x.nothing
            == 2
        )
    if kind == 'key':
        return {'a': 1}[
            'b'
        ]
    if kind == 'index': return [1, 2][x == 1 and 7 or 9]
    if kind == 'container': return x in 5
    if kind == 'assert': assert x == 'no', 'what'

def errors():
    for kind in ('type', 'attribute', 'key', 'index', 'container', 'assert'):
        try:
            yield fails(kind, 1)
        except Exception as error:
            trace = error.__traceback__.tb_next
            yield trace.tb_frame.f_code.co_name, type(error).__name__, trace.tb_lineno, str(error)

class Base:
    v = 3
    def same(self, x): return x == 4, type(self).__name__

class Sub(Base):
    @staticmethod
    def static(x): return x == 4
    @classmethod
    def of_class(cls, x): return x == 4, cls.__name__
    @property
    def is_three(self): return self.v == 3
    def same(self, x): return super().same(x) == (True, 'Sub'), super().same(x)
    def walrus(self, xs): return [y for x in xs if (y := x * 2) > 3], y

def matching(x):
    match x:
        case 1 | 2: return 'small'
        case 'a': return 'a'
        case -5: return 'minus'
        case [1, *rest] if rest == [2]: return 'list', rest
        case ['go', str(where), ('n' | 's') as way]: return where, way
        case {'kind': 'x', 'n': n}: return 'kind', n
        case Sub(): return 'class'
        case None: return 'none'
        case _: return 'other'

def matched():
    subjects = 1, 2, 'a', -5, [1, 2], [1, 3], ['go', 'home', 's'], ['go', 1, 's'], {'kind': 'x', 'n': 9}, {'kind': 'y'}, Sub(), None, 7.5
    return [matching(x) for x in subjects]

def subscripts(d, k, l):
    d[k] = l[0]; d[k] += 1; del d['gone']
    return d[k], l[1:], l[-1], l[::2], d['a'], f"{k == 'a'=} {k!r:>5}", type(k) is str, k is not None

def bhf_run_one(data):
    del log[:]
    s = Sub()
    results = [
        order(), odd(), closure(4), generated(), list(errors()), matched(),
        s.static(4), s.of_class(4), s.is_three, s.same(4), s.walrus([1, 2, 3]),
        subscripts({'a': 1, 'gone': 2}, 'a', [5, 6, 7]), 'abc'.startswith(*('a', 1)),
        {'x': 1}.get(*('y',), **{}), data == b'last', list(log),
    ]
    with open(os.path.join(os.path.dirname(__file__), 'results'), 'a') as out:
        out.write(repr(results) + '\n')
"#;

/// So does a JavaScript target.
#[test]
fn a_javascript_target_tells_what_it_compares() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-comparisons");
    let shapes: [(&str, &[u8], &[u8]); 25] = [
        ("return head.equals(MAGIC)", b"\x89FRM", b"move"),
        ("return word === 'snapshot'", b"move", b"snapshot"),
        ("return KIND.HELLO != word", b"hello", b"move"),
        ("return `snapshot` == word", b"move", b"snapshot"),
        (
            "return size === 0x1CEB00DA",
            b"\x02\x01\0\0",
            b"\xda\0\xeb\x1c",
        ),
        ("return size > 5000", b"\x02\x01", b"\x88\x13"),
        ("return -300 <= size", b"\x02\x01", b"\xd4\xfe"),
        ("return BigInt(size) === 5000n", b"\x02\x01", b"\x88\x13"),
        ("return digit === 700", b"7", b"700"),
        ("return text.startsWith('BEGIN')", b"BEGIN", b"move "),
        ("return text.endsWith('END')", b"END", b"\x02 7"),
        ("return text.includes('needle')", b"needle", b""),
        ("return text.indexOf('needle')", b"needle", b"move \x01"),
        ("return text.split(', ')", b", ", b""),
        ("return head.indexOf('mag')", b"mag", b""),
        ("return LIST.includes(word)", b"move", b"POST"),
        ("return TABLE.get(word)", b"move", b"alpha"),
        ("return TABLE?.has(word)", b"move", b"beta"),
        ("return new Set(LIST).has(word)", b"move", b"GET"),
        ("return new Box(word).isIt()", b"move", b"inner"),
        (
            "for (let n = 0; n < 50000; n++) if (n === 70000) return; return word === 'after'",
            b"move",
            b"after",
        ),
        (
            "switch (word) { case 'quit': case 'exit': return 1; }",
            b"move",
            b"exit",
        ),
        (
            "switch (word) { case KIND.HELLO: return 1; }",
            b"move",
            b"hello",
        ),
        (
            "switch (size) { case 1: return 1; case 0x4142: return 2; }",
            b"\x02\x01",
            b"BA",
        ),
        (
            "return [word].map((one) => one === 'four')",
            b"move",
            b"four",
        ),
    ];
    let bodies: Vec<String> = shapes
        .iter()
        .map(|(shape, _, _)| format!("(data, head, text, word, size, digit) => {{ {shape} }},\n"))
        .collect();
    let target = format!(
        "\
const KIND = {{ HELLO: 'hello' }}; const LIST = ['GET', 'POST'];
const TABLE = new Map([['alpha', 1], ['beta', 2]]); const MAGIC = Buffer.from('\\x89FRM', 'latin1');
class Box {{ #inner = 'inner'; constructor(word) {{ this.word = word; }} isIt() {{ return this.word === this.#inner; }} }}
const shapes = [
{}];
exports.run = (input) => {{
  const data = Buffer.from(input.slice(1), 'latin1'); const text = data.toString('latin1');
  shapes[input.charCodeAt(0) - 65](data, data.subarray(0, 4), text, text.split(' ')[0], data.readUInt16BE(5), Number(text[8]));
}};
",
        bodies.concat()
    );
    let (mut driver, ring) = start_recording(&JAVASCRIPT, &dir, &target);
    for ((shape, a, b), letter) in shapes.iter().zip(b'A'..) {
        let input = [&[letter], &b"move \x01\x02 7"[..]].concat();
        assert!(compared(&mut driver, &ring, &input, false).is_empty());
        let pairs = compared(&mut driver, &ring, &input, true);
        assert!(
            pairs.contains(&(a.to_vec(), b.to_vec())),
            "{shape}: {pairs:?}"
        );
    }
}

/// What a JavaScript target compares is not touched when it is recorded: nothing
/// is asked twice, and none of the target's code runs for it.
#[test]
fn a_javascript_target_does_the_same_when_its_comparisons_are_recorded() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-recorded");
    let target = "\
const log = []; const told = (name, value) => { log.push(name); return value; };
const odd = { toString() { log.push('toString'); return 'keyword'; }, valueOf() { log.push('valueOf'); return 70000; } };
const holder = { get word() { log.push('get'); return 'keyword'; }, has(x) { return this === holder && x; } };
const trap = new Proxy([], { get(_, name) { log.push(String(name)); }, getPrototypeOf() { log.push('prototype'); return null; } });
const nested = (x) => (x > 0 ? nested(x - 1) === told(x, `is ${x}`) : 'done');
exports.run = (data) => {
  log.length = 0;
  const map = new Map([['alpha', trap]]);
  const results = [
    told('a', data) === told('b', 'word'), told('c', 300) > told('d', 70000), told('e', map).get(told('f', 'alpha')) === trap,
    odd == 'keyword', odd < 70001, odd === 'keyword', holder.word === 'keyword', holder.word.startsWith('key'), holder.has('something'),
    trap === 'keyword', trap == holder, map.has(trap), [trap].includes(odd), 'abc'.startsWith(odd), nested(3), 0 / 0 === NaN,
  ];
  switch (told('of', data)) { case told('one', data + data): case told('two', data): log.push('found'); case 'other': log.push('through'); }
  let many = 0;
  for (let n = 0; n < 30000; n++) if (n * 7 === 70000 || data === `${n}`) many++;
  require('fs').appendFileSync(__dirname + '/results', JSON.stringify([results.map(String), log, many]) + '\\n');
};
";
    let mut plain = JAVASCRIPT.start(&dir, target, &edge_map(&dir));
    plain.run(b"wo");
    let (mut driver, ring) = start_recording(&JAVASCRIPT, &dir, target);
    assert!(compared(&mut driver, &ring, b"wo", false).is_empty());
    let pairs = compared(&mut driver, &ring, b"wo", true);
    let last = (b"wo".to_vec(), b"wowo".to_vec());
    assert!(pairs.contains(&last), "{pairs:?}");
    let results = std::fs::read_to_string(dir.join("results")).unwrap();
    let runs: Vec<&str> = results.lines().collect();
    assert_eq!(runs.len(), 3);
    assert!(runs[0].contains("\"through\""), "{results}");
    assert_eq!(runs[0], runs[1]);
    assert_eq!(runs[0], runs[2]);
}

/// A JavaScript target that takes a path has each input in a file of its own, in
/// memory where the host has a place for that, and none of them stays.
#[test]
fn a_javascript_target_has_its_input_file_in_memory() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-path");
    let target = "\
const fs = require('fs');
exports.run = (file) => {
  fs.writeFileSync(`${file}.out`, 'beside');
  fs.appendFileSync(__dirname + '/seen', `${file} ${fs.readFileSync(file)}\\n`);
  if (fs.readFileSync(file, 'utf8') === 'the last') process.exit(1);
};
";
    let mut child = JAVASCRIPT
        .command(&dir, target)
        .env("BHF_FRAMED", "1")
        .env("BHF_JS_ARG", "path")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
    let mut driver = Driver(child);
    driver.run(b"first");
    driver.run(b"second");
    // The target can end the process, and so can a finding, before its call returns.
    driver.give(b"the last");
    driver.0.wait().unwrap();
    let seen = std::fs::read_to_string(dir.join("seen")).unwrap();
    let files: Vec<(&str, &str)> = seen
        .lines()
        .map(|line| line.split_once(' ').unwrap())
        .collect();
    assert_eq!(
        (files[0].1, files[1].1, files[2].1),
        ("first", "second", "the last")
    );
    assert_ne!(files[0].0, files[1].0);
    let memory = Path::new("/dev/shm/bhf-test-js-can-write");
    let in_memory = std::fs::write(memory, "").is_ok() && std::fs::remove_file(memory).is_ok();
    for (file, _) in files {
        assert_eq!(file.starts_with("/dev/shm/bhf-js-"), in_memory, "{file}");
        assert!(!Path::new(file).parent().unwrap().exists(), "{file}");
    }
}

/// The files of a process that was killed, as one that hangs is, go when the next one
/// starts. Those of one that is at work stay.
#[cfg(target_os = "linux")]
#[test]
fn the_input_file_of_a_killed_javascript_process_goes_with_the_next() {
    if !JAVASCRIPT.is_there() {
        return;
    }
    let dir = TestDir::new("driver-js-killed");
    let target = "\
const fs = require('fs');
exports.run = (file) => {
  fs.mkdirSync(`${file}.d/inner`, { recursive: true });
  fs.writeFileSync(`${file}.d/inner/beside`, 'beside');
  fs.writeFileSync(`${__dirname}/${process.pid}.new`, file);
  fs.renameSync(`${__dirname}/${process.pid}.new`, `${__dirname}/${process.pid}`);
  const never = new Int32Array(new SharedArrayBuffer(4));
  if (fs.readFileSync(file, 'utf8') === 'hang') Atomics.wait(never, 0, 0, 60000);
};
";
    let start = |input: &[u8]| {
        let mut child = JAVASCRIPT
            .command(&dir, target)
            .env("BHF_FRAMED", "1")
            .env("BHF_JS_ARG", "path")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        let mut driver = Driver(child);
        driver.give(input);
        let told = dir.join(driver.0.id().to_string());
        for _ in 0..1000 {
            if let Ok(file) = std::fs::read_to_string(&told) {
                return (driver, PathBuf::from(file));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the target has no input");
    };
    let (mut killed, left) = start(b"hang");
    let (mut at_work, held) = start(b"hang");
    killed.0.kill().unwrap();
    killed.0.wait().unwrap();
    assert!(left.exists());
    let (_next, _) = start(b"x");
    assert!(!left.parent().unwrap().exists(), "{left:?}");
    assert!(held.exists(), "{held:?}");
    at_work.0.kill().unwrap();
    at_work.0.wait().unwrap();
    let (_last, _) = start(b"x");
    assert!(!held.parent().unwrap().exists(), "{held:?}");
}
