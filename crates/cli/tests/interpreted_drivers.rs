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

const LANES: [&Lane; 6] = [&PYTHON, &JAVASCRIPT, &RUBY, &PERL, &PHP, &LUA];

impl Lane {
    fn is_there(&self) -> bool {
        let probe = Command::new(self.program).args(self.probe).output();
        let present = probe.is_ok_and(|output| output.status.success());
        if !support::require_tool(present, self.program) {
            eprintln!("skipping {}: not installed", self.program);
        }
        present
    }

    /// Start the driver in `dir` for the target of the source `target`, with
    /// `map` as its edge map.
    fn start(&self, dir: &Path, target: &str, map: &Path) -> Driver {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let file = dir.join(format!("target.{}", self.extension));
        std::fs::write(&file, target).unwrap();
        let mut harness = file.clone();
        if self.program == "lua" {
            // A harness has no edges of its own there.
            harness = dir.join("harness.lua");
            std::fs::write(&harness, format!("return dofile({file:?})\n")).unwrap();
        }
        let mut child = Command::new(self.program)
            .args(self.flags)
            .arg(root.join(self.driver))
            .env("BHF_FRAMED", "1")
            .env("BHF_COV_SHM", map)
            .env("BHF_TRACE_PREFIX", dir)
            .env("BHF_HARNESS", &harness)
            .env("BHF_HARNESS_MODULE", "target")
            .env("BHF_JS_MODULE", &harness)
            .env("BHF_JS_EXPORT", "run")
            .env("BHF_JS_ARG", "string")
            .env("PYTHONPATH", dir)
            .env("PERL5LIB", root.join("perl_runtime"))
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
        let frames = self.0.stdin.as_mut().unwrap();
        let length = u32::try_from(input.len()).unwrap();
        frames.write_all(&length.to_le_bytes()).unwrap();
        frames.write_all(input).unwrap();
        let answer = self.0.stdout.as_mut().unwrap().read_exact(&mut [0]);
        answer.expect("the driver answers");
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
