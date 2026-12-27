// SPDX-License-Identifier: Apache-2.0

//! The Lua driver's coverage hook runs only for the target's own chunks and
//! costs little there, and a stack overflow is located in the target. The
//! hook ran for every line event of every chunk, hashing the source path each
//! time (100–600x per line event), so deep recursion timed out unreported, and
//! an overflow was reported at `bhf_driver.lua:26`, inside the hook.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn lua() -> Option<&'static str> {
    ["lua5.4", "lua"].into_iter().find(|lua| {
        Command::new(lua)
            .args(["-e", "assert(_VERSION == 'Lua 5.4')"])
            .output()
            .is_ok_and(|out| out.status.success())
    })
}

fn driver() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lua_runtime/bhf_driver.lua")
}

/// Run the driver on one input for `harness`, tracing chunks under `prefix`.
fn run_driver(lua: &str, harness: &Path, prefix: &Path, covered: &Path) -> std::process::Output {
    let input = harness.with_file_name("input.bin");
    std::fs::write(&input, b"x").unwrap();
    Command::new(lua)
        .arg(driver())
        .arg(&input)
        .env("BHF_HARNESS", harness)
        .env("BHF_TRACE_PREFIX", prefix)
        .env("BHF_COVERED_LINES", covered)
        .output()
        .expect("run the Lua driver")
}

#[test]
fn the_coverage_hook_runs_only_for_the_target_chunk() {
    let Some(lua) = lua() else {
        eprintln!("skipping: no Lua 5.4 on PATH");
        return;
    };
    let root = TestDir::new("lua-hook-target-only");
    let target_dir = root.join("target");
    let vendor = root.join("vendor");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::create_dir_all(&vendor).unwrap();
    std::fs::write(
        vendor.join("helper.lua"),
        "local H = {}\nfunction H.twice(n)\n  local r = n * 2\n  return r\nend\nreturn H\n",
    )
    .unwrap();
    std::fs::write(
        target_dir.join("calc.lua"),
        format!(
            "local helper = dofile('{}')\nlocal M = {{}}\nfunction M.run(data)\n  \
             local n = #data\n  return helper.twice(n)\nend\nreturn M\n",
            vendor.join("helper.lua").display()
        ),
    )
    .unwrap();
    let harness = root.join("bhfgen.lua");
    std::fs::write(
        &harness,
        format!(
            "local mod = dofile('{}')\nreturn function(data)\n  return mod.run(data)\nend\n",
            target_dir.join("calc.lua").display()
        ),
    )
    .unwrap();
    let covered = root.join("covered-lines.txt");
    let out = run_driver(lua, &harness, &target_dir, &covered);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = std::fs::read_to_string(&covered).unwrap();
    let calc = target_dir.join("calc.lua").display().to_string();
    assert!(
        lines.contains(&format!("{calc}:4")),
        "the target's lines: {lines}"
    );
    for line in lines.lines() {
        assert!(
            line.starts_with(&calc),
            "only the target chunk is traced: {line}"
        );
    }
}

/// `walk` recurses without end on an input that starts with `[`.
const WALK: &str = "local M = {}\n\nlocal function walk(node, depth)\n  \
                    return walk(node, depth + 1) + 1\nend\n\n\
                    function M.walk_tree(data)\n  if data:sub(1, 1) == '[' then\n    \
                    return walk({}, 0)\n  end\n  return 0\nend\n\nreturn M\n";

#[test]
fn a_stack_overflow_is_located_in_the_target() {
    if lua().is_none() {
        eprintln!("skipping: no Lua 5.4 on PATH");
        return;
    }
    let root = TestDir::new("lua-walk-overflow");
    let src = root.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("walk.lua"), WALK).unwrap();
    // The test is where the overflow is located, not whether mutation finds
    // the `[`: a seed takes the path, so a loaded runner cannot miss it. The
    // line hook makes the overflow take half a second here and seconds on a
    // loaded runner, and a run is cut short where its pass ends: one pass
    // with the whole budget, and a timeout past it, let the seed finish.
    let seed = root.join("seed.bin");
    std::fs::write(&seed, b"[x").unwrap();
    let work = root.join("work");
    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_bhf"))
        .args(["auto", "--work-dir", work.to_str().unwrap()])
        .arg("--seed-file")
        .arg(&seed)
        .args([
            "--languages",
            "lua",
            "--jobs",
            "1",
            "--per-target-time",
            "10",
            "--timeout",
            "30s",
            "--single-pass",
        ])
        .arg(&src)
        .output()
        .expect("run bhf auto");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(work.join("results/findings.json")).unwrap())
            .unwrap();
    let overflow = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["cwe"][0] == 674)
        .unwrap_or_else(|| panic!("no CWE-674 finding:\n{doc:#}\n{stderr}"));
    assert_eq!(overflow["location"]["file"], "walk.lua", "{overflow:#}");
    assert_eq!(overflow["location"]["line"], 4, "{overflow:#}");
    eprintln!("bhf auto took {:?}", started.elapsed());
}

/// The driver's cost on a function of ~20000 line events, run 200 times in
/// one process, against the same loop under plain Lua. Timing-sensitive, so
/// the nightly runs it (`--run-ignored`).
#[test]
#[ignore = "timing benchmark: the nightly runs it"]
fn the_line_hook_costs_under_ten_times_plain_lua() {
    let Some(lua) = lua() else {
        eprintln!("skipping: no Lua 5.4 on PATH");
        return;
    };
    let root = TestDir::new("lua-hook-benchmark");
    let target = root.join("spin.lua");
    std::fs::write(
        &target,
        "local M = {}\nfunction M.spin(data)\n  local acc = 0\n  for i = 1, 10000 do\n    \
         acc = acc + i\n  end\n  return acc\nend\nreturn M\n",
    )
    .unwrap();
    // Enough rounds that the work, not the process start, is what is timed
    // (200 rounds ran 11 ms plain), and the best of three runs on each side,
    // so a busy CI runner's stall in one run does not decide the ratio.
    let rounds = 2000;
    let best_of_three =
        |run: &mut dyn FnMut() -> std::time::Duration| (0..3).map(|_| run()).min().unwrap();
    let plain_time = best_of_three(&mut || {
        let started = Instant::now();
        let plain = Command::new(lua)
            .arg("-e")
            .arg(format!(
                "local M = dofile('{}') for _ = 1, {rounds} do M.spin('') end",
                target.display()
            ))
            .output()
            .unwrap();
        assert!(plain.status.success());
        started.elapsed()
    });

    let harness = root.join("bhfgen.lua");
    std::fs::write(
        &harness,
        format!(
            "local mod = dofile('{}')\nreturn function(data)\n  for _ = 1, {rounds} do mod.spin(data) end\nend\n",
            target.display()
        ),
    )
    .unwrap();
    let hooked_time = best_of_three(&mut || {
        let started = Instant::now();
        let hooked = run_driver(lua, &harness, &root, &root.join("covered.txt"));
        let elapsed = started.elapsed();
        assert!(
            hooked.status.success(),
            "{}",
            String::from_utf8_lossy(&hooked.stderr)
        );
        elapsed
    });
    let ratio = hooked_time.as_secs_f64() / plain_time.as_secs_f64();
    eprintln!("plain {plain_time:?}, harnessed {hooked_time:?}, ratio {ratio:.1}x");
    assert!(ratio < 10.0, "harnessed/plain is {ratio:.1}x");
}

/// A process that runs one input adds its lines to the covered-line list that
/// is there: it is the engine's re-run of a queue entry while the campaign's
/// own process keeps the list, and it used to leave the list as its own few
/// lines.
#[test]
fn a_single_input_process_adds_to_the_covered_line_list() {
    let Some(lua) = lua() else {
        eprintln!("skipping: no Lua 5.4 on PATH");
        return;
    };
    let root = TestDir::new("lua-covered-lines");
    let target_dir = root.join("target");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::write(
        target_dir.join("calc.lua"),
        "local M = {}\nfunction M.run(data)\n  local n = #data\n  return n + 1\nend\nreturn M\n",
    )
    .unwrap();
    let harness = root.join("bhfgen.lua");
    std::fs::write(
        &harness,
        format!(
            "local mod = dofile('{}')\nreturn function(data)\n  return mod.run(data)\nend\n",
            target_dir.join("calc.lua").display()
        ),
    )
    .unwrap();
    let covered = root.join("covered-lines.txt");
    std::fs::write(&covered, "/elsewhere/earlier.lua:7").unwrap();

    let out = run_driver(lua, &harness, &target_dir, &covered);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = std::fs::read_to_string(&covered).unwrap();
    let calc = target_dir.join("calc.lua").display().to_string();
    assert!(
        lines.lines().any(|line| line == "/elsewhere/earlier.lua:7"),
        "the line listed before: {lines}"
    );
    assert!(
        lines.lines().any(|line| line == format!("{calc}:3")),
        "the target's lines: {lines}"
    );
    let mut sorted: Vec<&str> = lines.lines().collect();
    sorted.sort_unstable();
    assert_eq!(
        lines.lines().collect::<Vec<_>>(),
        sorted,
        "sorted as before"
    );
}

/// Line events follow the target through what it calls: a C function called
/// between two of its lines (`string.byte`, for each byte of an input), a
/// function of another chunk, and a target function that other chunk calls
/// back. What each function is, is asked of Lua once a function.
#[test]
fn line_events_follow_calls_through_c_functions_and_other_chunks() {
    let Some(lua) = lua() else {
        eprintln!("skipping: no Lua 5.4 on PATH");
        return;
    };
    let root = TestDir::new("lua-hook-calls");
    let target_dir = root.join("target");
    let vendor = root.join("vendor");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::create_dir_all(&vendor).unwrap();
    std::fs::write(
        vendor.join("helper.lua"),
        "local H = {}\nfunction H.apply(f, n)\n  local r = f(n)\n  return r + 0\nend\nreturn H\n",
    )
    .unwrap();
    std::fs::write(
        target_dir.join("calc.lua"),
        format!(
            "local helper = dofile('{}')\n\
             local M = {{}}\n\
             local function inner(n)\n\
             \x20 return n + 1\n\
             end\n\
             function M.run(data)\n\
             \x20 local total = 0\n\
             \x20 for i = 1, #data do\n\
             \x20   local byte = data:byte(i)\n\
             \x20   total = total + byte\n\
             \x20 end\n\
             \x20 total = helper.apply(inner, total)\n\
             \x20 return total\n\
             end\n\
             return M\n",
            vendor.join("helper.lua").display()
        ),
    )
    .unwrap();
    let harness = root.join("bhfgen.lua");
    std::fs::write(
        &harness,
        format!(
            "local mod = dofile('{}')\nreturn function(data)\n  return mod.run(data)\nend\n",
            target_dir.join("calc.lua").display()
        ),
    )
    .unwrap();
    let covered = root.join("covered-lines.txt");
    let out = run_driver(lua, &harness, &target_dir, &covered);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = std::fs::read_to_string(&covered).unwrap();
    let calc = target_dir.join("calc.lua").display().to_string();
    // 9 and 10: around the C call. 4: called back from the other chunk. 13:
    // after the other chunk returns.
    for line in [7, 9, 10, 12, 4, 13] {
        assert!(
            lines
                .lines()
                .any(|listed| listed == format!("{calc}:{line}")),
            "line {line} of the target: {lines}"
        );
    }
    for line in lines.lines() {
        assert!(
            line.starts_with(&calc),
            "only the target chunk is traced: {line}"
        );
    }
}

/// The hook keeps count of the functions that run. An error ends some without an
/// event for them, where the target, or a chunk that is not the target's, catches
/// it: the lines after that are still those of the function that runs, and so are
/// they after a tail call, a function that C calls and a coroutine.
#[test]
fn line_events_are_those_of_the_function_that_runs_after_a_caught_error() {
    let Some(lua) = lua() else {
        eprintln!("skipping: no Lua 5.4 on PATH");
        return;
    };
    let root = TestDir::new("lua-hook-caught");
    let target_dir = root.join("target");
    let vendor = root.join("vendor");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::create_dir_all(&vendor).unwrap();
    let write = |path: &Path, text: &str| {
        std::fs::write(path, text.replace("DIR", root.to_str().unwrap())).unwrap();
    };
    write(
        &vendor.join("helper.lua"),
        "\
local H = {}
function H.guard(f)
  local ok = pcall(f)
  return ok and 1 or 2
end
function H.fail() local text = ('x'):rep(3); error(text) end
return H
",
    );
    write(
        &target_dir.join("other.lua"),
        "\
local O = {}


















function O.fail(n)
  if n > 0 then return O.fail(n - 1) end
  local short = ('x'):rep(3)
  error(short)
end
function O.each(c) return c:upper() end
return O
",
    );
    write(
        &target_dir.join("calc.lua"),
        "\
local helper = dofile('DIR/vendor/helper.lua')
local other = dofile('DIR/target/other.lua')
local M = {}
function M.run(data)
  local ok = pcall(other.fail, 2)
  if ok then return 1 end
  local two = helper.guard(function() other.fail(1) end)
  local caught = pcall(helper.fail)
  local text = data:gsub('.', other.each)
  local step = coroutine.wrap(function(n) coroutine.yield(n) end)
  local n = step(two)
  local t = setmetatable({}, { __index = function(_, key)
    return key .. text end })
  local value = t.x
  local ran, why = xpcall(other.fail, function(e) return e end, 0)
  return value, why, n, caught
end
return M
",
    );
    let harness = root.join("bhfgen.lua");
    write(
        &harness,
        "local mod = dofile('DIR/target/calc.lua')\nreturn function(data)\n  return mod.run(data)\nend\n",
    );
    let covered = root.join("covered-lines.txt");
    let out = run_driver(lua, &harness, &target_dir, &covered);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed = std::fs::read_to_string(&covered).unwrap();
    let lines = |file: &str| -> Vec<u32> {
        let start = format!("{}:", target_dir.join(file).display());
        let mut lines: Vec<u32> = listed
            .lines()
            .filter_map(|line| line.strip_prefix(&start))
            .map(|line| line.parse().unwrap())
            .collect();
        lines.sort_unstable();
        lines
    };
    assert_eq!(lines("calc.lua"), Vec::from_iter(1..=18), "{listed}");
    let other: Vec<u32> = [1].into_iter().chain(20..=26).collect();
    assert_eq!(lines("other.lua"), other, "{listed}");
}

/// An input is followed for as long as an input usually takes: what it reaches
/// late in a loop counts, however often the loop went the same way before.
#[test]
fn a_branch_that_is_taken_late_in_a_loop_is_covered() {
    let Some(lua) = lua() else {
        eprintln!("skipping: no Lua 5.4 on PATH");
        return;
    };
    let root = TestDir::new("lua-hook-late");
    let target = root.join("late.lua");
    std::fs::write(
        &target,
        "\
local M = {}
function M.run()
  local n = 0
  for i = 1, 300 do
    n = n + i % 2
    if i == 299 then
      n = 7
    end
  end
  return n
end
return M
",
    )
    .unwrap();
    let harness = root.join("bhfgen.lua");
    std::fs::write(
        &harness,
        format!(
            "local mod = dofile('{}')\nreturn function() return mod.run() end\n",
            target.display()
        ),
    )
    .unwrap();
    let covered = root.join("covered-lines.txt");
    let out = run_driver(lua, &harness, &target, &covered);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = std::fs::read_to_string(&covered).unwrap();
    assert!(lines.contains("late.lua:7"), "{lines}");
}
