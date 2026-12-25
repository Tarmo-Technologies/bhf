// SPDX-License-Identifier: Apache-2.0

//! `bhf fuzz` goes on from where the last run on a harness stopped: the
//! builtin engine runs what that saved in `corpus/<harness>/queue/` after the
//! seeds, and mutates what of it still shows something. Every run used to
//! start from the seeds alone and find the same again, with the same mutations
//! too, unless each file was named by `--seed-file`.

#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

mod support;
use support::{behind_a_hash, build_driver_harness, leave_unchecked, saved_queue, PATH_TARGET};

#[path = "../src/test_support.rs"]
mod test_support;
use test_support::TestDir;

fn fuzz(work: &Path, id: &str, more: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bhf"))
        .arg("fuzz")
        .arg(work)
        .args(["--harness", id, "--seed-input", "seed"])
        .args(["--sandbox", "none", "--timeout", "5s"])
        .args(more)
        .output()
        .unwrap()
}

fn summary(output: &Output) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// Put `inputs` in the queue of harness `id`, as an earlier run would have.
fn save(work: &Path, id: &str, inputs: &[&[u8]]) {
    let queue = work.join("corpus").join(id).join("queue");
    fs::create_dir_all(&queue).unwrap();
    for (n, input) in inputs.iter().enumerate() {
        fs::write(queue.join(format!("{n}.bin")), input).unwrap();
    }
}

const PATH: [&[u8]; 4] = [b"p", b"pa", b"pat", b"path"];

/// The second of two runs has what the first one found within as many
/// executions as there are inputs, and its own seed.
#[test]
fn a_run_goes_on_from_what_the_last_one_saved() {
    let root = TestDir::new("fuzz-saved-queue");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-SAVED", PATH_TARGET) {
        return;
    }
    let first = summary(&fuzz(&work, "H-SAVED", &["--iterations", "20000"]));
    assert!(first.get("saved_corpus").is_none(), "{first}");
    let found = saved_queue(&work, "H-SAVED");
    assert!(
        found.iter().any(|input| input.starts_with(b"path")),
        "{found:?}"
    );

    let output = fuzz(&work, "H-SAVED", &["--iterations", "200"]);
    let second = summary(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("{} input(s) that earlier runs saved", found.len())),
        "{stderr}"
    );
    let saved = &second["saved_corpus"];
    assert_eq!(saved["inputs"], found.len(), "{second}");
    // The seed is in there too, which is run as a seed.
    assert!(saved["run"].as_u64().unwrap() + 1 >= found.len() as u64);
    assert!(saved["kept"].as_u64().unwrap() >= 4, "{second}");
    assert_eq!(second["executions"], 200, "they count: {second}");
    assert_eq!(
        second["coverage"]["edges"], first["coverage"]["edges"],
        "{second}"
    );
    // What the first run found is not new, and is saved as it was.
    assert!(second["corpus_new"].as_u64() < first["corpus_new"].as_u64());
    let now = saved_queue(&work, "H-SAVED");
    assert!(found.iter().all(|input| now.contains(input)), "{now:?}");

    // Without it, 200 executions do not get as far.
    let output = fuzz(
        &work,
        "H-SAVED",
        &["--iterations", "200", "--no-saved-corpus"],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("earlier runs saved"), "{stderr}");
    let alone = summary(&output);
    assert!(alone.get("saved_corpus").is_none(), "{alone}");
    assert!(alone["coverage"]["edges"].as_u64() < first["coverage"]["edges"].as_u64());
}

/// A run in a new work dir always makes the same inputs. One that starts from
/// the last one's corpus would make them again, so it has another seed, which
/// its summary names.
#[test]
fn every_run_in_a_work_dir_has_a_seed_of_its_own() {
    let root = TestDir::new("fuzz-saved-seed");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-SEED", PATH_TARGET) {
        return;
    }
    let seed = |more: &[&str]| {
        let args = [&["--iterations", "20"], more].concat();
        summary(&fuzz(&work, "H-SEED", &args))["rng_seed"]
            .as_u64()
            .unwrap()
    };
    let first = seed(&[]);
    assert_eq!(first, 0x4756_4655_5a5a);
    let second = seed(&[]);
    let third = seed(&[]);
    assert_ne!(second, first);
    assert!(third != second && third != first);
    assert_eq!(seed(&["--rng-seed", "7"]), 7);
    assert_ne!(seed(&[]), 7);

    // The same ones for the same history.
    fs::remove_dir_all(work.join("fuzz_runs")).unwrap();
    assert_eq!(seed(&[]), first);
    assert_eq!(seed(&[]), second);
}

/// A saved input that crashes now is a finding, and no longer one to start
/// from.
#[test]
fn a_saved_input_that_crashes_leaves_the_queue() {
    let root = TestDir::new("fuzz-saved-crash");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-CRASH", PATH_TARGET) {
        return;
    }
    save(&work, "H-CRASH", &[b"path", b"path!", b"p"]);
    let run = summary(&fuzz(&work, "H-CRASH", &["--iterations", "20"]));
    assert_eq!(run["findings"].as_array().unwrap().len(), 1, "{run}");
    assert_eq!(run["saved_corpus"]["run"], 3, "{run}");
    let left = saved_queue(&work, "H-CRASH");
    assert!(!left.contains(&b"path!".to_vec()), "{left:?}");
    for kept in [b"p".as_slice(), b"path"] {
        assert!(left.contains(&kept.to_vec()), "{left:?}");
    }
}

/// What the last run kept and had no time to check is an input to start from
/// too, once this one has checked it: it is mutated, and saved if it shows
/// something.
#[test]
fn an_input_the_last_run_left_unchecked_is_one_to_start_from() {
    let root = TestDir::new("fuzz-saved-unchecked");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-LEFT", &behind_a_hash(b"sesame!!")) {
        return;
    }
    let left = work.join("corpus/H-LEFT/unchecked");
    let further = |inputs: &[Vec<u8>]| inputs.iter().any(|input| input.starts_with(b"sesame!!K"));

    // One that starts from its seeds alone only checks them.
    leave_unchecked(&work, "H-LEFT", &[b"sesame!!x", b"any other"]);
    let args = ["--iterations", "20000"];
    let alone = summary(&fuzz(
        &work,
        "H-LEFT",
        &[&args[..], &["--no-saved-corpus"]].concat(),
    ));
    assert!(!left.exists(), "both were checked: {alone}");
    let queue = saved_queue(&work, "H-LEFT");
    assert!(
        queue.contains(&b"sesame!!x".to_vec()) && !further(&queue),
        "{queue:?}"
    );

    fs::remove_dir_all(work.join("corpus")).unwrap();
    leave_unchecked(&work, "H-LEFT", &[b"sesame!!x", b"any other"]);
    let run = summary(&fuzz(&work, "H-LEFT", &args));
    assert!(!left.exists(), "both were checked: {run}");
    assert_eq!(run["fresh_reruns"]["unchecked"], 0, "{run}");
    let queue = saved_queue(&work, "H-LEFT");
    assert!(queue.contains(&b"sesame!!x".to_vec()), "{queue:?}");
    assert!(further(&queue), "it was mutated: {queue:?}");
    assert!(
        !queue.contains(&b"any other".to_vec()),
        "it shows nothing: {queue:?}"
    );
    assert!(
        run["coverage"]["edges"].as_u64() > alone["coverage"]["edges"].as_u64(),
        "{run}\n{alone}"
    );
    assert!(run.get("saved_corpus").is_none(), "none was in the queue");
}

/// A queue that is larger than the run leaves it executions of its own.
#[test]
fn a_large_saved_queue_leaves_a_short_run_most_of_its_executions() {
    let root = TestDir::new("fuzz-saved-share");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-SHARE", PATH_TARGET) {
        return;
    }
    let many: Vec<Vec<u8>> = (100..300u32)
        .map(|n| n.to_string().into_bytes())
        .chain(PATH.map(<[u8]>::to_vec))
        .collect();
    let many: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
    save(&work, "H-SHARE", &many);
    let run = summary(&fuzz(&work, "H-SHARE", &["--iterations", "40"]));
    assert_eq!(run["executions"], 40, "{run}");
    assert_eq!(run["saved_corpus"]["inputs"], 204, "{run}");
    let ran = run["saved_corpus"]["run"].as_u64().unwrap();
    assert!((10..20).contains(&ran), "{run}");
    assert!(saved_queue(&work, "H-SHARE").len() >= 204);
}

/// Each worker of a campaign starts from the campaign's queue, with a seed of
/// its own, and saves only what is not in it. `--rng-seed` sets those too.
#[test]
fn the_workers_of_a_campaign_start_from_its_queue() {
    let root = TestDir::new("fuzz-saved-workers");
    let work = root.join("work");
    if !build_driver_harness(&work, "H-MANY", PATH_TARGET) {
        return;
    }
    save(&work, "H-MANY", &PATH);
    let args = ["--workers", "2", "--iterations", "100"];
    let campaign = summary(&fuzz(&work, "H-MANY", &args));
    let of_workers = || -> Vec<serde_json::Value> {
        (0..2)
            .map(|n| {
                let path = work.join(format!("worker-H-MANY-{n}/fuzz_runs/H-MANY-latest.json"));
                serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
            })
            .collect()
    };
    let workers = of_workers();
    for worker in &workers {
        assert_eq!(worker["saved_corpus"]["inputs"], 4, "{worker}");
        assert_eq!(worker["saved_corpus"]["kept"], 4, "{worker}");
    }
    assert_ne!(workers[0]["rng_seed"], workers[1]["rng_seed"]);
    assert_eq!(campaign["rng_seed"], 0x4756_4655_5a5a_u64, "{campaign}");
    let queue = saved_queue(&work, "H-MANY");
    let mut distinct = queue.clone();
    distinct.dedup();
    assert_eq!(queue, distinct, "each input once");

    let args = [&args[..], &["--no-saved-corpus", "--rng-seed", "8"]].concat();
    let campaign = summary(&fuzz(&work, "H-MANY", &args));
    assert_eq!(campaign["rng_seed"], 8, "{campaign}");
    let workers = of_workers();
    assert_eq!(workers[0]["rng_seed"], 8, "{}", workers[0]);
    assert_eq!(workers[1]["rng_seed"], 9, "{}", workers[1]);
    for worker in &workers {
        assert!(worker.get("saved_corpus").is_none(), "{worker}");
    }
}

/// The other engines do not start from this queue: nothing to leave out.
#[test]
fn another_engine_refuses_no_saved_corpus() {
    let work = TestDir::new("fuzz-saved-engines");
    for engine in ["afl++", "libfuzzer", "honggfuzz", "libafl", "winafl"] {
        let output = fuzz(
            work.path(),
            "H",
            &["--engine", engine, "--no-saved-corpus", "--iterations", "1"],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{engine}: {stderr}");
        assert!(
            stderr.contains("--no-saved-corpus") && stderr.contains(&format!("--engine {engine}")),
            "{engine}: {stderr}"
        );
    }
}
