// SPDX-License-Identifier: Apache-2.0

//! Crashes that an input causes only after others.
//!
//! The persistent process runs one input after another, and a target can keep
//! something from each: a cache, a session, a freed global, memory that an input
//! overran without a word. A crash that takes such a thing does not repeat when
//! its input runs alone, and so it is no finding, which is one input and what it
//! does. The defect is there all the same. So the run looks for the inputs that
//! it takes, among those the process had run and those of the queue, since an
//! input that changes what the target keeps showed something new when it first
//! ran. It saves as few as it finds, in their order, where the harness runs them
//! one after another when it is given all of them.

use super::{
    crash_input_key, crash_of, ensure_harness_scratch, run_with_timeout, ForkServer,
    PreparedFuzzRun, SpawnTweaks,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::iter;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

/// How many crashes a run looks into, and for how long each at most.
const MOST: usize = 8;
const TIME: Duration = Duration::from_secs(2);

/// How long the harness has at least to print a report with the names of its
/// functions.
const REPORT_TIME: Duration = Duration::from_secs(10);

const REPORT: &str = "report.txt";

/// The inputs a process ran last, in their order: all of them, or the last
/// thousand at least, up to [`Self::BYTES`].
#[derive(Default)]
pub(super) struct Recent {
    before: Inputs,
    last: Inputs,
}

#[derive(Default)]
struct Inputs {
    /// One after another.
    bytes: Vec<u8>,
    /// Where each ends.
    ends: Vec<usize>,
}

impl Inputs {
    fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.ends.iter().scan(0, |from, end| {
            let input = &self.bytes[*from..*end];
            *from = *end;
            Some(input)
        })
    }
}

impl Recent {
    const COUNT: usize = 1024;
    const BYTES: usize = 512 << 10;

    /// The process runs `input` now.
    pub(super) fn push(&mut self, input: &[u8]) {
        let full = self.last.ends.len() == Self::COUNT
            || self.last.bytes.len() + input.len() > Self::BYTES;
        if full {
            std::mem::swap(&mut self.before, &mut self.last);
            self.last.clear();
        }
        self.last.bytes.extend_from_slice(input);
        self.last.ends.push(self.last.bytes.len());
    }

    /// Another process begins.
    pub(super) fn clear(&mut self) {
        self.before.clear();
        self.last.clear();
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.before.iter().chain(self.last.iter())
    }
}

/// What a run saw of them, for its summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StatefulCrashes {
    /// How many crashes of the persistent process their input alone did not
    /// repeat.
    pub(crate) seen: usize,
    /// Those that inputs before it do repeat, one for each signature.
    pub(crate) saved: Vec<SavedCrash>,
}

impl StatefulCrashes {
    /// What there is to say at the end of a run that saw some and saved none: for
    /// each that it saved, it said so.
    pub(super) fn note_of_none_saved(&self) -> Option<String> {
        (self.seen > 0 && self.saved.is_empty()).then(|| {
            format!(
                "{} crash(es) of the process that runs the inputs did not repeat, neither with \
                 their input alone nor with those before it, and were not emitted",
                self.seen
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SavedCrash {
    pub(crate) rule_id: String,
    pub(crate) kind: String,
    /// How many inputs it takes, that of the crash included.
    pub(crate) inputs: usize,
    /// Where they are, in the work directory, with the report of the crash.
    pub(crate) dir: PathBuf,
}

/// A crash and the inputs that it takes, that of the crash last.
pub(super) struct Sequence {
    name: Name,
    inputs: Vec<Vec<u8>>,
    /// The crash it ends in.
    crash: Output,
}

/// The crashes of a run.
#[derive(Default)]
pub(super) struct Crashes {
    pub(super) summary: StatefulCrashes,
    looked_into: HashSet<String>,
    /// The signatures of those that were a failed assertion.
    assertions: HashSet<String>,
}

impl Crashes {
    /// The process of `server` left `crash`, which its last input does not repeat
    /// alone: the inputs that do, if that can be found out before `end`. The run's
    /// pool has the inputs `kept`. The process that `server` has after this has
    /// run some of them.
    pub(super) fn look_into<'i>(
        &mut self,
        server: &mut ForkServer,
        crash: &Output,
        kept: impl Iterator<Item = &'i [u8]>,
        end: Option<Instant>,
    ) -> Option<Sequence> {
        let name = name_of(crash)?;
        if self.assertions.contains(&name.signature) {
            return None;
        }
        self.summary.seen += 1;
        if self.looked_into.len() == MOST {
            return None;
        }
        if !self.looked_into.insert(name.signature.clone()) {
            return None;
        }
        let limit = Instant::now() + TIME;
        let end = end.map_or(limit, |end| end.min(limit));
        let recent: Vec<Vec<u8>> = server.recent().map(<[u8]>::to_vec).collect();
        let mut left = None;
        let mut crashes_alike = |inputs: &[&[u8]]| {
            let mut in_time = inputs.iter().copied().take_while(|_| Instant::now() < end);
            let first = in_time.next()?;
            let (at, output) = server.crashes_on(iter::once(first).chain(in_time))?;
            if name_of(&output)?.signature != name.signature {
                return None;
            }
            left = Some(output);
            Some(at + 1)
        };
        let recent: Vec<&[u8]> = recent.iter().map(Vec::as_slice).collect();
        let inputs = fewest(recent.clone(), &mut crashes_alike).or_else(|| {
            let mut all: Vec<&[u8]> = Vec::with_capacity(recent.len());
            for input in kept {
                all.push(input);
            }
            all.extend(recent);
            fewest(all, &mut crashes_alike)
        })?;
        // One that crashes at times does so on its own, and is no more than seen.
        (inputs.len() > 1).then_some(Sequence {
            name,
            inputs: inputs.into_iter().map(<[u8]>::to_vec).collect(),
            crash: left?,
        })
    }

    /// Write the inputs of `sequence` to files, with the report of the harness that
    /// is given them all, and tell the user.
    pub(super) fn save(&mut self, run: &PreparedFuzzRun, sequence: Sequence) {
        let Sequence {
            name,
            inputs,
            crash,
        } = sequence;
        let dir = dir_of(&run.harness_id).join(format!(
            "{:016x}",
            crash_input_key(name.signature.as_bytes())
        ));
        let place = run.work_dir.join(&dir);
        let files = match write_all(&place, &inputs) {
            Ok(files) => files,
            Err(error) => {
                bhfeprintln!(
                    "bhf fuzz: warning: could not write {}: {error}",
                    place.display()
                );
                return;
            }
        };
        let by_hand = run_all(run, &files);
        // A failed assertion is the target's word on its input, here as elsewhere,
        // and the process that crashed is not heard to say it.
        if name.is_abort && by_hand.as_ref().is_some_and(says_that_an_assertion_failed) {
            let _ = fs::remove_dir_all(&place);
            // That of the harness, when nothing else is in it.
            let _ = place.parent().map(fs::remove_dir);
            self.summary.seen -= 1;
            self.assertions.insert(name.signature);
            return;
        }
        let by_hand = by_hand
            .filter(|output| name_of(output).is_some_and(|by_hand| by_hand.kind == name.kind));
        let what = format!(
            "{} ({}) takes {} inputs in one process, so it is no finding",
            name.kind,
            name.rule_id,
            inputs.len()
        );
        if by_hand.is_some() {
            bhfeprintln!(
                "bhf fuzz: note: {what}: {} {}/*.bin runs them",
                run.harness_path.display(),
                place.display()
            );
        } else {
            bhfeprintln!("bhf fuzz: note: {what}: they are in {}", place.display());
        }
        let report = by_hand.unwrap_or(crash).stderr;
        if let Err(error) = fs::write(place.join(REPORT), report) {
            bhfeprintln!(
                "bhf fuzz: warning: could not write {}: {error}",
                place.display()
            );
        }
        self.summary.saved.push(SavedCrash {
            rule_id: name.rule_id,
            kind: name.kind,
            inputs: inputs.len(),
            dir,
        });
    }
}

/// `inputs` in files of their own in `dir`, whose names have their order.
fn write_all(dir: &Path, inputs: &[Vec<u8>]) -> io::Result<Vec<PathBuf>> {
    match fs::remove_dir_all(dir) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    fs::create_dir_all(dir)?;
    let digits = inputs.len().to_string().len();
    let file = |(at, input): (usize, &Vec<u8>)| {
        let path = dir.join(format!("{:0digits$}.bin", at + 1));
        fs::write(&path, input)?;
        Ok(path)
    };
    inputs.iter().enumerate().map(file).collect()
}

/// Run the harness on all `files`, with the options of a report that is read.
fn run_all(run: &PreparedFuzzRun, files: &[PathBuf]) -> Option<Output> {
    let (first, then) = files.split_first()?;
    run_with_timeout(
        run.runner.harness_path(),
        first,
        run.per_input_timeout.max(REPORT_TIME),
        &run.extra_env,
        &ensure_harness_scratch(&run.work_dir).ok()?,
        run.rss_limit_mb,
        run.runner.qemu_prefix(),
        SpawnTweaks {
            then,
            ..SpawnTweaks::default()
        },
    )
    .ok()
}

/// What the `workers` of a campaign saw of them, as each says in the summary it
/// printed, with what they saved moved to `work_dir`.
pub(super) fn of_workers<'a>(
    work_dir: &Path,
    harness_id: &str,
    workers: impl Iterator<Item = &'a Path>,
) -> Option<StatefulCrashes> {
    let mut all = StatefulCrashes::default();
    for worker in workers {
        let log = fs::read(worker.join(multicore_fuzz::WORKER_STDOUT_LOG)).unwrap_or_default();
        let summary: serde_json::Value = serde_json::from_slice(&log).unwrap_or_default();
        let crashes = summary["execution"]["stateful_crashes"].clone();
        let Ok(crashes) = serde_json::from_value::<StatefulCrashes>(crashes) else {
            continue;
        };
        all.seen += crashes.seen;
        for crash in crashes.saved {
            let known = all.saved.iter().position(|known| known.dir == crash.dir);
            if known.is_some_and(|known| all.saved[known].inputs <= crash.inputs)
                || crash.dir.parent() != Some(&dir_of(harness_id))
            {
                continue;
            }
            let place = work_dir.join(&crash.dir);
            let _ = fs::remove_dir_all(&place);
            let _ = place.parent().map(fs::create_dir_all);
            if fs::rename(worker.join(&crash.dir), &place).is_ok() {
                known.map(|known| all.saved.remove(known));
                all.saved.push(crash);
            }
        }
    }
    (all.seen > 0).then_some(all)
}

/// As few of `inputs`, in their order, as it finds to crash alike.
/// `crashes_alike` runs some of them and says how many it took. `None` when all
/// of them do not.
fn fewest<'i>(
    mut inputs: Vec<&'i [u8]>,
    crashes_alike: &mut impl FnMut(&[&'i [u8]]) -> Option<usize>,
) -> Option<Vec<&'i [u8]>> {
    inputs.truncate(crashes_alike(&inputs)?);
    // The last ones, as few as do: the last one alone does not. Twice as many each
    // time, and halfway between once some have.
    let mut too_few = 1;
    while too_few + 1 < inputs.len() {
        let some = (too_few * 2).min(too_few.midpoint(inputs.len()));
        inputs = match crashes_alike(&inputs[inputs.len() - some..]) {
            Some(took) => inputs.split_off(inputs.len() - some)[..took].to_vec(),
            None => {
                too_few = some;
                inputs
            }
        };
    }
    // It takes the first of those, and the last, but hardly all between.
    let mut some = inputs.len().saturating_sub(2);
    while some > 0 {
        let mut to = inputs.len() - 1;
        while to > 1 {
            let from = to.saturating_sub(some).max(1);
            let others = [&inputs[..from], &inputs[to..]].concat();
            if let Some(took) = crashes_alike(&others) {
                inputs = others;
                inputs.truncate(took);
            }
            to = from.min(inputs.len() - 1);
        }
        some /= 2;
    }
    Some(inputs)
}

/// What tells one crash of the persistent process from another: with its rule and
/// its kind, where it happened and where that was called from. The frames after
/// those can be the driver's, and are not the same for every input that it runs.
struct Name {
    rule_id: String,
    kind: String,
    signature: String,
    is_abort: bool,
}

pub(super) const FRAMES: usize = 2;

/// `None` for an end that is no crash, as that of a failed assertion.
fn name_of(crash: &Output) -> Option<Name> {
    if crash.status.success() {
        return None;
    }
    let stderr = String::from_utf8_lossy(&crash.stderr);
    let report = crash_of(&crash.status, &stderr)?;
    let mut frames = corpus::sanitizer::unsymbolized_frames(&stderr);
    if frames.is_empty() {
        let symbolized = report.stack.iter();
        frames.extend(symbolized.map(|frame| frame.function.clone()));
    }
    frames.truncate(FRAMES);
    let signature = format!(
        "{}:{}:{:?}:{}",
        report.rule_id,
        report.kind,
        report.check,
        frames.join(",")
    );
    Some(Name {
        rule_id: report.rule_id.to_owned(),
        is_abort: corpus::abort::is_abort(&report),
        kind: report.kind,
        signature,
    })
}

fn says_that_an_assertion_failed(end: &Output) -> bool {
    !end.status.success() && corpus::abort::is_rejection(&String::from_utf8_lossy(&end.stderr))
}

/// Where the inputs of the crashes of a harness's runs are.
pub(super) fn dir_of(harness_id: &str) -> PathBuf {
    Path::new("fuzz_runs").join(format!("{harness_id}-stateful"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_s_last_inputs_are_in_their_order() {
        let mut recent = Recent::default();
        let input = |n: usize| n.to_string().into_bytes();
        for n in 0..5000 {
            recent.push(&input(n));
        }
        let last: Vec<Vec<u8>> = recent.iter().map(<[u8]>::to_vec).collect();
        assert!((1024..=2048).contains(&last.len()), "{}", last.len());
        assert_eq!(
            last,
            (5000 - last.len()..5000).map(input).collect::<Vec<_>>()
        );

        recent.clear();
        assert_eq!(recent.iter().count(), 0);
        recent.push(b"");
        recent.push(b"a new process");
        assert_eq!(
            recent.iter().collect::<Vec<_>>(),
            [&b""[..], b"a new process"]
        );

        // Large ones take the place of others.
        let large = vec![7; Recent::BYTES];
        recent.push(&large);
        assert_eq!(
            recent.iter().map(<[u8]>::len).collect::<Vec<_>>(),
            [0, 13, large.len()]
        );
        recent.push(&large);
        assert_eq!(
            recent.iter().map(<[u8]>::len).collect::<Vec<_>>(),
            [large.len(); 2]
        );
    }

    /// The numbers `fewest` leaves of `0..count` for a crash that comes with the
    /// last of `needed`, once the others ran before it, and in how many tries.
    fn fewest_of(count: u8, needed: &[u8]) -> (Option<Vec<u8>>, usize) {
        let inputs: Vec<[u8; 1]> = (0..count).map(|n| [n]).collect();
        let mut tries = 0;
        let found = fewest(inputs.iter().map(|n| &n[..]).collect(), &mut |some| {
            tries += 1;
            let mut needed = needed.iter().peekable();
            for (at, input) in some.iter().enumerate() {
                needed.next_if(|n| **n == input[0]);
                if needed.peek().is_none() {
                    return Some(at + 1);
                }
            }
            None
        });
        (found.map(|inputs| inputs.concat()), tries)
    }

    #[test]
    fn a_crash_keeps_only_the_inputs_it_takes() {
        for needed in [
            &[198, 199][..],
            &[0, 199],
            &[3, 40, 199],
            &[90, 91, 92, 199],
        ] {
            let (found, tries) = fewest_of(200, needed);
            assert_eq!(found.as_deref(), Some(needed));
            assert!(tries < 150, "{needed:?}: {tries}");
        }
        // One of two takes few tries wherever the other is.
        for other in 0..199 {
            let (found, tries) = fewest_of(200, &[other, 199]);
            assert_eq!(found.as_deref(), Some(&[other, 199][..]));
            assert!(tries <= 22, "{other}: {tries}");
        }
        // It came before the last.
        assert_eq!(fewest_of(200, &[5, 60]).0.as_deref(), Some(&[5, 60][..]));
        assert_eq!(fewest_of(200, &[7, 200]), (None, 1));
    }

    #[test]
    fn a_campaign_has_the_shortest_of_its_workers() {
        let root = tempfile::tempdir().unwrap();
        let work = root.path();
        let crash = |name: &str, inputs: usize| SavedCrash {
            rule_id: "BHF-202".to_owned(),
            kind: "heap-use-after-free".to_owned(),
            inputs,
            dir: dir_of("H-1").join(name),
        };
        let worker = |name: &str, seen: usize, saved: Vec<SavedCrash>| {
            let tree = work.join(name);
            for crash in &saved {
                fs::create_dir_all(tree.join(&crash.dir)).unwrap();
                fs::write(tree.join(&crash.dir).join(REPORT), name).unwrap();
            }
            let crashes = StatefulCrashes { seen, saved };
            let summary = serde_json::json!({ "execution": { "stateful_crashes": crashes } });
            let log = tree.join(multicore_fuzz::WORKER_STDOUT_LOG);
            fs::create_dir_all(&tree).unwrap();
            fs::write(log, summary.to_string()).unwrap();
            tree
        };
        let elsewhere = SavedCrash {
            dir: "../H-1-stateful/x".into(),
            ..crash("x", 2)
        };
        let workers = [
            worker("one", 5, vec![crash("a", 4), crash("b", 2)]),
            worker("two", 1, vec![crash("a", 3), elsewhere]),
            worker("three", 0, vec![]),
            work.join("gone"),
        ];
        let all = of_workers(work, "H-1", workers.iter().map(PathBuf::as_path)).unwrap();
        assert_eq!(all.seen, 6);
        assert_eq!(all.saved, [crash("b", 2), crash("a", 3)]);
        let from = |name: &str| {
            let place = work.join(dir_of("H-1")).join(name).join(REPORT);
            fs::read_to_string(place).unwrap()
        };
        assert_eq!([from("a"), from("b")], ["two", "one"]);
        assert_eq!(
            of_workers(work, "H-1", workers[2..].iter().map(PathBuf::as_path)),
            None
        );
    }
}
