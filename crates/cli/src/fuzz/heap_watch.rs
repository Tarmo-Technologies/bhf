// SPDX-License-Identifier: Apache-2.0

//! Leaks on inputs that reach nothing new.
//!
//! LeakSanitizer looks for leaks when a process ends, so it is the fresh re-run
//! of an input about to be kept ([`crate::fresh_rerun`]) that finds one. An
//! input that reaches nothing new has no such run, and can all the same be the
//! first to lose a block: one branch allocates it, another forgets it, and each
//! of them was taken before.
//!
//! bhf's driver counts the blocks every input allocates and frees, and says
//! when one left more of them than it found. Most of those are not lost but
//! kept: a table made on its first use, a name in a cache. So such an input
//! runs once more in the same process, where that is there already, and when it
//! keeps more again, once in a process of its own, to look for leaks there. Each
//! path through the target is looked into once, and a run spends a small share
//! of its time on it: a target that keeps something of every input would
//! otherwise have them all looked into, for nothing.

use std::collections::HashSet;

/// One input runs again for this many that the run executes,
const EXECUTIONS_PER_RUN: usize = 64;
/// and one runs in a process of its own, without a new finding, for this many:
/// a fork and a look for leaks take as long as a hundred quick executions or
/// more.
const EXECUTIONS_PER_CHECK: usize = 4096;
/// And so many of each to begin with.
const TO_BEGIN_WITH: usize = 32;
/// How many paths are remembered.
const PATHS: usize = 1 << 14;

/// See the module.
#[derive(Default)]
pub(super) struct HeapWatch {
    /// The operator's options turn the leak check off.
    ruled_out: bool,
    /// The paths looked into: the last of those that share a place.
    paths: Vec<u64>,
    /// How many inputs ran again.
    runs: usize,
    /// How many of them were run in a process of their own.
    looked_into: usize,
    /// Those that no new finding came of, by key.
    fruitless: HashSet<u64>,
}

impl HeapWatch {
    /// For harness runs with `env` on top of bhf's own environment.
    pub(super) fn for_runs_with(env: &[(String, String)]) -> Self {
        let ruled_out = |options: &str| {
            let given = env.iter().find(|(key, _)| key == options);
            given
                .map(|(_, value)| value.clone())
                .or_else(|| std::env::var(options).ok())
                .is_some_and(|value| rules_leaks_out(&value))
        };
        Self {
            ruled_out: ruled_out("ASAN_OPTIONS") || ruled_out("LSAN_OPTIONS"),
            ..Self::default()
        }
    }

    /// Whether an input that kept memory is to run once more, in the same
    /// process, `executions` into the run. `path` tells which way it took.
    pub(super) fn worth_another_run(
        &mut self,
        executions: usize,
        path: impl FnOnce() -> Option<u64>,
    ) -> bool {
        let allowed = |executions_for_one| TO_BEGIN_WITH + executions / executions_for_one;
        if self.ruled_out
            || self.runs >= allowed(EXECUTIONS_PER_RUN)
            || self.fruitless.len() >= allowed(EXECUTIONS_PER_CHECK)
        {
            return false;
        }
        let Some(path) = path() else {
            return false;
        };
        if self.paths.is_empty() {
            self.paths = vec![0; PATHS];
        }
        let place = path as usize % PATHS;
        if std::mem::replace(&mut self.paths[place], path) == path {
            return false;
        }
        self.runs += 1;
        true
    }

    /// It kept more again: the input `key` goes to a process of its own.
    pub(super) fn looks_into(&mut self, key: u64) {
        self.looked_into += 1;
        self.fruitless.insert(key);
    }

    /// A finding came of the input `key`, which may be one of these.
    pub(super) fn found_something_on(&mut self, key: u64) {
        self.fruitless.remove(&key);
    }

    /// How many inputs were run in a process of their own for it.
    pub(super) fn looked_into(&self) -> usize {
        self.looked_into
    }
}

/// Whether a sanitizer runtime given `options` does not look for leaks. The
/// last value of a flag counts.
fn rules_leaks_out(options: &str) -> bool {
    options
        .split([':', ',', ' ', '\t', '\r', '\n'])
        .rev()
        .find_map(|option| option.strip_prefix("detect_leaks="))
        .is_some_and(|value| matches!(value.trim_matches(['"', '\'']), "0" | "no" | "false"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_looked_into_once() {
        let mut watch = HeapWatch::default();
        assert!(watch.worth_another_run(1, || Some(7)));
        assert!(!watch.worth_another_run(2, || Some(7)));
        assert!(watch.worth_another_run(3, || Some(8)));
        assert!(!watch.worth_another_run(4, || Some(7)));
        assert!(!watch.worth_another_run(5, || None), "a way not known");
    }

    /// Every input keeps memory and takes a way of its own.
    #[test]
    fn a_target_that_keeps_something_of_every_input_costs_little() {
        const EXECUTIONS: usize = 1 << 20;
        let mut watch = HeapWatch::default();
        let mut checks = 0;
        for execution in 1..=EXECUTIONS {
            if watch.worth_another_run(execution, || Some(execution as u64)) {
                watch.looks_into(execution as u64);
                checks += 1;
            }
        }
        let allowed = TO_BEGIN_WITH + EXECUTIONS / EXECUTIONS_PER_CHECK;
        assert_eq!(checks, allowed);
        assert_eq!(watch.looked_into(), checks);
        assert!(!watch.worth_another_run(EXECUTIONS, || panic!("not asked for")));

        // One that led to a finding is not held against the next.
        watch.found_something_on(1);
        assert!(watch.worth_another_run(EXECUTIONS, || Some(1 << 30)));

        // It keeps some of it only once: those are cheaper, and more of them
        // are looked into.
        let mut watch = HeapWatch::default();
        let runs = (1..=EXECUTIONS)
            .filter(|execution| watch.worth_another_run(*execution, || Some(*execution as u64)))
            .count();
        assert_eq!(runs, TO_BEGIN_WITH + EXECUTIONS / EXECUTIONS_PER_RUN);
        assert_eq!(watch.looked_into(), 0);
    }

    #[test]
    fn the_leak_check_can_be_turned_off() {
        for off in [
            "detect_leaks=0",
            "detect_leaks=1:symbolize=0:detect_leaks=false",
            "symbolize=0 detect_leaks='0',abort_on_error=1",
        ] {
            assert!(rules_leaks_out(off), "{off}");
        }
        for on in ["", "symbolize=0", "detect_leaks=0:detect_leaks=1"] {
            assert!(!rules_leaks_out(on), "{on}");
        }
        let env = |value: &str| vec![("LSAN_OPTIONS".to_owned(), value.to_owned())];
        let mut off = HeapWatch::for_runs_with(&env("detect_leaks=0"));
        assert!(!off.worth_another_run(1, || Some(7)));
        let mut on = HeapWatch::for_runs_with(&env("detect_leaks=1"));
        assert!(on.worth_another_run(1, || Some(7)));
    }
}
