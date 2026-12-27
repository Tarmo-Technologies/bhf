// SPDX-License-Identifier: Apache-2.0

//! The runtime events that a target's report lists.
//!
//! A target that makes a file name, a variable's name or a query out of its
//! input asks for a new one with almost every execution: tens of thousands in
//! a short run, and none of them is a thing the program needs. What is made of
//! a target's events (its result, `run.json`, the missing dependencies, the
//! variables faked for its later passes) takes them from here, cut to a number
//! a person can read.

use crate::auto::runtrace::RuntraceEvent;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

/// How many names of a kind are listed for one target.
pub const NAMES_PER_TARGET: usize = 100;

/// How many names of a kind are listed for a run.
pub const NAMES_PER_RUN: usize = 1000;

/// How many missing variables are faked for the later passes of a target. The
/// firejail sandbox refuses an environment of 256 variables, and the host's own
/// and bhf's are in it too.
pub const FAKED_VARIABLES: usize = 50;

/// The distinct events of a target's passes.
#[derive(Debug, Default)]
pub struct EventList {
    seen: HashMap<RuntraceEvent, Seen>,
}

#[derive(Debug)]
struct Seen {
    event: RuntraceEvent,
    /// How many distinct events came before it.
    place: usize,
    times: usize,
}

impl EventList {
    /// Add what a pass recorded. Where its log was cut is nothing the target did.
    pub fn add(&mut self, mut events: Vec<RuntraceEvent>) {
        events.retain(|event| *event != RuntraceEvent::LogCut);
        for event in events {
            let place = self.seen.len();
            self.seen
                .entry(without_position(&event))
                .or_insert_with(|| Seen {
                    event,
                    place,
                    times: 0,
                })
                .times += 1;
        }
    }

    /// The events to list for the target.
    pub fn listed(&self, program: &Path) -> Vec<RuntraceEvent> {
        self.cut_to(NAMES_PER_TARGET, program)
    }

    /// The events in the order they were first seen. Of a kind with more than
    /// `limit` names, the ones `program` asks for whatever its input is are
    /// kept first; an event at the end says how many names of the kind are left
    /// out.
    pub fn cut_to(&self, limit: usize, program: &Path) -> Vec<RuntraceEvent> {
        let mut asked: BTreeMap<&str, HashMap<&str, usize>> = BTreeMap::new();
        for seen in self.seen.values() {
            if let Some((kind, name)) = named(&seen.event) {
                *asked.entry(kind).or_default().entry(name).or_default() += seen.times;
            }
        }
        let mut left_out = Vec::new();
        for (kind, names) in &mut asked {
            let more = names.len().saturating_sub(limit);
            if more > 0 {
                keep_fixed_names(names, limit, &std::fs::read(program).unwrap_or_default());
                left_out.push(RuntraceEvent::NamesLeftOut {
                    of: (*kind).to_owned(),
                    names: more,
                });
            }
        }
        let mut listed: Vec<&Seen> = self.seen.values().collect();
        listed.retain(|seen| {
            named(&seen.event).is_none_or(|(kind, name)| asked[kind].contains_key(name))
        });
        listed.sort_unstable_by_key(|seen| seen.place);
        listed
            .into_iter()
            .map(|seen| seen.event.clone())
            .chain(left_out)
            .collect()
    }
}

/// Cut `names`, each with how often it was asked for, to `limit`. A name that
/// is a string constant of the program goes before one that is not, and one
/// asked for more often before one asked for less: a fixed name comes with
/// every execution that gets to its call, a name out of the input only with the
/// inputs that hold it. Neither proves a name fixed, since inputs are made of
/// the program's constants too, and neither does an event without taint: the
/// shim does not look for a name of under four bytes in the input, nor for one
/// given to `stat` or `getenv`.
fn keep_fixed_names(names: &mut HashMap<&str, usize>, limit: usize, program: &[u8]) {
    let constants: HashSet<&str> = program
        .split(|byte| *byte == 0)
        .filter_map(|text| std::str::from_utf8(text).ok())
        .filter(|text| names.contains_key(text))
        .collect();
    let mut ranked: Vec<(&str, usize)> = names.drain().collect();
    ranked
        .sort_unstable_by_key(|(name, times)| (!constants.contains(name), Reverse(*times), *name));
    names.extend(ranked.into_iter().take(limit));
}

/// `event` without where in the input its name was found and which descriptor
/// it got: events that differ only there say the same.
fn without_position(event: &RuntraceEvent) -> RuntraceEvent {
    use RuntraceEvent as E;
    let mut same = event.clone();
    if let E::FileOpened { fd, .. } = &mut same {
        *fd = 0;
    }
    if let E::FileMissing { taint_offset, .. }
    | E::FileOpened { taint_offset, .. }
    | E::CommandExecuted { taint_offset, .. }
    | E::ProcessExec { taint_offset, .. }
    | E::NetworkEgress { taint_offset, .. }
    | E::LibraryLoad { taint_offset, .. }
    | E::SqlQuery { taint_offset, .. }
    | E::DestructiveFsOp { taint_offset, .. } = &mut same
    {
        *taint_offset = taint_offset.map(|_| 0);
    }
    same
}

/// An event's kind, as reports spell it, and the text in it that a target may
/// have made out of its input.
fn named(event: &RuntraceEvent) -> Option<(&'static str, &str)> {
    use RuntraceEvent as E;
    Some(match event {
        E::EnvVarMissing { name, .. } => ("env_var_missing", name),
        E::EnvVarAccess { name, .. } => ("env_var_access", name),
        E::FileMissing { path, .. } => ("file_missing", path),
        E::PathChecked { path, .. } => ("path_checked", path),
        E::FileOpened { path, .. } => ("file_opened", path),
        E::FileDeleted { path, .. } => ("file_deleted", path),
        E::InsecurePermissions { path, .. } => ("insecure_permissions", path),
        E::InsecureTempFile { path, .. } => ("insecure_temp_file", path),
        E::NetworkUnreachable { address, .. } => ("network_unreachable", address),
        E::DlopenFailed { library } => ("dlopen_failed", library),
        E::CommandExecuted { command, .. } => ("command_executed", command),
        E::ProcessExec { program, .. } => ("process_exec", program),
        E::NetworkEgress { address, .. } => ("network_egress", address),
        E::LibraryLoad { library, .. } => ("library_load", library),
        E::SqlQuery { query, .. } => ("sql_query", query),
        E::DestructiveFsOp { path, .. } => ("destructive_fs_op", path),
        E::FormatString { format, .. } => ("format_string", format),
        E::RuntimeCheck { message, .. } => ("runtime_check", message),
        E::Unknown { raw } => ("unknown", raw),
        E::FileClosed { .. } | E::LogCut | E::NamesLeftOut { .. } => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn missing(path: &str, taint_offset: Option<u32>) -> RuntraceEvent {
        RuntraceEvent::FileMissing {
            syscall: "open".to_owned(),
            path: path.to_owned(),
            taint_offset,
        }
    }

    fn paths(events: &[RuntraceEvent]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|event| match event {
                RuntraceEvent::FileMissing { path, .. } => Some(path.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Few names are all listed, in the order they were first seen, each once
    /// per call and whether the input held it. Where a log was cut is not.
    #[test]
    fn a_few_names_are_all_listed_in_order() {
        let mut list = EventList::default();
        list.add(vec![
            missing("/etc/b.conf", None),
            missing("/etc/a.conf", Some(12)),
        ]);
        list.add(vec![
            missing("/etc/a.conf", Some(40)),
            RuntraceEvent::LogCut,
            missing("/etc/b.conf", None),
            missing("/etc/a.conf", None),
        ]);
        assert_eq!(
            list.listed(Path::new("/nonexistent")),
            [
                missing("/etc/b.conf", None),
                missing("/etc/a.conf", Some(12)),
                missing("/etc/a.conf", None),
            ]
        );
    }

    /// Thousands of names out of the input: the list keeps the name every
    /// execution asks for and the program's constant that few inputs got to,
    /// and says how many names it left out.
    #[test]
    fn made_up_names_do_not_push_the_programs_own_out() {
        let dir = crate::test_support::TestDir::new("event-list");
        let program = dir.join("main");
        std::fs::write(&program, b"\x7fELF\0\0/etc/rare.conf\0etc\0").unwrap();
        let mut list = EventList::default();
        for execution in 0..3000 {
            let made_up = format!("/profiles/{execution}");
            // Asked for twice, more often than the constant.
            list.add(vec![missing(&made_up, Some(0)), missing(&made_up, Some(9))]);
            list.add(vec![missing("/var/lib/always", None)]);
        }
        list.add(vec![missing("/etc/rare.conf", None)]);

        let listed = list.listed(&program);
        let paths = paths(&listed);
        assert_eq!(paths.len(), NAMES_PER_TARGET);
        assert!(paths.contains(&"/var/lib/always"), "{paths:?}");
        assert_eq!(paths.last(), Some(&"/etc/rare.conf"));
        assert_eq!(
            listed.last(),
            Some(&RuntraceEvent::NamesLeftOut {
                of: "file_missing".to_owned(),
                names: 3002 - NAMES_PER_TARGET,
            })
        );
    }

    /// Every kind is cut on its own, under the name reports give it.
    #[test]
    fn each_kind_is_cut_on_its_own() {
        let events: [fn(String) -> RuntraceEvent; 5] = [
            |name| RuntraceEvent::EnvVarMissing {
                api: "getenv".to_owned(),
                name,
            },
            |library| RuntraceEvent::DlopenFailed { library },
            |query| RuntraceEvent::SqlQuery {
                api: "sqlite3_exec".to_owned(),
                query,
                taint_offset: Some(3),
            },
            |format| RuntraceEvent::FormatString {
                api: "printf".to_owned(),
                format,
                controlled: true,
            },
            |raw| RuntraceEvent::Unknown { raw },
        ];
        let mut list = EventList::default();
        for event in events {
            list.add((0..150).map(|i| event(format!("name{i}"))).collect());
        }
        list.add(
            (0..150)
                .map(|fd| RuntraceEvent::FileClosed { fd })
                .collect(),
        );
        let listed = list.listed(Path::new("/nonexistent"));
        let kind = |event: &RuntraceEvent| {
            let event = serde_json::to_value(event).unwrap();
            event["kind"].as_str().unwrap().to_owned()
        };
        let mut left_out = Vec::new();
        for event in &listed {
            if let RuntraceEvent::NamesLeftOut { of, names } = event {
                left_out.push((of.clone(), *names));
            }
        }
        for event in events {
            let of = kind(&event(String::new()));
            let count = listed.iter().filter(|event| kind(event) == of).count();
            assert_eq!(count, NAMES_PER_TARGET, "{of}");
            assert!(left_out.contains(&(of, 50)), "{left_out:?}");
        }
        assert_eq!(left_out.len(), events.len());
        let closed = |event: &&RuntraceEvent| matches!(event, RuntraceEvent::FileClosed { .. });
        assert_eq!(listed.iter().filter(closed).count(), 150);
    }
}
