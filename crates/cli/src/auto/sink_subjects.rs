// SPDX-License-Identifier: Apache-2.0

//! The subjects (paths, commands, queries) one class of sinks was given over a
//! run. Those that may be fuzz-controlled are kept with an input that shows
//! it. Those the target also used without the input holding them are its own
//! constants: there can be any number of them, so only a filter is kept.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};

/// A subject that was tainted, and not seen untainted so far.
#[derive(Debug, Clone)]
pub(super) struct Candidate {
    pub(super) taint_offset: u32,
    /// The input that drove it to the sink, or the start of that.
    pub(super) input: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct SinkSubjects {
    /// The candidates of each API, which is a finding of its own, by subject.
    candidates: BTreeMap<String, BTreeMap<String, Candidate>>,
    constants: SubjectFilter,
}

impl SinkSubjects {
    /// The target used `subject` without the input holding it. Returns whether
    /// that is news.
    pub(super) fn note_constant(&mut self, subject: &str) -> bool {
        for candidates in self.candidates.values_mut() {
            candidates.remove(subject);
        }
        self.constants.insert(subject)
    }

    /// The target gave `api` the `subject`, which the input holds. The APIs of
    /// the class share room for `limit` candidates. Returns how many had to be
    /// left out: this one, or some of an API that had more than its share.
    pub(super) fn note_tainted(
        &mut self,
        api: &str,
        subject: &str,
        limit: usize,
        candidate: impl FnOnce() -> Candidate,
    ) -> usize {
        if self.constants.contains(subject) {
            return 0;
        }
        let left_out = if self.candidates.contains_key(api) {
            0
        } else {
            self.add_api(api, limit)
        };
        let share = self.share(limit);
        match self.candidates.get_mut(api) {
            Some(known) if known.contains_key(subject) => left_out,
            Some(known) if known.len() < share => {
                known.insert(subject.to_owned(), candidate());
                left_out
            }
            _ => left_out + 1,
        }
    }

    /// Make room for the candidates of another API.
    fn add_api(&mut self, api: &str, limit: usize) -> usize {
        self.candidates.insert(api.to_owned(), BTreeMap::new());
        let share = self.share(limit);
        let mut left_out = 0;
        for candidates in self.candidates.values_mut() {
            while candidates.len() > share {
                candidates.pop_last();
                left_out += 1;
            }
        }
        left_out
    }

    fn share(&self, limit: usize) -> usize {
        (limit / self.candidates.len().max(1)).max(1)
    }

    /// The subjects that were only ever tainted.
    pub(super) fn confirmed(&self) -> impl Iterator<Item = &String> {
        self.candidates.values().flat_map(BTreeMap::keys)
    }

    /// The candidates of each API, by subject.
    pub(super) fn into_candidates(self) -> BTreeMap<String, BTreeMap<String, Candidate>> {
        self.candidates
    }
}

/// A Bloom filter: it finds every subject it was given. It may take another for
/// one of them, about one in 50 after a million subjects.
#[derive(Debug, Clone, Default)]
struct SubjectFilter {
    /// Empty until the first subject comes.
    words: Vec<u64>,
}

impl SubjectFilter {
    /// 1 MiB.
    const WORDS: usize = 1 << 17;

    fn contains(&self, subject: &str) -> bool {
        let holds = |(word, bit): (usize, u64)| self.words.get(word).is_some_and(|w| w & bit != 0);
        Self::bits(subject).into_iter().all(holds)
    }

    /// Add `subject`. Returns whether the filter did not find it before.
    fn insert(&mut self, subject: &str) -> bool {
        let new = !self.contains(subject);
        if self.words.is_empty() {
            self.words = vec![0; Self::WORDS];
        }
        for (word, bit) in Self::bits(subject) {
            self.words[word] |= bit;
        }
        new
    }

    /// The four bits of `subject`, each one step from the last.
    fn bits(subject: &str) -> [(usize, u64); 4] {
        let mut hasher = DefaultHasher::new();
        subject.hash(&mut hasher);
        let hash = hasher.finish();
        let step = hash >> 32 | 1;
        [0, 1, 2, 3].map(|n: u64| {
            let bit = hash.wrapping_add(step.wrapping_mul(n)) % (Self::WORDS as u64 * 64);
            ((bit / 64) as usize, 1 << (bit % 64))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(subjects: &mut SinkSubjects, api: &str, subject: &str, limit: usize) -> usize {
        subjects.note_tainted(api, subject, limit, || Candidate {
            taint_offset: 0,
            input: Vec::new(),
        })
    }

    fn counts(subjects: SinkSubjects) -> Vec<(String, usize)> {
        let candidates = subjects.into_candidates().into_iter();
        candidates
            .map(|(api, candidates)| (api, candidates.len()))
            .collect()
    }

    /// The room of a class is shared by the APIs that had a candidate. An API
    /// that comes later gets its share from the ones that have more.
    #[test]
    fn the_apis_of_a_class_share_its_room() {
        let mut subjects = SinkSubjects::default();
        let mut left_out = 0;
        for api in ["open", "openat", "fopen"] {
            for n in 0..20 {
                left_out += note(&mut subjects, api, &format!("/{n}"), 12);
            }
        }
        // 8, then 2 and 14, then 4 and 16.
        assert_eq!(left_out, 8 + 6 + 14 + 4 + 16);
        let even = ["fopen", "open", "openat"].map(|api| (api.to_owned(), 4));
        assert_eq!(counts(subjects), even);
    }

    /// Room that a refuted candidate had is free again. The candidate does not
    /// come back.
    #[test]
    fn a_constant_makes_room_for_a_candidate() {
        let mut subjects = SinkSubjects::default();
        assert_eq!(note(&mut subjects, "open", "/etc/app.conf", 1), 0);
        assert_eq!(note(&mut subjects, "open", "/from/input", 1), 1);
        assert!(subjects.note_constant("/etc/app.conf"));
        assert!(!subjects.note_constant("/etc/app.conf"), "no news");
        assert_eq!(note(&mut subjects, "open", "/etc/app.conf", 1), 0);
        assert_eq!(note(&mut subjects, "open", "/from/input", 1), 0);
        assert_eq!(subjects.confirmed().collect::<Vec<_>>(), ["/from/input"]);
    }

    #[test]
    fn the_filter_finds_every_subject_it_was_given() {
        let mut filter = SubjectFilter::default();
        assert!(!filter.contains("/spool/0"));
        for n in 0..200_000 {
            filter.insert(&format!("/spool/{n}"));
        }
        assert!((0..200_000).all(|n| filter.contains(&format!("/spool/{n}"))));
        let others = (0..100_000).filter(|n| filter.contains(&format!("/other/{n}")));
        let taken = others.count();
        assert!(taken < 100, "{taken} of 100000 others found");
    }
}
