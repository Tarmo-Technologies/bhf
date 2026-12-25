// SPDX-License-Identifier: Apache-2.0

//! What the static analyzer finds in the directories of the targets that are
//! only analyzed, kept for the run.
//!
//! The analyzer follows data from one file into another, so a target's file is
//! scanned along with its whole directory, which hundreds of targets can share.

use static_analysis::StaticFinding;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The findings of a directory, by the path the scan gives their file, in the
/// scan's order.
pub(crate) type FindingsByFile = BTreeMap<String, Vec<StaticFinding>>;

/// The scans of a run.
///
/// A scan depends on its root, on the analyzer's settings in bhf's environment
/// (`--since`, the size and memory limits) and on the files. The settings do
/// not change in a run, and the files are taken as they were when the run
/// first came to them.
#[derive(Debug, Default)]
pub struct StaticScans {
    roots: Mutex<HashMap<PathBuf, Arc<Mutex<Scan>>>>,
}

/// What the scan of a root found, once one came through.
type Scan = Option<Arc<FindingsByFile>>;

impl StaticScans {
    /// What the analyzer finds in the files under `root`, or `None` when it
    /// cannot scan them. The first to ask has them scanned, and those who ask
    /// meanwhile wait for the result.
    pub(crate) fn findings_under(&self, root: &Path) -> Option<Arc<FindingsByFile>> {
        self.findings_of(root, || {
            let options = static_analysis::StaticScanOptions {
                root: root.to_path_buf(),
                ..Default::default()
            };
            static_analysis::scan(&options).ok()
        })
    }

    fn findings_of(
        &self,
        root: &Path,
        scan: impl FnOnce() -> Option<static_analysis::StaticScanReport>,
    ) -> Option<Arc<FindingsByFile>> {
        let kept = Arc::clone(lock(&self.roots).entry(root.to_path_buf()).or_default());
        let mut kept = lock(&kept);
        if let Some(findings) = &*kept {
            return Some(Arc::clone(findings));
        }
        let report = scan()?;
        // Memory may be there for the next target's scan.
        let is_whole = !report.is_cut_by_memory_pressure();
        let mut findings = FindingsByFile::new();
        for finding in report.findings {
            findings
                .entry(finding.location.path.clone())
                .or_default()
                .push(finding);
        }
        let findings = Arc::new(findings);
        if is_whole {
            *kept = Some(Arc::clone(&findings));
        }
        Some(findings)
    }
}

/// A scan that panicked left nothing behind, so its lock can be used on.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;
    use static_analysis::{AnalysisGap, StaticScanOptions, StaticScanReport};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn tree() -> TestDir {
        let dir = TestDir::new("static-scans");
        std::fs::write(
            dir.join("copy.c"),
            "#include <string.h>\nint copy(char *d, char *s) { strcpy(d, s); return 0; }\n",
        )
        .unwrap();
        dir
    }

    fn scan(root: &Path) -> StaticScanReport {
        static_analysis::scan(&StaticScanOptions {
            root: root.to_path_buf(),
            ..Default::default()
        })
        .unwrap()
    }

    /// Targets that come to a directory while it is scanned take the scan's
    /// result, and so do those that come later.
    #[test]
    fn a_directory_is_scanned_once_for_all_its_targets() {
        let dir = tree();
        let scans = StaticScans::default();
        let times = AtomicUsize::new(0);
        let ask = || {
            let findings = scans.findings_of(&dir, || {
                times.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(100));
                Some(scan(&dir))
            });
            assert_eq!(findings.unwrap()["copy.c"][0].rule_id, "BHF-401");
        };
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(ask);
            }
        });
        ask();
        assert_eq!(times.load(Ordering::Relaxed), 1);
    }

    /// A scan that left files or flows out for want of memory serves the target
    /// that asked for it, and the next target has the directory scanned again.
    #[test]
    fn a_scan_cut_by_memory_pressure_is_not_kept() {
        let dir = tree();
        for reason in [
            "files_skipped_memory_pressure",
            "taint_analysis_stopped_memory_pressure",
        ] {
            let mut cut = scan(&dir);
            cut.findings.clear();
            cut.analysis_gaps.push(AnalysisGap {
                path: String::new(),
                line: 0,
                caller: String::new(),
                callee: String::new(),
                reason: reason.to_owned(),
                snippet: String::new(),
            });
            let scans = StaticScans::default();
            assert!(scans.findings_of(&dir, || Some(cut)).unwrap().is_empty());
            assert_eq!(scans.findings_of(&dir, || None), None);
            let whole = scans.findings_of(&dir, || Some(scan(&dir))).unwrap();
            assert_eq!(whole["copy.c"][0].rule_id, "BHF-401");
            let kept = scans.findings_of(&dir, || panic!("scanned again"));
            assert_eq!(kept, Some(whole));
        }
    }
}
