// SPDX-License-Identifier: Apache-2.0

//! Crashes whose report nobody gets to read.
//!
//! A sanitizer's runtime writes its report to stderr and ends the process with an
//! exit code, as the loop has it do. A target that has closed its stderr by then, or
//! sent it elsewhere, leaves that code alone, and a target can exit with any code. So
//! the loop's processes have one of their own for it, and an input whose run ends with
//! it runs once more, with a runtime that aborts after its report. That is the end of
//! a crash. The target's own `exit()` stays what it was.
//!
//! The persistent process keeps a copy of its stderr for the report, which a run alone
//! does not: a target that closes what it did not open closes the copy too.

use super::HarnessRun;
use std::process::ExitStatus;

/// What a sanitizer's runtime ends the loop's processes with.
const EXIT_CODE: i32 = 88;

/// The options of one that ends a process so.
pub(super) fn options_of_the_loop() -> String {
    format!("symbolize=0:abort_on_error=0:exitcode={EXIT_CODE}")
}

/// Whether a run that ended in `status` and left no report in `stderr` may have ended
/// in a crash. Not when the runtime said there that it could not go on itself:
/// `==7==LeakSanitizer has encountered a fatal error.`, or that it gave up on a format
/// ([`crate::fatal_signal::sanitizer_gave_up_on_a_format`]). On Windows a runtime that
/// aborts leaves an exit code as well.
pub(super) fn may_be_lost(status: ExitStatus, stderr: &str) -> bool {
    let is_of_a_runtime = |line: &str| line.starts_with("==") && line.contains("Sanitizer");
    cfg!(unix)
        && status.code() == Some(EXIT_CODE)
        && !stderr.lines().any(is_of_a_runtime)
        && !crate::fatal_signal::sanitizer_gave_up_on_a_format(stderr)
}

/// What an input comes to that had this `run`, in `env`: where a report may be lost,
/// it runs `again` in the environment that settles that.
pub(super) fn settled(
    run: HarnessRun,
    env: &[(String, String)],
    again: impl FnOnce(&[(String, String)]) -> Result<HarnessRun, String>,
) -> Result<HarnessRun, String> {
    if !run.report_lost {
        return Ok(run);
    }
    Ok(HarnessRun {
        report_lost: true,
        ..again(&aborting(env))?
    })
}

/// `env` for a runtime that aborts after its report. A leak ends the process in the
/// same way, and is no crash.
fn aborting(env: &[(String, String)]) -> Vec<(String, String)> {
    let mut env = env.to_vec();
    for (key, value) in &mut env {
        if super::SANITIZER_OPTIONS.contains(&key.as_str()) {
            let aborts = "abort_on_error=1:detect_leaks=0";
            *value = corpus::sanitizer_options::merge(Some(value), aborts);
        }
    }
    env
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn the_exit_code_of_a_runtime_without_its_report_may_be_a_crash() {
        let exit = |code: i32| ExitStatus::from_raw(code << 8);
        assert!(may_be_lost(exit(EXIT_CODE), ""));
        let said = "InputSanitizer: reading 3 records\n";
        assert!(may_be_lost(exit(EXIT_CODE), said));
        assert!(!may_be_lost(exit(1), ""));
        assert!(!may_be_lost(ExitStatus::from_raw(6), ""));
        // It has its stderr, and says what it ended for.
        let refused = "==7==LeakSanitizer has encountered a fatal error.\n";
        assert!(!may_be_lost(exit(EXIT_CODE), refused));
        let format =
            "AddressSanitizer: CHECK failed: sanitizer_common_interceptors_format.inc:515\n";
        assert!(!may_be_lost(exit(EXIT_CODE), format));
    }

    #[test]
    fn only_a_run_whose_report_may_be_lost_is_made_again() {
        let env = [
            ("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=0"),
            ("BHF_COV_SHM", "/w/cov"),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()));
        let rejected = HarnessRun {
            rejected: true,
            ..HarnessRun::default()
        };
        let not_again = |_: &[(String, String)]| panic!("it is known what the input does");
        let run = settled(rejected.clone(), &env, not_again).unwrap();
        assert!(run.rejected && !run.report_lost);

        let lost = HarnessRun {
            report_lost: true,
            ..rejected
        };
        let run = settled(lost, &env, |env| {
            let options = "detect_leaks=1:abort_on_error=0:abort_on_error=1:detect_leaks=0";
            assert_eq!(env[0].1, options, "the last of a key counts");
            assert_eq!(env[1].1, "/w/cov");
            Ok(HarnessRun {
                sanitizer: Some(crate::fuzz::rss_limit_report()),
                ..HarnessRun::default()
            })
        })
        .unwrap();
        assert!(run.sanitizer.is_some() && run.report_lost && !run.rejected);
    }
}
