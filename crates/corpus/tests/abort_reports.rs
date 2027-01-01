// SPDX-License-Identifier: Apache-2.0

//! What the end of a process that called `abort()` comes to. The reports are
//! those clang 18 builds of a small program print on Linux with
//! `handle_abort=1` (paths shortened).

use corpus::finding::{sanitizer_dedupe_key_scoped, sanitizer_signature};
use corpus::sanitizer::{hang_frames, parse_sanitizer_report, unsymbolized_frames};
use corpus::FindingEmitter;

/// The report `runtime` prints for an `abort()` called by `caller`, a line per
/// frame above it, with those of libc that lead there.
fn aborted(runtime: &str, before: &str, in_libc: &[&str], caller: &str) -> String {
    let mut frames = vec![
        "__pthread_kill_implementation nptl/pthread_kill.c:44:76",
        "__pthread_kill_internal nptl/pthread_kill.c:78:10",
        "pthread_kill nptl/pthread_kill.c:89:10",
        "raise signal/../sysdeps/posix/raise.c:26:13",
        "abort stdlib/abort.c:79:7",
    ];
    frames.extend(in_libc);
    frames.push(caller);
    frames.extend([
        "parse_record /src/widget/records.c:21:14",
        "main /src/c_runtime/bhf_driver.c:3341:15",
        "__libc_start_main csu/../csu/libc-start.c:360:3",
    ]);
    let frames: String = frames
        .iter()
        .enumerate()
        .map(|(n, frame)| format!("    #{n} 0x7fe93c29e92c in {frame}\n"))
        .collect();
    format!(
        "{before}{runtime}:DEADLYSIGNAL\n\
         ==3545747==ERROR: {runtime}: ABRT on unknown address 0x03e800361a93 \
         (pc 0x7fe93c29e92c bp 0x7ffef31d0380 sp 0x7ffef31d0340 T0)\n\
         {frames}\n\
         {runtime} can not provide additional info.\n\
         SUMMARY: {runtime}: ABRT nptl/pthread_kill.c:44:76 in __pthread_kill_implementation\n\
         ==3545747==ABORTING\n"
    )
}

fn silent(caller: &str) -> String {
    aborted("AddressSanitizer", "", &[], caller)
}

const IN_ASSERT: &[&str] = &[
    "__assert_fail_base assert/assert.c:96:3",
    "__assert_fail assert/assert.c:105:3",
];
const FAILED: &str = "main: records.c:13: int check(int): Assertion `size == 5' failed.\n";

/// An abort that nothing was said about is a crash by SIGABRT, as one without a
/// report is, with the stack of the target's own call.
#[test]
fn a_silent_abort_is_a_fatal_signal_with_the_stack_of_its_caller() {
    for runtime in [
        "AddressSanitizer",
        "HWAddressSanitizer",
        "UndefinedBehaviorSanitizer",
        "MemorySanitizer",
        "ThreadSanitizer",
    ] {
        let stderr = aborted(runtime, "", &[], "read_blob /src/widget/records.c:7:47");
        let report = parse_sanitizer_report(&stderr).expect(runtime);
        assert_eq!(report.sanitizer, None, "{runtime}");
        assert_eq!(report.kind, "fatal-signal");
        assert_eq!(report.rule_id, "BHF-210");
        assert_eq!(report.check.as_deref(), Some("SIGABRT"));
        assert!(
            report.message.starts_with("harness crashed with SIGABRT"),
            "{}",
            report.message
        );
        // Of an abort, the report's address and place are those of a kill().
        assert_eq!(report.location, None);
        assert_eq!(report.access, None);
        let functions: Vec<&str> = report.stack.iter().map(|f| f.function.as_str()).collect();
        assert_eq!(functions[..2], ["read_blob", "parse_record"], "{runtime}");
        assert_eq!(report.stack[0].line, Some(7));
    }
}

/// A libc without debug information: its frames name no file.
#[test]
fn the_frames_of_a_libc_without_sources_are_left_out_too() {
    let stderr = "==9==ERROR: AddressSanitizer: ABRT on unknown address 0x03e800361a93 (pc 0x7f T0)\n\
                  \x20   #0 0x7fe93c29e92c in pthread_kill (/lib/x86_64-linux-gnu/libc.so.6+0x9e92c)\n\
                  \x20   #1 0x7fe93c2452ad in gsignal (/lib/x86_64-linux-gnu/libc.so.6+0x452ad)\n\
                  \x20   #2 0x7fe93c2288fe in abort (/lib/x86_64-linux-gnu/libc.so.6+0x288fe)\n\
                  \x20   #3 0x7fe93c2297b5 in __fortify_fail (/lib/x86_64-linux-gnu/libc.so.6+0x297b5)\n\
                  \x20   #4 0x6127ff491850 in __list_check /src/widget/list.c:7:47\n\
                  \x20   #5 0x6127ff4919e8 in main /src/widget/records.c:11:14\n";
    let report = parse_sanitizer_report(stderr).unwrap();
    let functions: Vec<&str> = report.stack.iter().map(|f| f.function.as_str()).collect();
    assert_eq!(functions, ["__list_check", "main"]);
}

#[test]
fn aborts_at_two_places_are_two_findings_and_at_one_place_one() {
    let of = |caller: &str| parse_sanitizer_report(&silent(caller)).unwrap();
    let blob = of("read_blob /src/widget/records.c:7:47");
    let name = of("read_name /src/widget/records.c:8:47");
    let another_run = parse_sanitizer_report(
        &silent("read_blob /src/widget/records.c:7:47")
            .replace("0x03e800361a93", "0x03e800007777")
            .replace("0x7fe93c29e92c", "0x71321589e92c"),
    )
    .unwrap();
    for scope in ["", "H-C0001"] {
        let key = |report| sanitizer_dedupe_key_scoped(report, scope);
        assert_ne!(key(&blob), key(&name));
        assert_eq!(key(&blob), key(&another_run));
    }
    assert_ne!(sanitizer_signature(&blob), sanitizer_signature(&name));
    assert_eq!(
        sanitizer_signature(&blob),
        sanitizer_signature(&another_run)
    );
}

/// The finding of such an abort says where the target gave up.
#[test]
fn the_finding_of_an_abort_has_its_signal_its_stack_and_its_log() {
    let stderr = silent("read_blob /src/widget/records.c:7:47");
    let report = parse_sanitizer_report(&stderr).unwrap();
    let work = tempfile::tempdir().unwrap();
    let id = FindingEmitter::new(work.path().to_path_buf())
        .emit_sanitizer_crash_with_log(b"seed", &report, Some(stderr.as_bytes()))
        .unwrap();
    let dir = work.path().join("results/findings").join(&id.0);
    let record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("finding.json")).unwrap()).unwrap();
    assert_eq!(record["rule_id"], "BHF-210");
    let exception = &record["exception"];
    assert_eq!(exception["name"], "FATAL_SIGNAL");
    assert_eq!(exception["signal"], "SIGABRT");
    assert!(exception.get("sanitizer").is_none(), "{exception}");
    assert_eq!(exception["stack"][0]["function"], "read_blob");
    assert_eq!(record["cluster_fallback"], false);
    assert_eq!(
        record["actionability"]["sink"]["function"], "read_blob",
        "{record:#}"
    );
    let log = std::fs::read_to_string(dir.join("sanitizer.log")).unwrap();
    assert!(log.contains("in read_blob"), "{log}");
}

/// An earlier release that ran with `handle_abort=1`, as in the container image,
/// recorded ASan's report as it was. The finding is still one with the same abort
/// found now.
#[test]
fn an_abort_recorded_as_a_report_of_asan_groups_with_the_same_abort_found_now() {
    let stderr = silent("read_blob /src/widget/records.c:7:47");
    let now = parse_sanitizer_report(&stderr).unwrap();
    let whole = hang_frames(&stderr);
    assert!(whole.len() > now.stack.len());
    let earlier = |rule_id| corpus::SanitizerReport {
        sanitizer: Some(corpus::Sanitizer::AddressSanitizer),
        kind: "ABRT".to_owned(),
        rule_id,
        stack: whole.clone(),
        message: "ERROR: AddressSanitizer: ABRT on unknown address 0x03e80008584b".to_owned(),
        ..Default::default()
    };
    let work = tempfile::tempdir().unwrap();
    let emitter = FindingEmitter::new(work.path().to_path_buf());
    let record = |report: &corpus::SanitizerReport| -> serde_json::Value {
        let id = emitter.emit_sanitizer_crash(b"seed", report).unwrap();
        let path = work.path().join("results/findings").join(&id.0);
        serde_json::from_slice(&std::fs::read(path.join("finding.json")).unwrap()).unwrap()
    };
    let now_record = record(&now);
    let key_of = corpus::cluster::legacy_fallback_cluster_key;
    for rule_id in ["BHF-210", "BHF-201"] {
        let earlier = record(&earlier(rule_id));
        assert_ne!(earlier["cluster_key_full"], now_record["cluster_key_full"]);
        let rekeyed = key_of(&earlier).expect(rule_id);
        assert_eq!(rekeyed.full, now_record["cluster_key_full"], "{rule_id}");
        assert!(corpus::sanitizer::rule_matches(rule_id, &now), "{rule_id}");
    }
    assert_eq!(key_of(&now_record), None);
    assert_eq!(
        corpus::sanitizer::legacy_kind(&now).as_deref(),
        Some("ABRT")
    );
}

/// With an assertion it cannot meet, the target rejects its input.
#[test]
fn an_abort_after_a_failed_assertion_is_no_report() {
    let caller = "check /src/widget/records.c:13:3";
    let failed = |before: &str| aborted("AddressSanitizer", before, IN_ASSERT, caller);
    assert_eq!(parse_sanitizer_report(&failed(FAILED)), None);
    let own = "records.c:13: ASSERT FAILED: size == 5\n";
    assert_eq!(parse_sanitizer_report(&failed(own)), None);
    // The word of the target counts, not a name on the stack.
    let caller = "assertion_failed /src/widget/records.c:13:3";
    assert!(parse_sanitizer_report(&silent(caller)).is_some());
}

/// A runtime that reports a failure of its own and then aborts has said what
/// the finding is; it is the one found without the abort's report. (That of C++ has
/// no stack to say it with, and takes that of the abort.)
#[test]
fn the_report_of_a_runtime_before_the_abort_is_the_finding() {
    let reports = [
        "thread 'main' panicked at src/lib.rs:9:5:\nindex out of bounds: the len is 1 but the index is 5\n",
        "== bhf python finding: KeyError: 'name'\n",
    ];
    for said in reports {
        let alone = parse_sanitizer_report(said).expect(said);
        let caller = "decode /src/widget/records.c:7:47";
        let with_abort = aborted("AddressSanitizer", said, &[], caller);
        assert_eq!(parse_sanitizer_report(&with_abort), Some(alone), "{said}");
    }
}

/// glibc aborts when it finds memory overrun. That is a crash, whatever else the
/// target printed, and the finding has its words.
#[test]
fn what_glibc_aborts_for_is_a_crash_in_its_words() {
    for words in [
        "*** buffer overflow detected ***: terminated",
        "*** stack smashing detected ***: terminated",
        "malloc(): corrupted top size",
        "free(): invalid pointer",
        "double free or corruption (out)",
        "corrupted size vs. prev_size",
    ] {
        let said = format!("debug: assertion of the last record failed, going on\n{words}\n");
        let caller = "read_blob /src/widget/records.c:9:5";
        let in_libc = ["__libc_message_impl libio/../sysdeps/posix/libc_fatal.c:155:5"];
        let stderr = aborted("AddressSanitizer", &said, &in_libc, caller);
        let report = parse_sanitizer_report(&stderr).expect(words);
        assert_eq!(report.kind, "fatal-signal");
        assert_eq!(report.check.as_deref(), Some("SIGABRT"));
        assert_eq!(
            report.message,
            format!("harness crashed with SIGABRT: {words}")
        );
        assert_eq!(report.stack[0].function, "read_blob");
        assert!(!corpus::abort::is_rejection(&stderr), "{words}");
    }
}

/// It aborts as soon as it has said so. The same words of the target, or some like
/// them, are its own output, and a failed assertion after those is still its word on
/// the input.
#[test]
fn what_the_target_prints_is_not_taken_for_the_words_of_a_runtime() {
    let caller = "check /src/widget/records.c:13:3";
    let traces = "malloc(): 64 bytes\nfree(): block\nrealloc(): 128 bytes\n";
    for said in [
        format!("{traces}{FAILED}"),
        format!("free(): invalid pointer\n{FAILED}"),
        "*** Assertion failed ***: size == 5\n".to_owned(),
        format!("*** Error in line 3 ***\n{FAILED}"),
        format!("{FAILED}free(): block\n"),
    ] {
        let stderr = aborted("AddressSanitizer", &said, IN_ASSERT, caller);
        assert_eq!(parse_sanitizer_report(&stderr), None, "{said}");
        assert!(corpus::abort::is_rejection(&stderr), "{said}");
        // The same without a sanitizer to report the abort.
        assert!(corpus::abort::is_rejection(&said), "{said}");
    }
    let silent = parse_sanitizer_report(&aborted("AddressSanitizer", traces, &[], caller));
    let message = silent
        .expect("an abort that nothing was said about")
        .message;
    assert!(!message.contains("free()"), "{message}");
}

#[test]
fn a_runtime_that_says_more_than_a_line_is_heard() {
    let words = corpus::abort::runtime_words;
    let heap = "*** Error in `./main': double free or corruption (out): 0x0000000001a2 ***\n";
    let backtrace = "======= Backtrace: =========\n/lib64/libc.so.6(+0x7ab54)[0x7f20]\n\
                     ======= Memory map: ========\n00400000-00401000 r-xp 0 08:01 42 /w/main\n";
    assert_eq!(
        words(&format!("reading\n{heap}{backtrace}")),
        Some(heap.trim_end())
    );
    for called in [
        "pure virtual method called",
        "deleted virtual method called",
    ] {
        let said = format!("{called}\nterminate called without an active exception\n");
        assert_eq!(words(&said), Some(called));
    }
    let emulated = "free(): invalid pointer\n\
                    qemu: uncaught target signal 6 (Aborted) - core dumped\n";
    assert_eq!(words(emulated), Some("free(): invalid pointer"));
    // Behind what the target printed without an end of line.
    assert_eq!(
        words("record 7: free(): double free detected in tcache 2\n"),
        Some("free(): double free detected in tcache 2")
    );
}

/// An abort without its symbols: the frames of libc on top are the same for
/// every assertion, and are no part of what tells two apart.
#[test]
fn the_unsymbolized_frames_of_an_abort_begin_at_its_caller() {
    let report = "a: a.c:13: int main(int, char **): Assertion `size == 5' failed.\n\
        AddressSanitizer:DEADLYSIGNAL\n\
        =================================================================\n\
        ==9==ERROR: AddressSanitizer: ABRT on unknown address 0x03e800361a80 (pc 0x7132 T0)\n\
        \x20   #0 0x71321589e92c  (/lib/x86_64-linux-gnu/libc.so.6+0x9e92c) (BuildId: f4b9)\n\
        \x20   #1 0x7132158452ad  (/lib/x86_64-linux-gnu/libc.so.6+0x452ad) (BuildId: f4b9)\n\
        \x20   #2 0x7132158288fe  (/lib/x86_64-linux-gnu/libc.so.6+0x288fe) (BuildId: f4b9)\n\
        \x20   #3 0x71321582881a  (/lib/x86_64-linux-gnu/libc.so.6+0x2881a) (BuildId: f4b9)\n\
        \x20   #4 0x71321583b516  (/lib/x86_64-linux-gnu/libc.so.6+0x3b516) (BuildId: f4b9)\n\
        \x20   #5 0x6484d9d669bb  (/work/build/H/main+0x1059bb) (BuildId: 93f6)\n\
        \x20   #6 0x71321582a1c9  (/lib/x86_64-linux-gnu/libc.so.6+0x2a1c9) (BuildId: f4b9)\n\
        \x20   #7 0x6484d9c8d3a4  (/work/build/H/main+0x2c3a4) (BuildId: 93f6)\n\
        \n\
        SUMMARY: AddressSanitizer: ABRT (/lib/x86_64-linux-gnu/libc.so.6+0x9e92c)\n";
    assert_eq!(
        unsymbolized_frames(report),
        ["main+0x1059bb", "libc.so.6+0x2a1c9", "main+0x2c3a4"]
    );
    // An access that faults in libc is at its place there.
    let fault = report.replace("ABRT on", "SEGV on");
    assert_eq!(unsymbolized_frames(&fault).len(), 8);
    // As is a signal that no frame of the target led to.
    let from_outside: String = report
        .lines()
        .filter(|line| !line.contains("/work/build/H/main"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_eq!(unsymbolized_frames(&from_outside)[0], "libc.so.6+0x9e92c");
}

/// The runtime for macOS has the offset with the name of a function without sources,
/// and the architecture with that of a module.
#[test]
fn the_frames_of_libc_are_left_out_on_macos_too() {
    let of = |frames: &str| {
        parse_sanitizer_report(&format!(
            "==9==ERROR: AddressSanitizer: ABRT on unknown address 0x00018e1d9d98 (pc 0x1 T0)\n{frames}\n"
        ))
        .unwrap()
    };
    let named = |caller: &str| {
        of(&format!(
            "    #0 0x18e1d9d98 in __pthread_kill+0x8 (libsystem_kernel.dylib:arm64e+0x9d98)\n\
             \x20   #1 0x18e212ee0 in pthread_kill+0x124 (libsystem_pthread.dylib:arm64e+0x6ee0)\n\
             \x20   #2 0x18e14d33c in abort+0x78 (libsystem_c.dylib:arm64e+0x7833c)\n\
             \x20   #3 0x1029ffe0c in die records.c:7\n\
             \x20   #4 0x1029ffe40 in {caller} records.c:21\n\
             \x20   #5 0x18de9b0dc in start+0x940 (dyld:arm64e+0x60dc)\n"
        ))
    };
    let header = named("read_header");
    let functions: Vec<&str> = header.stack.iter().map(|f| f.function.as_str()).collect();
    assert_eq!(functions, ["die", "read_header", "start+0x940"]);
    let key = |report| sanitizer_dedupe_key_scoped(report, "H-C0001");
    assert_ne!(key(&header), key(&named("read_length")));

    let unsymbolized = "==9==ERROR: AddressSanitizer: ABRT on unknown address 0x1 (pc 0x1 T0)\n\
        \x20   #0 0x18e1d9d98  (libsystem_kernel.dylib:arm64e+0x9d98)\n\
        \x20   #1 0x18e212ee0  (libsystem_pthread.dylib:arm64e+0x6ee0)\n\
        \x20   #2 0x18e14d33c  (libsystem_c.dylib:arm64e+0x7833c)\n\
        \x20   #3 0x1029ffe0c  (main:arm64+0x100003e0c)\n\
        \x20   #4 0x1029ffe40  (main:arm64+0x100003e40)\n\n";
    assert_eq!(
        unsymbolized_frames(unsymbolized),
        ["main:arm64+0x100003e0c", "main:arm64+0x100003e40"]
    );
}

/// bhf stops a process that hangs with SIGABRT for its stack, which is where it
/// hangs, in libc or not.
#[test]
fn the_stack_of_a_hang_is_whole() {
    let stderr = "UndefinedBehaviorSanitizer:DEADLYSIGNAL\n\
        ==9==ERROR: UndefinedBehaviorSanitizer: ABRT on unknown address 0x03e8 (pc 0x7f T9)\n\
        \x20   #0 0x7fe93c29e92c in __GI___poll io/../sysdeps/unix/sysv/linux/poll.c:29:10\n\
        \x20   #1 0x6127ff491850 in wait_for_peer /src/widget/net.c:7:47\n\
        \x20   #2 0x6127ff4919e8 in main /src/widget/records.c:11:14\n\n";
    let functions = |frames: Vec<corpus::sanitizer::StackFrame>| -> Vec<String> {
        frames.into_iter().map(|frame| frame.function).collect()
    };
    assert_eq!(
        functions(hang_frames(stderr)),
        ["__GI___poll", "wait_for_peer", "main"]
    );
    assert_eq!(
        functions(hang_frames(&stderr.replace("UndefinedBehavior", "Address"))),
        ["__GI___poll", "wait_for_peer", "main"]
    );
    // One that printed a message with the words of an assertion too.
    assert_eq!(hang_frames(&format!("{FAILED}{stderr}")).len(), 3);
}

/// The frames of libstdc++ and of the file itself that lead from a contract of
/// `grades.cpp`, which has 11 lines, to the abort (g++ 16.2).
const IN_CONTRACT: &[&str] = &[
    "std::terminate() (/usr/local/lib64/libstdc++.so.6+0xaa88c)",
    "__tu_terminate_wrapper /src/widget/grades.cpp:11",
    "__tu_has_violation /src/widget/grades.cpp:11",
];

/// What libstdc++ prints of a contract in `grade`, on `line` of `grades.cpp`.
fn violation(kind: &str, line: u32, predicate: &str, terminating: bool) -> String {
    let (semantic, terminating) = match terminating {
        true => ("enforce", "yes"),
        false => ("observe", "no"),
    };
    format!(
        "contract violation in function int grade(int) at grades.cpp:{line}: {predicate}\n\
         [assertion_kind: {kind}, semantic: {semantic}, mode: predicate_false, \
         terminating: {terminating}]\n"
    )
}

const TERMINATED: &str = "terminate called without an active exception\n";

/// The whole report of one that ends the process. The compiler gives every check of
/// a function the same line, that of its end.
fn violated(kind: &str, line: u32, predicate: &str) -> String {
    let said = violation(kind, line, predicate, true) + TERMINATED;
    let caller = "grade(int) /src/widget/grades.cpp:7";
    aborted("AddressSanitizer", &said, IN_CONTRACT, caller)
}

#[test]
fn a_violated_contract_is_the_finding_at_its_own_line() {
    for (kind, line, predicate, check) in [
        ("pre", 2, "x >= 0", "pre(x >= 0)"),
        ("post", 3, "r != 2", "post(r != 2)"),
        ("assert", 5, "x != 1", "contract_assert(x != 1)"),
        // The words of a rejection, in the source of the target.
        (
            "assert",
            5,
            "!assertion.failed(\"at a:1: \")",
            "contract_assert(!assertion.failed(\"at a:1: \"))",
        ),
    ] {
        let stderr = violated(kind, line, predicate);
        assert!(!corpus::abort::is_rejection(&stderr), "{check}");
        let report = parse_sanitizer_report(&stderr).expect(check);
        assert_eq!(report.kind, "contract-violation");
        assert_eq!(report.rule_id, "BHF-415");
        assert_eq!(report.sanitizer, None);
        assert_eq!(report.check.as_deref(), Some(check));
        assert_eq!(
            report.message,
            format!("contract violation in int grade(int): {check}")
        );
        let location = report.location.as_ref().expect("the place of the contract");
        assert_eq!(
            (location.file.as_str(), location.line),
            ("grades.cpp", line)
        );
        assert_eq!(report.stack[0].function, "grade(int)");
        assert_eq!(report.stack[0].line, Some(line));
        assert_eq!(report.stack[1].function, "parse_record");
        // The process may have no sanitizer to report the abort.
        let said = violation(kind, line, predicate, true) + TERMINATED;
        let alone = parse_sanitizer_report(&said).expect(check);
        assert_eq!(
            (alone.check, alone.location),
            (report.check, report.location)
        );
        assert!(alone.stack.is_empty());
    }
}

#[test]
fn contracts_of_one_function_are_told_apart() {
    let contracts = [
        violated("pre", 2, "x >= 0"),
        violated("post", 3, "r != 2"),
        violated("assert", 5, "x != 1"),
        // On the line of another one.
        violated("pre", 3, "x != 2"),
        violated("post", 3, "r != 4"),
    ]
    .map(|stderr| parse_sanitizer_report(&stderr).expect("a violation"));
    let mut signatures: Vec<String> = contracts.iter().map(sanitizer_signature).collect();
    let mut keys: Vec<String> = contracts
        .iter()
        .map(|report| sanitizer_dedupe_key_scoped(report, "H-1"))
        .collect();
    for ids in [&mut signatures, &mut keys] {
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), contracts.len());
    }
}

/// With `observe` the process goes on, and what ends it later is something else.
#[test]
fn a_contract_that_was_only_observed_did_not_end_the_process() {
    let observed = violation("pre", 2, "x >= 0", false);
    let caller = "read_blob /src/widget/records.c:7:47";
    let report = parse_sanitizer_report(&aborted("AddressSanitizer", &observed, &[], caller));
    assert_eq!(report.expect("an abort").kind, "fatal-signal");
    assert_eq!(parse_sanitizer_report(&observed), None);
    let both = observed + &violated("post", 3, "r != 2");
    let report = parse_sanitizer_report(&both).expect("a violation");
    assert_eq!(report.check.as_deref(), Some("post(r != 2)"));
}

/// An exception that leaves a `noexcept` function is found where that was, by the
/// stack of the abort. clang calls a function of its own there, gcc unwinds first.
#[test]
fn an_exception_that_ended_the_process_has_the_stack_of_the_abort() {
    let clang: &[&str] = &[
        "std::terminate() (/lib/x86_64-linux-gnu/libstdc++.so.6+0xa5a54)",
        "__clang_call_terminate (/w/main+0xfedbd)",
    ];
    let gcc: &[&str] = &[
        "__cxa_call_terminate (/lib/x86_64-linux-gnu/libstdc++.so.6+0xa58e5)",
        "__gxx_personality_v0 (/lib/x86_64-linux-gnu/libstdc++.so.6+0xba8b9)",
        "_Unwind_RaiseException (/lib/x86_64-linux-gnu/libgcc_s.so.1+0x231f0)",
        "__cxa_throw (/lib/x86_64-linux-gnu/libstdc++.so.6+0xbb383)",
    ];
    let libcxx: &[&str] = &[
        "abort_message /llvm/libcxxabi/src/abort_message.cpp:78:5",
        "demangling_terminate_handler() /llvm/libcxxabi/src/cxa_default_handlers.cpp:72:17",
        "std::__terminate(void (*)()) /llvm/libcxxabi/src/cxa_handlers.cpp:59:5",
        "__cxxabiv1::failed_throw(__cxxabiv1::__cxa_exception*) /llvm/libcxxabi/src/cxa_exception.cpp:152:5",
        "__cxa_throw /llvm/libcxxabi/src/cxa_exception.cpp:299:5",
    ];
    let libstdcxx = "terminate called after throwing an instance of 'int'\n";
    let libcxxabi = "libc++abi: terminating due to uncaught exception of type int\n";
    for (said, frames) in [(libstdcxx, clang), (libstdcxx, gcc), (libcxxabi, libcxx)] {
        let thrown = |by: &str| {
            let caller = format!("{by}(int) /src/widget/grades.cpp:3");
            let report = aborted("AddressSanitizer", said, frames, &caller);
            parse_sanitizer_report(&report).expect(by)
        };
        let first = thrown("first");
        assert_eq!(first.kind, "cpp-uncaught-exception");
        assert_eq!(first.stack[0].function, "first(int)", "{frames:?}");
        assert_eq!(first.stack[1].function, "parse_record");
        let second = thrown("second");
        assert_ne!(sanitizer_signature(&first), sanitizer_signature(&second));
        assert_ne!(
            sanitizer_dedupe_key_scoped(&first, "H-1"),
            sanitizer_dedupe_key_scoped(&second, "H-1")
        );
    }
}

/// The standard library has found a memory error of the target then, which is not
/// what an assertion of the target says.
#[test]
fn a_failed_check_of_the_standard_library_is_a_crash() {
    for (words, frame) in [
        (
            "/usr/include/c++/13/bits/stl_vector.h:1147: std::vector<_Tp, _Alloc>::const_reference \
             std::vector<_Tp, _Alloc>::operator[](size_type) const [with _Tp = int]: \
             Assertion '__n < this->size()' failed.",
            "std::__glibcxx_assert_fail(char const*, int, char const*, char const*) \
             (/lib/x86_64-linux-gnu/libstdc++.so.6+0xdf90c)",
        ),
        (
            "/usr/lib/llvm-22/bin/../include/c++/v1/__vector/vector.h:412: libc++ Hardening \
             assertion __n < size() failed: vector[] index out of bounds",
            "std::__1::__libcpp_verbose_abort(char const*, ...) (/lib/libc++.so.1+0x5a1c4)",
        ),
        (
            "/usr/lib/llvm-18/bin/../include/c++/v1/vector:1395: assertion __n < size() failed: \
             vector[] index out of bounds",
            "std::__1::__libcpp_verbose_abort(char const*, ...) (/lib/libc++.so.1+0x5a1c4)",
        ),
    ] {
        let in_library = [
            frame,
            "std::vector<int, std::allocator<int> >::operator[](unsigned long) const \
             /usr/include/c++/13/bits/stl_vector.h:1147",
        ];
        let said = format!("{words}\n");
        let caller = "pick(unsigned int) /src/widget/pick.cpp:3";
        let stderr = aborted("AddressSanitizer", &said, &in_library, caller);
        assert!(!corpus::abort::is_rejection(&stderr), "{words}");
        assert!(!corpus::abort::is_rejection(&said), "{words}");
        let report = parse_sanitizer_report(&stderr).expect(words);
        assert_eq!(report.kind, "fatal-signal");
        assert_eq!(report.message, format!("harness crashed with SIGABRT: {words}"));
        let key = corpus::cluster::cluster_for_sanitizer(&report);
        assert_eq!(key.frames[0], "pick", "{:?}", key.frames);
    }
    // The macros of a project that print the same form.
    let own = "/src/c++/records.cpp:13: void check(int): Assertion 'size == 5' failed.\n";
    let caller = "check(int) /src/c++/records.cpp:13";
    let stderr = aborted("AddressSanitizer", own, &[], caller);
    assert_eq!(parse_sanitizer_report(&stderr), None);
}
