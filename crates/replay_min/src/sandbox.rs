// SPDX-License-Identifier: Apache-2.0

//! The sandbox a harness runs in: which tool makes it on this host, and the
//! command line that starts a program in it.
//!
//! In firejail a program runs under firejail's default profile: with the
//! user's files, but for those the profile hides, and no network. In
//! bubblewrap it sees the host's files too, so that its libraries, an
//! interpreter and a symbolizer are where they are outside of it, and can
//! write only where it is told to. `/tmp`, `/var/tmp` and `/run` are empty and
//! its own there, which also keeps the sockets of the host's services from it.
//!
//! A program that is itself not trusted ([`SandboxConfig::for_untrusted`]) gets
//! no more than bubblewrap gives in firejail either: it writes only where it is
//! told to, and finds neither the services of the host nor its other processes.
//! Without all of that there is no sandbox for it.

use crate::remembered::{remembered, Remembered};
use crate::replay::ReplayError;
use crate::sanitizer_runtime::SanitizerRuntime;
use serde::Serialize;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// The sandbox a harness is to run in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    wanted: Wanted,
    /// Whether it is an error that none of [`Wanted::FirstOf`] works.
    strict: bool,
    /// Whether the program itself is not trusted.
    untrusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Wanted {
    None,
    /// The first of these that works, if one does.
    FirstOf(Vec<Tool>),
    This(Tool),
}

/// An executable that starts a program in a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Tool {
    kind: Kind,
    /// Its path, or its name on `PATH`.
    program: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Firejail,
    Bubblewrap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxMetadata {
    pub mode: String,
    pub strict: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<PathBuf>,
}

impl SandboxConfig {
    fn new(wanted: Wanted) -> Self {
        Self {
            wanted,
            strict: false,
            untrusted: false,
        }
    }

    pub fn none() -> Self {
        Self::new(Wanted::None)
    }

    /// Bubblewrap, else firejail, else none.
    pub fn auto() -> Self {
        Self::new(Wanted::FirstOf(vec![
            Tool::new(Kind::Bubblewrap, "bwrap"),
            Tool::new(Kind::Firejail, "firejail"),
        ]))
    }

    /// The one that `program` makes, which is firejail or bubblewrap by its
    /// name, else none.
    pub fn auto_with(program: impl Into<PathBuf>) -> Self {
        let program = program.into();
        let name = program.file_name().unwrap_or_default().to_string_lossy();
        let kind = if name.contains("firejail") {
            Kind::Firejail
        } else {
            Kind::Bubblewrap
        };
        Self::new(Wanted::FirstOf(vec![Tool::new(kind, program)]))
    }

    pub fn firejail(program: impl Into<PathBuf>) -> Self {
        Self::new(Wanted::This(Tool::new(Kind::Firejail, program)))
    }

    pub fn bubblewrap(program: impl Into<PathBuf>) -> Self {
        Self::new(Wanted::This(Tool::new(Kind::Bubblewrap, program)))
    }

    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// The sandbox for a program that is not trusted, such as a binary from
    /// elsewhere: it has no network, writes only where it is told to, and reaches
    /// no service and no other process of the host. One that cannot do all of
    /// that does not work, and it is an error when none works.
    pub fn for_untrusted(mut self) -> Self {
        self.strict = true;
        self.untrusted = true;
        self
    }

    pub(crate) fn is_for_untrusted(&self) -> bool {
        self.untrusted
    }

    /// Whether no sandbox is wanted.
    pub fn is_none(&self) -> bool {
        matches!(self.wanted, Wanted::None)
    }

    /// The sandbox to use for a harness with `runtime`: none when none is
    /// wanted, or when the first that works is and none does. One that was asked
    /// for by name, or strictly, and does not work is an error.
    pub(crate) fn sandbox(
        &self,
        runtime: SanitizerRuntime,
    ) -> Result<Option<Sandbox>, ReplayError> {
        let (found, needed) = match &self.wanted {
            Wanted::None => return Ok(None),
            Wanted::This(tool) => (tool.sandbox(runtime, self.untrusted), true),
            Wanted::FirstOf(tools) => (
                first_that_works(tools, runtime, self.untrusted),
                self.strict,
            ),
        };
        match found {
            Ok(sandbox) => Ok(Some(sandbox)),
            Err(why) if needed => Err(ReplayError::SandboxUnavailable { why }),
            Err(_) => Ok(None),
        }
    }

    /// Whether it is no error that the harness runs without a sandbox.
    pub(crate) fn may_go_without(&self) -> bool {
        !self.strict && !matches!(self.wanted, Wanted::This(_))
    }

    /// Why the harness runs without a sandbox although one that works was
    /// wanted.
    pub(crate) fn missing(&self, runtime: SanitizerRuntime) -> Option<String> {
        match &self.wanted {
            Wanted::FirstOf(tools) if !self.strict => {
                first_that_works(tools, runtime, self.untrusted).err()
            }
            _ => None,
        }
    }

    pub(crate) fn metadata(&self, runtime: SanitizerRuntime) -> SandboxMetadata {
        let sandbox = self.sandbox(runtime).ok().flatten();
        SandboxMetadata {
            mode: sandbox.as_ref().map_or("none", Sandbox::name).to_owned(),
            strict: self.strict,
            tool: sandbox.map(|sandbox| sandbox.program),
        }
    }
}

fn first_that_works(
    tools: &[Tool],
    runtime: SanitizerRuntime,
    untrusted: bool,
) -> Result<Sandbox, String> {
    let mut reasons = Vec::new();
    for tool in tools {
        match tool.sandbox(runtime, untrusted) {
            Ok(sandbox) => return Ok(sandbox),
            Err(why) => reasons.push(why),
        }
    }
    Err(reasons.join("; "))
}

impl Tool {
    fn new(kind: Kind, program: impl Into<PathBuf>) -> Self {
        Self {
            kind,
            program: program.into(),
        }
    }

    /// The sandbox this makes for a harness with `runtime`, or why it makes none.
    /// Tried once: what the host allows it does not change while bhf runs.
    fn sandbox(&self, runtime: SanitizerRuntime, untrusted: bool) -> Result<Sandbox, String> {
        type Asked = (Tool, SanitizerRuntime, bool);
        static TRIED: Remembered<Asked, Result<Sandbox, String>> =
            Remembered::new(Default::default);
        let program = find(&self.program, std::env::var_os("PATH"))
            .ok_or_else(|| format!("{} is not installed", self.program.display()))?;
        let asked = (Self::new(self.kind, program), runtime, untrusted);
        remembered(&TRIED, asked, |(tool, runtime, untrusted)| {
            tool.tried(*runtime, *untrusted)
        })
    }

    /// Start a program in the sandbox this makes ([`try_sandboxes_with`]), with one
    /// after the other of the ways to do that, until one works.
    fn tried(&self, runtime: SanitizerRuntime, untrusted: bool) -> Result<Sandbox, String> {
        let mut first_reason = None;
        for (isolation, end) in self.kind.starts(runtime, untrusted) {
            let sandbox = Sandbox {
                kind: self.kind,
                program: self.program.clone(),
                isolation,
                end,
                untrusted,
            };
            let (program, arg) = tried_program();
            let command = sandbox.command(&Needs {
                harness: &program,
                read: &[],
                written: Vec::new(),
                events: None,
                env: &[],
            });
            match runs(command, &program, arg) {
                Ok(()) => return Ok(sandbox),
                Err(why) => first_reason.get_or_insert(why),
            };
        }
        Err(format!(
            "{} does not work here ({})",
            self.program.display(),
            first_reason.unwrap_or_default()
        ))
    }
}

/// The firejail option that makes it exit with the status of the program it
/// ran, from 0.9.66 on. Without it firejail exits with the status of the last
/// process of the sandbox to end, and a harness that crashed under ASan is
/// survived by the symbolizer it started: firejail then exits 0, and a replay
/// or a minimization takes the crash for a clean run.
const FIREJAIL_FIRST_EXIT: &str = "--deterministic-exit-code";

const UNSHARE_NET: &str = "--unshare-net";

/// The options that cut a program off from the host.
type Isolation = &'static [&'static str];
/// The last arguments before the program.
type End = Vec<&'static str>;

impl Kind {
    /// The ways to start a program in it, the best first. An older firejail
    /// stops at an option it does not know, and a container can refuse bubblewrap
    /// one of the namespaces.
    fn starts(self, runtime: SanitizerRuntime, untrusted: bool) -> Vec<(Isolation, End)> {
        let isolations: &[Isolation] = match self {
            // `--nosound` keeps firejail from writing a configuration of its own
            // to the home directory, which is read-only there.
            Kind::Firejail if untrusted => &[
                &[
                    "--quiet",
                    "--net=none",
                    "--ipc-namespace",
                    "--private-dev",
                    "--nosound",
                    FIREJAIL_FIRST_EXIT,
                ],
                &[
                    "--quiet",
                    "--net=none",
                    "--ipc-namespace",
                    "--private-dev",
                    "--nosound",
                ],
            ],
            // Nothing less than this. Another session has no hold on the
            // terminal bhf runs in.
            Kind::Bubblewrap if untrusted => &[&[
                "--die-with-parent",
                UNSHARE_NET,
                "--unshare-pid",
                "--unshare-ipc",
                "--new-session",
            ]],
            Kind::Firejail => &[
                &["--quiet", "--net=none", FIREJAIL_FIRST_EXIT],
                &["--quiet", "--net=none"],
            ],
            Kind::Bubblewrap => &[
                &["--die-with-parent", UNSHARE_NET, "--unshare-pid"],
                &["--die-with-parent", UNSHARE_NET],
                &["--die-with-parent", "--unshare-pid"],
                &["--die-with-parent"],
            ],
        };
        let ends = match self {
            // A session of its own, as bubblewrap makes with an option.
            Kind::Firejail if untrusted => firejail_ends(runtime)
                .into_iter()
                .map(|mut end| {
                    let program = end.iter().position(|arg| *arg == "--");
                    end.insert(program.map_or(end.len(), |at| at + 1), "setsid");
                    end
                })
                .collect(),
            Kind::Firejail => firejail_ends(runtime),
            Kind::Bubblewrap => vec![vec!["--"]],
        };
        let with_each_end =
            |isolation: &Isolation| ends.iter().map(|end| (*isolation, end.clone())).collect();
        isolations
            .iter()
            .flat_map(|isolation| -> Vec<(Isolation, End)> { with_each_end(isolation) })
            .collect()
    }
}

/// The ends of firejail's command line for a program with `runtime`, the best
/// first. Its default filter refuses what the runtime asks of the kernel: an
/// option permits ptrace(2) for LeakSanitizer, and another one leaves
/// personality(2) out of the filter. With that, setarch gives the program fixed
/// addresses, which bhf cannot, since firejail is a setuid program, for which the
/// kernel turns randomization on again; without setarch LLVM's MSan and TSan
/// runtimes can still turn it off for themselves.
fn firejail_ends(runtime: SanitizerRuntime) -> Vec<End> {
    let mut options = Vec::new();
    if runtime.finds_leaks {
        options.push("--allow-debuggers");
    }
    if runtime.fixed_addresses {
        options.push("--seccomp=!personality");
    }
    let followed_by = |last: &[&'static str]| [&options, last].concat();
    let mut ends = Vec::new();
    if runtime.fixed_addresses {
        ends.push(followed_by(&["--", "setarch", "-R"]));
    }
    ends.push(followed_by(&["--"]));
    if !options.is_empty() {
        ends.push(vec!["--"]);
    }
    ends
}

/// The best of [`firejail_ends`] that the firejail at `firejail` takes, which is
/// tried once.
pub fn firejail_to_program(firejail: &Path, runtime: SanitizerRuntime) -> Vec<&'static str> {
    static TRIED: Remembered<(PathBuf, SanitizerRuntime), End> = Remembered::new(Default::default);
    remembered(&TRIED, (firejail.to_path_buf(), runtime), |_| {
        let works = |end: &End| {
            let mut command = Command::new(firejail);
            command.args(["--quiet", "--net=none"]).args(end);
            runs(command, &program_true(), None).is_ok()
        };
        let mut ends = firejail_ends(runtime);
        ends.iter()
            .position(works)
            .map_or_else(|| vec!["--"], |at| ends.swap_remove(at))
    })
}

/// A sandbox that works on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sandbox {
    kind: Kind,
    pub(crate) program: PathBuf,
    isolation: Isolation,
    end: End,
    untrusted: bool,
}

/// What a harness needs of the host in its sandbox.
pub(crate) struct Needs<'a> {
    pub harness: &'a Path,
    /// Files and directories it reads, the file with its input among them.
    pub read: &'a [PathBuf],
    /// Directories it writes to.
    pub written: Vec<PathBuf>,
    /// The file it writes its events to, which need not exist.
    pub events: Option<&'a Path>,
    /// What it has on top of bhf's own environment.
    pub env: &'a [(String, String)],
}

/// The variables that do not get through a setuid program to what it starts,
/// the ones for the loader first.
const NOT_HANDED_ON: [&str; 3] = ["LD_PRELOAD", "LD_LIBRARY_PATH", TMPDIR];
const TMPDIR: &str = "TMPDIR";

impl Sandbox {
    fn name(&self) -> &'static str {
        match self.kind {
            Kind::Firejail => "firejail",
            Kind::Bubblewrap if self.isolation.contains(&UNSHARE_NET) => "bubblewrap",
            // The network is the host's: a report must not say more.
            Kind::Bubblewrap => "bubblewrap-fs-only",
        }
    }

    /// The command that starts a program in this sandbox, up to that program.
    pub(crate) fn command(&self, needs: &Needs<'_>) -> Command {
        let mut command = self.isolated();
        match self.kind {
            Kind::Firejail => {
                show_what_is_hidden(&mut command, needs);
                if self.untrusted {
                    hold_to_what_it_writes(&mut command, needs);
                }
            }
            Kind::Bubblewrap => bind_what_it_needs(&mut command, needs),
        }
        for (key, value) in needs.env {
            if !NOT_HANDED_ON.contains(&key.as_str()) {
                command.env(key, value);
            }
        }
        for key in NOT_HANDED_ON {
            let given = needs.env.iter().rfind(|(name, _)| name == key);
            self.hand_on(&mut command, key, given.map(|(_, value)| value.as_str()));
        }
        command.args(&self.end);
        command
    }

    /// Give the program the variable `key`: `given`, which is only for the
    /// harness and not for the tool, or bhf's own.
    fn hand_on(&self, command: &mut Command, key: &str, given: Option<&str>) {
        let value = given.map(OsString::from);
        match self.kind {
            Kind::Firejail => {
                if let Some(value) = value.or_else(|| std::env::var_os(key)) {
                    let mut option = OsString::from(format!("--env={key}="));
                    option.push(value);
                    command.arg(option);
                }
            }
            Kind::Bubblewrap => match value {
                Some(value) => {
                    command.args(["--setenv", key]).arg(value);
                }
                // Read-only there.
                None if key == TMPDIR && std::env::var_os(key).is_some() => {
                    command.args(["--unsetenv", key]);
                }
                None => {}
            },
        }
    }

    /// The tool with the options that cut a program off from the host.
    fn isolated(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.args(self.isolation);
        if self.kind == Kind::Bubblewrap {
            // The host's files, but for its devices, its processes and what is
            // emptied.
            command.args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]);
            for dir in emptied() {
                command.arg("--tmpfs").arg(dir);
            }
        }
        command
    }
}

/// What a sandbox is tried with in place of `true`, and its argument.
static TRIED_WITH: OnceLock<(PathBuf, &str)> = OnceLock::new();

/// Take a sandbox for one that works when `program` ends well in it with `arg`,
/// and no input. The first call counts, and only for what is tried after it.
pub fn try_sandboxes_with(program: PathBuf, arg: &'static str) {
    let _ = TRIED_WITH.set((program, arg));
}

fn tried_program() -> (PathBuf, Option<&'static str>) {
    match TRIED_WITH.get() {
        Some((program, arg)) => (program.clone(), Some(arg)),
        None => (program_true(), None),
    }
}

fn program_true() -> PathBuf {
    find(Path::new("true"), std::env::var_os("PATH")).unwrap_or_else(|| "/bin/true".into())
}

/// Run `program` with `command`, which starts it in a sandbox, or say why that
/// does not work.
fn runs(mut command: Command, program: &Path, arg: Option<&str>) -> Result<(), String> {
    command.arg(program).args(arg);
    command.stdin(Stdio::null()).stdout(Stdio::null());
    let mut last = Err(String::new());
    for _ in 0..START_ATTEMPTS {
        let output = command.output().map_err(|error| error.to_string())?;
        if output.status.success() {
            return Ok(());
        }
        last = Err(last_line(&output.stderr).unwrap_or_else(|| output.status.to_string()));
        if !firejail_gave_up(&output.stderr) {
            break;
        }
    }
    last
}

/// How often a start that firejail gave up is made.
const START_ATTEMPTS: usize = 8;

/// Whether firejail ended before it started the program, by what it wrote. It
/// compares each of its mounts with the newest one on the host, and takes one
/// that another process has made since, a container that starts for example,
/// for a failure of its own. The next start may do better.
pub fn firejail_gave_up(stderr: &[u8]) -> bool {
    let stderr = String::from_utf8_lossy(stderr);
    stderr.contains("Access error: uid ") && stderr.contains("cannot sync with peer")
}

/// The last line of `text` that says something.
fn last_line(text: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(text);
    let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
    Some(line.trim().to_owned())
}

/// The directories that a program in bubblewrap finds empty.
fn emptied() -> impl Iterator<Item = &'static Path> {
    ["/tmp", "/var/tmp", "/run"]
        .into_iter()
        .map(Path::new)
        // One that is a link leads to another of them. NixOS has its programs
        // in /run.
        .filter(|dir| {
            dir.symlink_metadata().is_ok_and(|entry| entry.is_dir())
                && !dir.join("current-system").exists()
        })
}

/// What is directly in an emptied directory and is, or holds, `path`: all of a
/// project, say, that was unpacked in `/tmp`.
fn emptied_entry(path: &Path) -> Option<PathBuf> {
    emptied().find_map(|dir| {
        let first = path.strip_prefix(dir).ok()?.components().next()?;
        Some(dir.join(first))
    })
}

/// Show a program in firejail the `~/.cargo` that its default profile hides, when
/// it `needs` something there: bhf's installer puts bhf and its runtime shim in
/// it. It cannot be written to.
fn show_what_is_hidden(command: &mut Command, needs: &Needs<'_>) {
    let Some(home) = std::env::var_os("HOME") else {
        return;
    };
    let cargo = Path::new(&home).join(".cargo");
    let read = needs.read.iter().map(PathBuf::as_path);
    if read
        .chain([needs.harness])
        .any(|path| path.starts_with(&cargo))
    {
        for option in ["--noblacklist=", "--read-only="] {
            let mut option = OsString::from(option);
            option.push(&cargo);
            command.arg(option);
        }
    }
}

/// Let a program in firejail write only where it `needs` to and to a `/tmp` of
/// its own, and hide `/run` from it, where the sockets of the host's services
/// are: the one of a container engine, or the user's message bus, starts programs
/// outside of the sandbox.
fn hold_to_what_it_writes(command: &mut Command, needs: &Needs<'_>) {
    let mut option = |name: &str, path: &Path| {
        let mut option = OsString::from(name);
        option.push(path);
        command.arg(option);
    };
    let [tmp, run, dev] = ["/tmp", "/run", "/dev"].map(Path::new);
    let written: Vec<PathBuf> = needs.written.iter().flat_map(|dir| places(dir)).collect();

    // What it needs in `/tmp` is all that it finds there.
    let mut shown: Vec<PathBuf> = needs
        .read
        .iter()
        .map(PathBuf::as_path)
        .chain([needs.harness])
        .flat_map(places)
        .chain(written.iter().cloned())
        .filter_map(|path| Some(tmp.join(path.strip_prefix(tmp).ok()?.components().next()?)))
        .filter(|path| path.exists())
        .collect();
    shown.sort();
    shown.dedup();
    if shown.is_empty() {
        option("--private-tmp", Path::new(""));
        // Which firejail leaves there.
        option("--blacklist=", &tmp.join(".X11-unix"));
    }
    for path in &shown {
        option("--whitelist=", path);
    }

    // A read-only root does not make what is mounted in it read-only.
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut read_only = mounts_that_can_be_written_to();
    read_only.extend(["/", "/var/tmp"].map(PathBuf::from));
    read_only.extend(home);
    read_only.retain(|dir| ![tmp, run, dev].iter().any(|own| dir.starts_with(own)));
    read_only.extend(shown);
    read_only.retain(|path| path.exists());
    read_only.sort();
    read_only.dedup();
    for path in &read_only {
        option("--read-only=", path);
    }

    for path in &services(run) {
        option("--blacklist=", path);
    }
    for dir in &written {
        option("--read-write=", dir);
    }
}

/// What is in `run`, but for firejail's own directory and what leads out of it:
/// `/run/shm` is a link to `/dev/shm`.
fn services(run: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(run).into_iter().flatten().flatten();
    let mut services: Vec<PathBuf> = entries
        .map(|entry| entry.path())
        .filter(|path| !path.ends_with("firejail") && !path.ends_with("current-system"))
        .filter(|path| {
            path.canonicalize()
                .map_or(true, |real| real.starts_with(run))
        })
        .collect();
    services.sort();
    services
}

/// Where a file system is mounted that is not the kernel's own and is not
/// read-only.
fn mounts_that_can_be_written_to() -> Vec<PathBuf> {
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    mounts.lines().filter_map(written_mount).collect()
}

/// The directory of a line of `/proc/self/mountinfo`, if it can be written to.
fn written_mount(line: &str) -> Option<PathBuf> {
    const OF_THE_KERNEL: [&str; 18] = [
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "nsfs",
        "proc",
        "pstore",
        "securityfs",
        "sysfs",
        "tracefs",
    ];
    let (mount, system) = line.split_once(" - ")?;
    let mut mount = mount.split(' ').skip(4);
    let (dir, options) = (mount.next()?, mount.next()?);
    let kind = system.split(' ').next()?;
    let written = options.split(',').any(|option| option == "rw");
    (written && !OF_THE_KERNEL.contains(&kind)).then(|| unescaped(dir).into())
}

/// A path as `/proc/self/mountinfo` has it, where a space is `\040`.
fn unescaped(path: &str) -> String {
    [
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ]
    .iter()
    .fold(path.to_owned(), |path, (escape, plain)| {
        path.replace(escape, plain)
    })
}

/// Show a program in bubblewrap what the harness `needs` that is in an emptied
/// directory, and let it write where it is to.
fn bind_what_it_needs(command: &mut Command, needs: &Needs<'_>) {
    let mut bound = std::collections::HashSet::new();
    let mut bind = |option: &str, path: PathBuf| {
        if path.exists() && bound.insert((option.to_owned(), path.clone())) {
            command.arg(option).arg(&path).arg(&path);
        }
    };
    let libraries = library_dirs(needs);
    let read = needs.read.iter().chain(&libraries).map(PathBuf::as_path);
    for path in read.chain([needs.harness]).flat_map(places) {
        if let Some(entry) = emptied_entry(&path) {
            bind("--ro-bind", entry);
        }
    }
    for path in needs.written.iter().flat_map(|dir| places(dir)) {
        if emptied().all(|dir| dir != path) {
            bind("--bind", path);
        }
    }
    let Some((events, dir)) = needs.events.and_then(|file| Some((file, file.parent()?))) else {
        return;
    };
    if emptied().any(|emptied| emptied == dir) {
        // The file alone, which has to be there for that.
        let _ = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(events);
        bind("--bind", events.to_path_buf());
    } else {
        for dir in places(dir) {
            bind("--bind", dir);
        }
    }
}

/// Where the loader finds the libraries of the harness: the directories that the
/// harness itself says, and those of `LD_LIBRARY_PATH`.
fn library_dirs(needs: &Needs<'_>) -> Vec<PathBuf> {
    const NAME: &str = "LD_LIBRARY_PATH";
    let given = needs.env.iter().rfind(|(name, _)| name == NAME);
    let path = given
        .map(|(_, value)| OsString::from(value))
        .or_else(|| std::env::var_os(NAME))
        .unwrap_or_default();
    let mut dirs = crate::run_path::library_dirs(needs.harness);
    dirs.extend(std::env::split_paths(&path));
    dirs
}

/// Where `path` is bound for a program to find it there: where it really is,
/// which a link outside of the emptied directories leads to, and, when a link
/// in one of them does, at that too.
fn places(path: &Path) -> Vec<PathBuf> {
    let real = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let linked = path != real && emptied_entry(path).is_some();
    std::iter::once(real)
        .chain(linked.then(|| path.to_path_buf()))
        .collect()
}

/// `program` when it is the path of a file, or the first file of that name in
/// the directories of `path` when it is a name.
fn find(program: &Path, path: Option<OsString>) -> Option<PathBuf> {
    if program.components().count() > 1 {
        return program.is_file().then(|| program.to_path_buf());
    }
    std::env::split_paths(&path?)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    const NO_RUNTIME: SanitizerRuntime = SanitizerRuntime {
        fixed_addresses: false,
        finds_leaks: false,
    };

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// A sandbox tool that starts the program and does nothing else.
    fn stand_in(dir: &Path, name: &str) -> PathBuf {
        let body = "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"";
        script(dir, name, body)
    }

    #[test]
    fn a_tool_is_found_by_its_name_on_the_path_or_at_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (dir.path().join("a"), dir.path().join("b"));
        fs::create_dir_all(first.join("tool")).unwrap();
        fs::create_dir(&second).unwrap();
        let tool = script(&second, "tool", "exit 0");
        let on_path = || Some(std::env::join_paths([&first, &second]).unwrap());
        assert_eq!(find(Path::new("tool"), on_path()), Some(tool.clone()));
        assert_eq!(find(Path::new("other"), on_path()), None);
        assert_eq!(find(Path::new("tool"), None), None);
        assert_eq!(find(&tool, None), Some(tool));
        assert_eq!(find(&first.join("tool"), on_path()), None);
    }

    /// With `auto`, a tool that is given is the one its name says, and it is
    /// what the run's record names.
    #[test]
    fn auto_takes_the_given_tool_for_what_it_is() {
        let dir = tempfile::tempdir().unwrap();
        for (name, mode) in [("firejail-0.9.74", "firejail"), ("bwrap.sh", "bubblewrap")] {
            let tool = stand_in(dir.path(), name);
            let config = SandboxConfig::auto_with(&tool);
            let metadata = config.metadata(NO_RUNTIME);
            assert_eq!((&*metadata.mode, metadata.tool), (mode, Some(tool)));
            assert_eq!(config.missing(NO_RUNTIME), None);
        }
    }

    /// The first tool that works is used, and what is wrong with each of them is
    /// said when none does.
    #[test]
    fn the_first_tool_that_works_is_used() {
        let dir = tempfile::tempdir().unwrap();
        let broken = script(dir.path(), "broken", "echo no user namespaces >&2\nexit 1");
        let missing = dir.path().join("missing");
        let works = stand_in(dir.path(), "works");
        let first_of = |tools: &[(Kind, &PathBuf)]| {
            let tools = tools
                .iter()
                .map(|(kind, program)| Tool::new(*kind, *program));
            SandboxConfig::new(Wanted::FirstOf(tools.collect()))
        };
        let (bwrap, firejail) = (Kind::Bubblewrap, Kind::Firejail);
        let config = first_of(&[(bwrap, &broken), (firejail, &works)]);
        assert_eq!(config.metadata(NO_RUNTIME).tool, Some(works));
        assert_eq!(config.missing(NO_RUNTIME), None);
        let config = first_of(&[(bwrap, &broken), (firejail, &missing)]);
        assert_eq!(config.metadata(NO_RUNTIME).mode, "none");
        assert_eq!(
            config.missing(NO_RUNTIME),
            Some(format!(
                "{} does not work here (no user namespaces); {} is not installed",
                broken.display(),
                missing.display()
            ))
        );
    }

    fn arguments(command: &Command) -> Vec<String> {
        let text = |arg: &std::ffi::OsStr| arg.to_string_lossy().into_owned();
        command.get_args().map(text).collect()
    }

    fn sandbox(kind: Kind) -> Sandbox {
        sandbox_for(kind, false)
    }

    fn sandbox_for(kind: Kind, untrusted: bool) -> Sandbox {
        let (isolation, end) = kind.starts(NO_RUNTIME, untrusted).swap_remove(0);
        Sandbox {
            kind,
            program: "tool".into(),
            isolation,
            end,
            untrusted,
        }
    }

    /// A program that is not trusted has no network, no other processes and one
    /// place to write to in either sandbox, or it has no sandbox.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_untrusted_program_is_held_to_what_it_is_given() {
        let written = tempfile::tempdir_in("/tmp").unwrap();
        let of = |kind| {
            let command = sandbox_for(kind, true).command(&Needs {
                harness: Path::new("/work/main"),
                read: &[],
                written: vec![written.path().to_path_buf()],
                events: None,
                env: &[],
            });
            arguments(&command)
        };
        let firejail = of(Kind::Firejail);
        let given = format!("--read-write={}", written.path().display());
        let first = Path::new("/tmp").join(
            written
                .path()
                .strip_prefix("/tmp")
                .unwrap()
                .components()
                .next()
                .unwrap(),
        );
        let shown = format!("--whitelist={}", first.display());
        let read_only = format!("--read-only={}", first.display());
        for option in ["--net=none", "--read-only=/", &shown, &read_only, &given] {
            assert!(
                firejail.iter().any(|arg| arg == option),
                "{option}: {firejail:?}"
            );
        }
        let at = |option: &str| firejail.iter().position(|arg| arg == option);
        assert!(
            at(&read_only) < at(&given),
            "the last one holds: {firejail:?}"
        );
        for service in services(Path::new("/run")) {
            let hidden = format!("--blacklist={}", service.display());
            assert!(firejail.contains(&hidden), "{hidden}: {firejail:?}");
        }

        for (isolation, _) in Kind::Bubblewrap.starts(NO_RUNTIME, true) {
            for option in [UNSHARE_NET, "--unshare-pid", "--new-session"] {
                assert!(isolation.contains(&option), "{option}: {isolation:?}");
            }
        }

        // A tool that cannot do it is none, and that is an error.
        let dir = tempfile::tempdir().unwrap();
        let body = "case \"$*\" in *--unshare-net*) echo no network namespace >&2; exit 1;; esac\n\
                    while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"";
        let tool = script(dir.path(), "bwrap", body);
        let config = SandboxConfig::auto_with(&tool);
        assert_eq!(config.metadata(NO_RUNTIME).mode, "bubblewrap-fs-only");
        let refused = config.for_untrusted().sandbox(NO_RUNTIME).unwrap_err();
        assert!(
            refused.to_string().contains("no network namespace"),
            "{refused}"
        );
    }

    /// A link that leads out of `/run` is not followed: hiding what it leads to
    /// would take the program's own `/dev/shm` from it.
    #[test]
    fn what_is_in_run_is_hidden_and_not_what_it_leads_to() {
        let host = tempfile::tempdir().unwrap();
        let at = |name: &str| host.path().canonicalize().unwrap().join(name);
        for dir in ["run/firejail", "run/user", "dev/shm"] {
            fs::create_dir_all(at(dir)).unwrap();
        }
        fs::write(at("run/docker.sock"), "").unwrap();
        for (to, link) in [
            ("dev/shm", "run/shm"),
            ("run/user", "run/alias"),
            ("gone", "run/gone"),
        ] {
            std::os::unix::fs::symlink(at(to), at(link)).unwrap();
        }
        let hidden = ["run/alias", "run/docker.sock", "run/gone", "run/user"].map(at);
        assert_eq!(services(&at("run")), hidden);
    }

    #[test]
    fn a_mount_that_can_be_written_to_is_known() {
        let mount = |dir: &str, options: &str, kind: &str| {
            written_mount(&format!(
                "36 35 98:0 /mnt1 {dir} {options} master:1 - {kind} /dev/root rw,errors=continue"
            ))
        };
        assert_eq!(
            mount("/mnt/data", "rw,noatime", "ext4"),
            Some("/mnt/data".into())
        );
        assert_eq!(mount("/my\\040disk", "rw", "ext4"), Some("/my disk".into()));
        assert_eq!(mount("/snap/x", "ro,nodev", "squashfs"), None);
        assert_eq!(mount("/proc", "rw,nosuid", "proc"), None);
        assert_eq!(written_mount("not a mount"), None);
    }

    /// What the loader reads reaches the harness and not the sandbox's tool:
    /// firejail, a setuid program, would drop it, and bubblewrap load it.
    #[test]
    fn a_preloaded_library_is_for_the_harness_only() {
        let env = [("LD_PRELOAD", "/lib/shim.so"), ("BHF_MODE", "main")]
            .map(|(key, value)| (key.to_owned(), value.to_owned()));
        for (kind, given) in [
            (Kind::Firejail, &["--env=LD_PRELOAD=/lib/shim.so"][..]),
            (
                Kind::Bubblewrap,
                &["--setenv", "LD_PRELOAD", "/lib/shim.so"],
            ),
        ] {
            let command = sandbox(kind).command(&Needs {
                harness: Path::new("/work/main"),
                read: &[],
                written: Vec::new(),
                events: None,
                env: &env,
            });
            let arguments = arguments(&command);
            assert!(
                arguments.windows(given.len()).any(|window| window == given),
                "{arguments:?}"
            );
            let set: Vec<_> = command.get_envs().collect();
            assert_eq!(set, [("BHF_MODE".as_ref(), Some("main".as_ref()))]);
        }
    }

    /// firejail hides `~/.cargo`, where bhf and its shim may be installed.
    #[test]
    fn firejail_shows_what_is_installed_with_cargo() {
        let Some(home) = std::env::var_os("HOME") else {
            return;
        };
        let cargo = Path::new(&home).join(".cargo");
        let of_cargo = |read: PathBuf| {
            let command = sandbox(Kind::Firejail).command(&Needs {
                harness: Path::new("/work/main"),
                read: &[read],
                written: Vec::new(),
                events: None,
                env: &[],
            });
            let mut arguments = arguments(&command);
            arguments.retain(|argument| argument.ends_with(".cargo"));
            arguments
        };
        let shown =
            ["--noblacklist", "--read-only"].map(|option| format!("{option}={}", cargo.display()));
        assert_eq!(of_cargo(cargo.join("bin/bhf")), shown);
        assert_eq!(of_cargo("/opt/bhf/bin/bhf".into()), Vec::<String>::new());
    }

    /// Bubblewrap shows the harness an empty `/tmp`: a project in it is there to
    /// be read, and written to only where the harness is to write.
    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_shows_what_the_harness_needs_of_an_emptied_directory() {
        let project = tempfile::tempdir_in("/tmp").unwrap();
        let at = |name: &str| project.path().join(name);
        for dir in ["harnesses/H-1", "work/fuzz_shm", "work/replay"] {
            fs::create_dir_all(at(dir)).unwrap();
        }
        fs::write(at("harnesses/H-1/main"), "").unwrap();
        let bound = |needs: &Needs<'_>| -> Vec<(String, PathBuf)> {
            let mut command = Command::new("bwrap");
            bind_what_it_needs(&mut command, needs);
            let arguments = arguments(&command);
            let binds = arguments.chunks(3).map(|bind| {
                assert_eq!(bind[1], bind[2]);
                (bind[0].clone(), PathBuf::from(&bind[1]))
            });
            binds.collect()
        };
        let own = |option: &str, path: PathBuf| (option.to_owned(), path);
        let harness = at("harnesses/H-1/main");
        let events = at("work/replay/events.jsonl");
        let mut needs = Needs {
            harness: &harness,
            read: &["/usr/lib".into(), at("gone")],
            written: vec![at("work/fuzz_shm"), "/tmp".into()],
            events: Some(&events),
            env: &[],
        };
        assert_eq!(
            bound(&needs),
            [
                own("--ro-bind", project.path().to_path_buf()),
                own("--bind", at("work/fuzz_shm")),
                own("--bind", at("work/replay")),
            ]
        );

        // A file in `/tmp` itself is bound alone, and made for that.
        let events = tempfile::Builder::new().tempfile_in("/tmp").unwrap();
        let events = events.into_temp_path().to_path_buf();
        needs.events = Some(&events);
        needs.written.clear();
        assert!(!events.exists());
        assert_eq!(bound(&needs)[1..], [own("--bind", events.clone())]);
        assert!(events.exists());
        fs::remove_file(&events).unwrap();

        // An input is only read, with what lies beside it.
        let others = tempfile::tempdir_in("/tmp").unwrap();
        let input = others.path().join("crash.bin");
        fs::write(&input, "").unwrap();
        let input = [input];
        needs.events = None;
        needs.read = &input;
        assert_eq!(
            bound(&needs),
            [
                own("--ro-bind", others.path().to_path_buf()),
                own("--ro-bind", project.path().to_path_buf()),
            ]
        );

        // So are the libraries that the user has the loader look for there.
        let path = [(
            "LD_LIBRARY_PATH".to_owned(),
            format!("/usr/lib:{}", others.path().join("lib").display()),
        )];
        fs::create_dir(others.path().join("lib")).unwrap();
        needs.read = &[];
        needs.env = &path;
        let libraries = own("--ro-bind", others.path().to_path_buf());
        assert!(bound(&needs).contains(&libraries), "{:?}", bound(&needs));
    }
}
