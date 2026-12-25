// SPDX-License-Identifier: Apache-2.0
//! The number of a closed descriptor is free as soon as the close is done,
//! and the next `open` of any thread gets it. In the log the close must come
//! before that open, or the first file seems to be still open and its number
//! given out twice, which bhf reports as a leak.

#![cfg(target_os = "linux")]

mod support;

use serde_json::Value;
use support::Probe;

/// Opens the file `argv[2]` and closes it as `argv[1]` says, when another
/// thread is about to open the file `argv[3]`.
const PROBE: &str = r#"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

extern void open_after_next_close(const char *path) __attribute__((weak));

/* Leave no descriptor below 65536 free. */
static int take_the_low_numbers(void) {
    struct rlimit many = {70000, 70000};
    int fd;
    if (setrlimit(RLIMIT_NOFILE, &many)) return 0;
    do fd = dup(0); while (fd >= 0 && fd < 65535);
    return fd == 65535;
}

int main(int argc, char **argv) {
    const char *how = argv[1];
    int fd, ends[2];
    if (!strcmp(how, "fclose")) {
        FILE *file = fopen(argv[2], "r");
        open_after_next_close(argv[3]);
        return fclose(file);
    }
    if (!strcmp(how, "high number") && !take_the_low_numbers()) return 77;
    fd = open(argv[2], O_RDONLY);
    if (strcmp(how, "others")) {
        open_after_next_close(argv[3]);
        return close(fd);
    }
    errno = ERANGE;
    if (close(fd) || errno != ERANGE) return 1;
    if (close(fd) != -1 || errno != EBADF) return 2;
    return pipe(ends) || close(ends[0]) || close(ends[1]);
}
"#;

/// The quickest other thread there can be: it opens its file when the number
/// is free and before the call that freed it has returned.
const QUICK_THREAD: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char *next;

void open_after_next_close(const char *path) { next = path; }

static void *open_and_close(void *path) {
    close(open(path, O_RDONLY));
    return NULL;
}

static void number_is_free(void) {
    const char *path = next;
    pthread_t thread;
    next = NULL;
    if (path && !pthread_create(&thread, NULL, open_and_close, (void *)path))
        pthread_join(thread, NULL);
}

int close(int fd) {
    int result = syscall(SYS_close, fd);
    number_is_free();
    return result;
}

int fclose(FILE *file) {
    int (*real)(FILE *) = (int (*)(FILE *))dlsym(RTLD_NEXT, "fclose");
    int result = real(file);
    number_is_free();
    return result;
}
"#;

struct Reuse {
    probe: Probe,
    preload: String,
}

impl Reuse {
    fn new() -> Option<Self> {
        let probe = Probe::compile(PROBE)?;
        let behind = probe.library_behind_the_shim(QUICK_THREAD, &["close", "fclose"]);
        let preload = format!("{}:{}", probe.shim().display(), behind.display());
        // Beside the log everything is bhf's own and leaves no event.
        std::fs::create_dir(probe.path("log")).unwrap();
        for name in ["first.conf", "second.conf"] {
            std::fs::write(probe.path(name), "x").unwrap();
        }
        Some(Self { probe, preload })
    }

    /// What the log says of opens and closes, in its order, with the one
    /// descriptor they all name. `None`, with a note on stderr, where a
    /// process may not have the descriptors `how` needs.
    fn log_of(&self, how: &str) -> Option<(Vec<String>, i64)> {
        let log = self.probe.path("log").join(format!("{how}.jsonl"));
        let mut command = self.probe.command(&log);
        command.env("LD_PRELOAD", &self.preload).arg(how);
        command.args(["first.conf", "second.conf"].map(|name| self.probe.path(name)));
        let status = command.status().unwrap();
        if status.code() == Some(77) {
            eprintln!("skipping {how}: too few descriptors for a process here");
            return None;
        }
        assert!(status.success(), "{how}: {status}");
        let text = std::fs::read_to_string(&log).unwrap();
        let events = text.lines().map(|line| serde_json::from_str(line).unwrap());
        let (steps, numbers): (Vec<_>, Vec<_>) = events.filter_map(step).unzip();
        assert!(
            numbers.iter().all(|number| *number == numbers[0]),
            "{how}: {steps:?} {numbers:?}"
        );
        Some((steps, numbers[0]))
    }
}

/// `first.conf` or `second.conf` for the open of one, `close` for a close,
/// and the descriptor.
fn step(event: Value) -> Option<(String, i64)> {
    let what = match event["e"].as_str()? {
        "close" => "close",
        _ => event["p"].as_str()?.rsplit('/').next()?,
    };
    let ours = ["close", "first.conf", "second.conf"].contains(&what);
    ours.then(|| (what.to_owned(), event["d"].as_i64().unwrap()))
}

#[test]
fn a_close_is_logged_before_its_number_is_given_out_again() {
    let Some(reuse) = Reuse::new() else { return };
    for how in ["close", "fclose", "high number"] {
        let Some((steps, number)) = reuse.log_of(how) else {
            continue;
        };
        assert_eq!(
            steps,
            ["first.conf", "close", "second.conf", "close"],
            "{how}"
        );
        assert_eq!(number > 65_535, how == "high number", "{how}: {number}");
    }
}

/// A close that fails closes nothing, and that of a pipe ends no open that is
/// in the log. The error of each stays what the target expects.
#[test]
fn only_the_close_of_a_logged_open_is_logged() {
    let Some(reuse) = Reuse::new() else { return };
    let (steps, _) = reuse.log_of("others").unwrap();
    assert_eq!(steps, ["first.conf", "close"]);
}
