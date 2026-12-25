// SPDX-License-Identifier: Apache-2.0
//! A target that forks while another of its threads uses the shim for the
//! first time. The child does not have that thread, and must not wait for it.

#![cfg(target_os = "linux")]

mod support;
use support::Probe;

/// Uses one hook for the first time in a second thread. When the shim asks for
/// a setting, or for memory of some size, the program itself answers, and takes
/// its time to answer that thread. Each time, and when the thread is done, a
/// child is forked that uses the same hook.
const PROBE: &str = r#"
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
extern uint64_t bhf_shim_fuzz_stub_value(const char *) __attribute__((weak));
extern int CFE_SB_RcvMsg(void **, unsigned, int) __attribute__((weak));

static pthread_t main_thread;
static volatile int started, questions, done;

static void take_time(void) {
    if (!started || pthread_equal(pthread_self(), main_thread)) return;
    questions++;
    usleep(300000);
}

/* Memory that is never used twice. */
static _Alignas(16) char room[1 << 20];
void *malloc(size_t size) {
    static size_t used;
    if (size >= 4096) take_time();
    size_t at = __atomic_fetch_add(&used, (size + 15) & ~(size_t)15, __ATOMIC_RELAXED);
    return at + size <= sizeof room ? room + at : 0;
}
void free(void *unused) {}
void *calloc(size_t count, size_t size) { return malloc(count * size); }
void *realloc(void *old, size_t size) {
    char *from = old, *to = malloc(size);
    for (size_t i = 0; from && to && i < size && from + i < to; i++) to[i] = from[i];
    return to;
}

char *getenv(const char *name) {
    static const char own[] = "BHF_";
    int i = 0;
    while (i < 4 && name[i] == own[i]) i++;
    if (i == 4) take_time();
    for (char **entry = environ; *entry; entry++) {
        for (i = 0; name[i] && (*entry)[i] == name[i]; i++) {}
        if (!name[i] && (*entry)[i] == '=') return *entry + i + 1;
    }
    return 0;
}

static void use(const char *hook) {
    void *message;
    if (hook[0] == 'o') close(open("/bhf-probe/settings.conf", O_RDONLY));
    if (hook[0] == 'v') bhf_shim_fuzz_stub_value("sensor");
    if (hook[0] == 'm') CFE_SB_RcvMsg(&message, 1, 0);
}

static void *use_first(void *hook) {
    use(hook);
    done = 1;
    return 0;
}

static int child_ends(const char *hook) {
    int status;
    pid_t child = fork();
    if (child == 0) {
        alarm(5);
        use(hook);
        _exit(0);
    }
    return waitpid(child, &status, 0) == child && status == 0;
}

int main(int argc, char **argv) {
    pthread_t thread;
    if (argc != 2) return 2;
    main_thread = pthread_self();
    started = 1;
    pthread_create(&thread, 0, use_first, argv[1]);
    for (int seen = 0; !done; usleep(1000)) {
        if (seen == questions) continue;
        seen = questions;
        if (!child_ends(argv[1])) return 1;
    }
    pthread_join(thread, 0);
    return !child_ends(argv[1]);
}
"#;

#[test]
fn a_child_does_not_wait_for_what_a_thread_was_making() {
    let Some(probe) = Probe::compile(PROBE) else {
        return;
    };
    let log = probe.path("runtrace.jsonl");
    for mode in ["fuzz_driven", "rng"] {
        for hook in ["open", "value", "message"] {
            let mut command = probe.command(&log);
            command.arg(hook).env("BHF_RUNTRACE_MODE", mode);
            let status = command.status().unwrap();
            assert!(status.success(), "{hook} in {mode} mode: {status}");
            // Opening the log asks for some of the settings.
            let status = command.env_remove("BHF_RUNTRACE_LOG").status().unwrap();
            assert!(status.success(), "{hook} in {mode} mode, no log: {status}");
        }
    }
}
