// SPDX-License-Identifier: Apache-2.0
//! What a target finds at the start of each input of a persistent run. What
//! the shim serves and logs has to be what a new process would get, however
//! the input reaches the shim, and a queue or segment the target kept from an
//! earlier input has to go on working.

#![cfg(target_os = "linux")]

mod support;
use support::Probe;

/// Prints what it finds, for one of the cases below.
const PROBE: &str = r#"
#pragma GCC diagnostic ignored "-Wunused-result"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <netinet/in.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/random.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <threads.h>
#include <time.h>
#include <unistd.h>
extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));
extern void *msgQCreate(int, int, int) __attribute__((weak));
extern int msgQReceive(void *, char *, unsigned, int) __attribute__((weak));
extern void *xQueueCreate(unsigned long, unsigned long) __attribute__((weak));
extern int xQueueReceive(void *, void *, unsigned long) __attribute__((weak));
extern int CFE_SB_RcvMsg(void **, unsigned, int) __attribute__((weak));
extern void bhf_sched_yield(void) __attribute__((weak));

#define MANY 1000

/* The shim's file for the inputs of an interpreter, where the probe uses it. */
static int shim_file = -1;

/* A thread that is the first to call a hook after each input. */
static sem_t published, looked;
static thrd_t onlooker;

static int look(void *unused) {
    for (;;) {
        sem_wait(&published);
        getenv("ONLOOKER");
        sem_post(&looked);
    }
}

static void publish(const void *bytes, uint64_t size) {
    static uint64_t number;
    off_t place = (1 + ++number % 2) << 24;
    if (shim_file < 0) {
        bhf_shim_set_fuzz_input(bytes, size);
        return;
    }
    pwrite(shim_file, &size, 8, place);
    pwrite(shim_file, bytes, size, place + 8);
    pwrite(shim_file, &number, 8, 0);
    if (onlooker) {
        sem_post(&published);
        sem_wait(&looked);
    }
}

/* An input of 64 times `letter`, or an empty one. */
static void input(char letter) {
    char bytes[64];
    memset(bytes, letter, sizeof bytes);
    publish(bytes, letter ? sizeof bytes : 0);
}

/* What two clocks say first; they go on until the input ends. */
static void clocks(void) {
    for (int i = 0; i < 3; i++) {
        struct timespec now;
        input('A' + i);
        long wall = time(NULL);
        clock_gettime(CLOCK_MONOTONIC, &now);
        printf("%ld %ld.%09ld\n", wall, (long)now.tv_sec, now.tv_nsec);
        for (int reads = 0; reads < 5000; reads++) time(NULL);
    }
}

/* Two numbers the shim chooses, and one after the target's own seed. */
static void numbers(void) {
    for (const char *letter = "ABA"; *letter; letter++) {
        unsigned drawn = 0;
        input(*letter);
        getrandom(&drawn, sizeof drawn, 0);
        printf("%08x %08x ", drawn, rand());
        input(*letter);
        srand(7);
        printf("%08x\n", rand());
    }
}

/* A server that takes one connection for each input. For the last one that is
   the first thing it does. */
static void connections(void) {
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(80)};
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    bind(listener, (struct sockaddr *)&address, sizeof address);
    listen(listener, 1);
    for (char letter = 'A'; letter <= 'C'; letter++) {
        char received[100] = "";
        input(letter);
        if (letter != 'C') getenv("SETTING");
        int connection = accept(listener, NULL, NULL);
        ssize_t size = recv(connection, received, sizeof received, MSG_WAITALL);
        printf("%zd%c\n", size, *received);
        close(connection);
    }
}

static void *steps(void *name) {
    for (int i = 0; i < 4; i++) {
        putchar(*(char *)name);
        bhf_sched_yield();
    }
    return NULL;
}

/* The order two threads take turns in, for two inputs by turns. */
static void schedules(void) {
    const char *inputs[] = {"0010110100011101", "1101001011100010"};
    for (int i = 0; i < 20; i++) {
        pthread_t one, other;
        publish(inputs[i % 2], 16);
        pthread_create(&one, NULL, steps, "1");
        pthread_create(&other, NULL, steps, "2");
        pthread_join(one, NULL);
        pthread_join(other, NULL);
        putchar('\n');
    }
}

static void *count(void *runs) {
    __atomic_add_fetch((int *)runs, 1, __ATOMIC_SEQ_CST);
    return NULL;
}

/* How often each thread runs of those that nobody waits for: one for each
   input, and the last input has none. */
static void leftovers(void) {
    static int runs[8];
    pthread_t thread;
    for (int i = 0; i < 8; i++) {
        input('A' + i);
        pthread_create(&thread, NULL, count, &runs[i]);
        pthread_detach(thread);
    }
    input('I');
    bhf_sched_yield();
    sleep(1);
    for (int i = 0; i < 8; i++) printf("%d ", __atomic_load_n(&runs[i], __ATOMIC_SEQ_CST));
    putchar('\n');
}

/* For the first and the last input, reads a setting before it opens a path. */
static void settings(void) {
    const char *paths[] = {"/bhf-probe/one", "/bhf-probe/one", "/bhf-probe/two"};
    for (int i = 0; i < 3; i++) {
        publish(paths[i], strlen(paths[i]));
        if (i != 1) getenv("SETTING");
        open(paths[i], O_RDONLY);
    }
}

/* Takes a message from the queue of a kind; what it starts with, or -1. */
static int receive(int kind) {
    static mqd_t mq = -1;
    static void *msgq, *xqueue;
    char buffer[8192] = "", *message = buffer;
    int received = 0;
    if (mq == -1) mq = mq_open("/bhf_probe", O_RDONLY);
    if (!msgq) msgq = msgQCreate(4, 64, 0);
    if (!xqueue) xqueue = xQueueCreate(4, 8);
    if (kind == 0) received = mq_receive(mq, buffer, sizeof buffer, NULL) > 0;
    if (kind == 1) received = msgQReceive(msgq, buffer, 64, 0) > 0;
    if (kind == 2) received = xQueueReceive(xqueue, buffer, 0);
    if (kind == 3) received = CFE_SB_RcvMsg((void **)&message, 1, 0) == 0;
    return received ? *message : -1;
}

/* How many messages of each kind there are, and what the last one starts with.
   Each input takes another kind first. */
static void messages(void) {
    for (int i = 0; i < 4; i++) {
        int count[4] = {0}, last[4] = {0};
        input('A' + i);
        for (int j = i; j < i + 4; j++)
            for (int got; count[j % 4] < MANY && (got = receive(j % 4)) != -1; count[j % 4]++)
                last[j % 4] = got;
        for (int kind = 0; kind < 4; kind++) printf("%d%c ", count[kind], last[kind]);
        putchar('\n');
    }
}

/* What is in a file and in a device that are opened anew for each input. */
static void files(void) {
    for (char letter = 'A'; letter <= 'C'; letter++) {
        char config = 0, device = 0;
        input(letter);
        int fd = open("/dev/mem", O_RDONLY);
        read(fd, &device, 1);
        close(fd);
        fd = open("/etc/bhf-probe.conf", O_RDONLY);
        read(fd, &config, 1);
        close(fd);
        printf("%c%c\n", device, config);
    }
}

/* Whether `queue` has a message of `size` bytes, and not one more. */
static int delivers(void *queue, size_t size) {
    char buffer[64];
    memset(buffer, '.', sizeof buffer);
    if (!xQueueReceive(queue, buffer, 0)) return 0;
    for (size_t i = 0; i < sizeof buffer; i++)
        if (buffer[i] != (i < size ? 'Q' : '.')) return 0;
    return 1;
}

static void queues(void) {
    void *kept = xQueueCreate(4, 16);
    int from_kept = 0, from_new = 0, distinct = 0;
    for (int i = 0; i < MANY; i++) {
        input('Q');
        void *one = xQueueCreate(4, 8), *other = xQueueCreate(4, 8);
        from_new += delivers(one, 8) && delivers(other, 8);
        from_kept += delivers(kept, 16);
        distinct += one != other;
    }
    printf("new %d, kept %d, distinct %d\n", from_new, from_kept, distinct);
}

static int mapped(const char *memory) {
    int ends[2];
    if (pipe(ends)) return -1;
    int written = write(ends[1], memory, 1) == 1;
    close(ends[0]);
    close(ends[1]);
    return written;
}

static int attached(int id) {
    struct shmid_ds about;
    return shmctl(id, IPC_STAT, &about) ? -1 : (int)about.shm_nattch;
}

static void detach(const char *memory) {
    int result = shmdt(memory);
    printf("detach %d, mapped %d\n", result, mapped(memory));
}

static void removal(void) {
    int id = shmget(7, 4096, IPC_CREAT | 0600);
    char *one = shmat(id, NULL, 0), *other = shmat(id, NULL, 0);
    printf("attached %d\n", attached(id));
    shmctl(id, IPC_RMID, NULL);
    one[4095] = 'x';
    printf("another by that key: %d\n", shmget(7, 4096, IPC_CREAT | 0600) != id);
    detach(one);
    detach(other);
    printf("attach %d\n", shmat(id, NULL, 0) != (void *)-1);
    detach(other);
}

static void ids(void) {
    int first = shmget(IPC_PRIVATE, 4096, 0600);
    int second = shmget(IPC_PRIVATE, 4096, 0600);
    char *kept = shmat(second, NULL, 0);
    strcpy(kept, "kept");
    shmctl(first, IPC_RMID, NULL);
    int third = shmget(IPC_PRIVATE, 1 << 20, 0600);
    printf("new id %d\n", third != first && third != second);
    memset(shmat(third, NULL, 0), 'x', 1 << 20);
    printf("%s\n", kept);
}

static char shown(char byte) { return byte ? byte : '0'; }

/* `kept` and `own` are attached once; `asked` is asked for with each input. */
static void contents(void) {
    char *kept = shmat(shmget(1, 1 << 20, IPC_CREAT | 0600), NULL, 0);
    char *own = shmat(shmget(2, 8192, IPC_CREAT | 0600), NULL, 0);
    strcpy(own, "header");
    const char letters[] = {'A', 'B', 0, 'C'};
    for (size_t i = 0; i < sizeof letters; i++) {
        input(letters[i]);
        char *asked = shmat(shmget(3, 8192, IPC_CREAT | 0600), NULL, 0);
        printf("kept %c%c own %s %c asked %c%c\n", shown(kept[0]), shown(kept[1 << 19]), own,
               shown(own[4096]), shown(asked[0]), shown(asked[4096]));
        asked[0] = asked[4096] = 'w';
        shmdt(asked);
    }
}

static void growth(void) {
    char *memory;
    input('A');
    int small = shmget(4, 100, IPC_CREAT | 0600);
    printf("larger for the same input: %d\n", shmget(4, 1 << 20, IPC_CREAT | 0600) != -1);
    input('B');
    int large = shmget(4, 1 << 20, IPC_CREAT | 0600);
    memory = shmat(large, NULL, 0);
    memset(memory, 'x', 1 << 20);
    printf("larger for the next one: %d\n", small != -1 && memory[(1 << 20) - 1] == 'x');
}

static void crowd(void) {
    static int id[MANY];
    int n = 0;
    while (n < MANY && (id[n] = shmget(IPC_PRIVATE, 4096, 0600)) != -1) n++;
    printf("%d segments, then %s\n", n, n < MANY ? strerror(errno) : "more");
    for (int i = 0; i < n; i++) shmctl(id[i], IPC_RMID, NULL);
    printf("room again: %d\n", shmget(IPC_PRIVATE, 4096, 0600) != -1);
}

int main(int argc, char **argv) {
    const struct { const char *name; void (*run)(void); } cases[] = {
        {"messages", messages}, {"queues", queues},     {"removal", removal}, {"ids", ids},
        {"contents", contents}, {"growth", growth},     {"crowd", crowd},
        {"clocks", clocks},     {"numbers", numbers},   {"schedules", schedules},
        {"leftovers", leftovers},
        {"settings", settings}, {"files", files},       {"connections", connections},
    };
    if (argc != 3) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (strcmp(argv[2], "call")) shim_file = atoi(getenv("BHF_SHIM_INPUT_FD"));
    if (!strcmp(argv[2], "onlooker")) thrd_create(&onlooker, look, NULL);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
        if (!strcmp(argv[1], cases[i].name)) cases[i].run();
    fflush(stdout);
    _exit(0);
}
"#;

/// How the probe's inputs get to the shim: by the call a generated harness
/// makes; through the shim's file, as from an interpreter's driver; and in this
/// way again, while another thread of the target is always the first to call
/// a hook after an input.
const WAYS: [&str; 3] = ["call", "file", "onlooker"];

struct Run {
    way: &'static str,
    /// The lines the probe printed.
    printed: Vec<String>,
    log: String,
}

/// Run `case` of the probe in each of the ways, with a log that begins with
/// `before`. None, with a note, where the probe cannot be built.
fn runs_onto(before: &str, case: &str) -> Vec<Run> {
    let Some(probe) = Probe::compile(PROBE) else {
        return Vec::new();
    };
    let run = |way| {
        let log = probe.path(&format!("{way}.jsonl"));
        std::fs::write(&log, before).unwrap();
        let mut command = probe.command(&log);
        command.args([case, way]);
        command.env("BHF_SHIM_INPUT_FILE", probe.path("input.bin"));
        command.env("BHF_RUNTRACE_MODE", "fuzz_driven");
        for mode in ["FAKE_CLOCK", "FAKE_DETERMINISM", "DESOCKET", "SCHED"] {
            command.env(format!("BHF_{mode}"), "1");
        }
        let output = command.output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        let status = output.status;
        assert!(status.success(), "{way}: {status} after\n{text}");
        let log = std::fs::read_to_string(log).unwrap();
        Run {
            way,
            printed: text.lines().map(str::to_owned).collect(),
            log: log[before.len()..].to_owned(),
        }
    };
    WAYS.map(run).into()
}

fn runs(case: &str) -> Vec<Run> {
    runs_onto("", case)
}

#[track_caller]
fn assert_prints(case: &str, expected: &[&str]) {
    for run in runs(case) {
        assert_eq!(run.printed, expected, "{}", run.way);
    }
}

#[test]
fn every_input_sees_the_same_times() {
    let first = "1767225600 1000.001000000";
    assert_prints("clocks", &[first; 3]);
}

/// The random stream follows from the input, unless the target seeds it.
#[test]
fn an_input_draws_the_same_numbers_again() {
    for Run { way, printed, .. } in runs("numbers") {
        let numbers: Vec<Vec<&str>> = printed.iter().map(|l| l.split(' ').collect()).collect();
        assert_eq!(numbers[0], numbers[2], "{way}");
        assert_ne!(numbers[0][..2], numbers[1][..2], "{way}");
        assert_eq!(numbers[0][2], numbers[1][2], "{way}");
    }
}

#[test]
fn every_input_is_a_connection() {
    assert_prints("connections", &["64A", "64B", "64C"]);
}

#[test]
fn a_faked_file_holds_the_current_input() {
    assert_prints("files", &["AA", "BB", "CC"]);
}

/// Also after more threads than the scheduler can have at a time.
#[test]
fn an_input_runs_its_threads_in_the_same_order_again() {
    for Run { way, printed, .. } in runs("schedules") {
        assert_eq!(printed.len(), 20, "{way}");
        assert_ne!(printed[0], printed[1], "{way}");
        for (i, order) in printed.iter().enumerate() {
            assert_eq!(*order, printed[i % 2], "{way}, input {i}");
        }
    }
}

/// A thread that has not had its turn when the input after its own begins gets
/// no other one, and does not wait for one either.
#[test]
fn a_thread_that_outlives_its_input_runs_once() {
    assert_prints("leftovers", &["1 1 1 1 1 1 1 1 "]);
}

/// In a log that takes only executions with something new, one of those is
/// there from its start: what the target does before it reaches a sink too.
#[test]
fn an_execution_is_logged_from_its_first_event() {
    let long = "{\"e\":\"filler\"}\n".repeat(700_000);
    for Run { way, log, .. } in runs_onto(&long, "settings") {
        let mut seen: Vec<&str> = log
            .lines()
            .flat_map(|line| line.split('"'))
            .filter(|text| *text == "SETTING" || text.starts_with("/bhf-probe/"))
            .collect();
        // Each path is opened, not found, and then opened as a fake one.
        seen.dedup();
        let expected = ["SETTING", "/bhf-probe/one", "SETTING", "/bhf-probe/two"];
        assert_eq!(seen, expected, "{way}");
    }
}

/// Each kind of queue has its messages for every input, not only for those
/// that come before a limit for the whole process. They are all the same, and
/// the log has the first one of each input.
#[test]
fn every_input_has_its_messages() {
    let expected = [
        "256A 256A 256A 256A ",
        "256B 256B 256B 256B ",
        "256C 256C 256C 256C ",
        "256D 256D 256D 256D ",
    ];
    for Run { way, printed, log } in runs("messages") {
        assert_eq!(printed, expected, "{way}");
        for receive in [
            "mq_receive",
            "msgQReceive",
            "xQueueReceive",
            "CFE_SB_RcvMsg",
        ] {
            assert_eq!(log.matches(receive).count(), 4, "{way}: {receive}");
        }
    }
}

/// A target that creates a queue for each input gets data from every one of
/// them, of the size that queue has, and from one it created at the start.
#[test]
fn a_queue_delivers_however_many_were_created() {
    assert_prints("queues", &["new 1000, kept 1000, distinct 1000"]);
}

/// `IPC_RMID` frees the key at once and the memory with the last detach.
#[test]
fn a_removed_segment_stays_until_its_last_detach() {
    let expected = [
        "attached 2",
        "another by that key: 1",
        "detach 0, mapped 1",
        "detach 0, mapped 0",
        "attach 0",
        "detach -1, mapped 0",
    ];
    assert_prints("removal", &expected);
}

#[test]
fn a_new_segment_does_not_get_the_id_of_another() {
    assert_prints("ids", &["new id 1", "kept"]);
}

/// A segment shows the current input: one the target attached once, where the
/// target has not written, and one it asks for with each input as a whole.
/// The third input is empty.
#[test]
fn a_segment_shows_the_current_input() {
    let expected = [
        "kept A0 own header A asked AA",
        "kept B0 own header B asked BB",
        "kept 00 own header 0 asked 00",
        "kept C0 own header C asked CC",
    ];
    assert_prints("contents", &expected);
}

/// The size an earlier input asked for does not bind the next one.
#[test]
fn a_segment_grows_from_one_input_to_the_next() {
    let expected = ["larger for the same input: 0", "larger for the next one: 1"];
    assert_prints("growth", &expected);
}

/// A target that leaves its segments behind does not leave them to the host.
#[test]
fn there_is_an_end_to_the_segments_of_a_process() {
    let expected = [
        "256 segments, then No space left on device",
        "room again: 1",
    ];
    assert_prints("crowd", &expected);
}
