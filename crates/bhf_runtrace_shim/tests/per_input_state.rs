// SPDX-License-Identifier: Apache-2.0
//! What a target finds at the start of each input of a persistent run. The
//! messages and the shared memory the shim serves have to be those a new
//! process would get, and a queue or segment the target kept from an earlier
//! input has to go on working.

#![cfg(target_os = "linux")]

mod support;
use support::Probe;

/// Prints what it finds, for one of the cases below.
const PROBE: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <unistd.h>
extern void bhf_shim_set_fuzz_input(const uint8_t *, size_t) __attribute__((weak));
extern void *msgQCreate(int, int, int) __attribute__((weak));
extern int msgQReceive(void *, char *, unsigned, int) __attribute__((weak));
extern void *xQueueCreate(unsigned long, unsigned long) __attribute__((weak));
extern int xQueueReceive(void *, void *, unsigned long) __attribute__((weak));
extern int CFE_SB_RcvMsg(void **, unsigned, int) __attribute__((weak));

#define MANY 1000

/* An input of 64 times `letter`, or an empty one. */
static void input(char letter) {
    uint8_t bytes[64];
    memset(bytes, letter, sizeof bytes);
    bhf_shim_set_fuzz_input(bytes, letter ? sizeof bytes : 0);
}

/* How many messages there are, and what the last one starts with. */
static void drain(mqd_t mq, void *msgq, void *xqueue) {
    char buffer[8192] = "", *message = buffer;
    int n = 0;
    while (n < MANY && mq_receive(mq, buffer, sizeof buffer, NULL) > 0) n++;
    printf("%d%c", n, *buffer);
    for (n = 0; n < MANY && msgQReceive(msgq, buffer, 64, 0) > 0;) n++;
    printf(" %d%c", n, *buffer);
    for (n = 0; n < MANY && xQueueReceive(xqueue, buffer, 0);) n++;
    printf(" %d%c", n, *buffer);
    for (n = 0; n < MANY && CFE_SB_RcvMsg((void **)&message, 1, 0) == 0;) n++;
    printf(" %d%c\n", n, *message);
}

static void messages(void) {
    mqd_t mq = mq_open("/bhf_probe", O_RDONLY);
    void *msgq = msgQCreate(4, 64, 0), *xqueue = xQueueCreate(4, 8);
    for (char letter = 'A'; letter <= 'C'; letter++) {
        input(letter);
        drain(mq, msgq, xqueue);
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
    };
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
        if (argc > 1 && !strcmp(argv[1], cases[i].name)) cases[i].run();
    return 0;
}
"#;

/// What the probe prints for `case`, and the log of its run.
fn run(case: &str) -> Option<(Vec<String>, String)> {
    let probe = Probe::compile(PROBE)?;
    let log = probe.path("runtrace.jsonl");
    let mut command = probe.command(&log);
    command.arg(case).env("BHF_RUNTRACE_MODE", "fuzz_driven");
    let output = command.output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{} after\n{text}", output.status);
    let printed = text.lines().map(str::to_owned).collect();
    Some((printed, std::fs::read_to_string(log).unwrap()))
}

fn printed(case: &str) -> Option<Vec<String>> {
    run(case).map(|(printed, _)| printed)
}

/// Each kind of queue has its messages for every input, not only for those
/// that come before a limit for the whole process. They are all the same, and
/// the log has the first one of each input.
#[test]
fn every_input_has_its_messages() {
    let Some((printed, log)) = run("messages") else {
        return;
    };
    let expected = [
        "256A 256A 256A 256A",
        "256B 256B 256B 256B",
        "256C 256C 256C 256C",
    ];
    assert_eq!(printed, expected);
    for receive in [
        "mq_receive",
        "msgQReceive",
        "xQueueReceive",
        "CFE_SB_RcvMsg",
    ] {
        assert_eq!(log.matches(receive).count(), 3, "{receive}");
    }
}

/// A target that creates a queue for each input gets data from every one of
/// them, of the size that queue has, and from one it created at the start.
#[test]
fn a_queue_delivers_however_many_were_created() {
    let Some(printed) = printed("queues") else {
        return;
    };
    assert_eq!(printed, ["new 1000, kept 1000, distinct 1000"]);
}

/// `IPC_RMID` frees the key at once and the memory with the last detach.
#[test]
fn a_removed_segment_stays_until_its_last_detach() {
    let Some(printed) = printed("removal") else {
        return;
    };
    let expected = [
        "attached 2",
        "another by that key: 1",
        "detach 0, mapped 1",
        "detach 0, mapped 0",
        "attach 0",
        "detach -1, mapped 0",
    ];
    assert_eq!(printed, expected);
}

#[test]
fn a_new_segment_does_not_get_the_id_of_another() {
    let Some(printed) = printed("ids") else {
        return;
    };
    assert_eq!(printed, ["new id 1", "kept"]);
}

/// A segment shows the current input: one the target attached once, where the
/// target has not written, and one it asks for with each input as a whole.
/// The third input is empty.
#[test]
fn a_segment_shows_the_current_input() {
    let Some(printed) = printed("contents") else {
        return;
    };
    let expected = [
        "kept A0 own header A asked AA",
        "kept B0 own header B asked BB",
        "kept 00 own header 0 asked 00",
        "kept C0 own header C asked CC",
    ];
    assert_eq!(printed, expected);
}

/// The size an earlier input asked for does not bind the next one.
#[test]
fn a_segment_grows_from_one_input_to_the_next() {
    let Some(printed) = printed("growth") else {
        return;
    };
    let expected = ["larger for the same input: 0", "larger for the next one: 1"];
    assert_eq!(printed, expected);
}

/// A target that leaves its segments behind does not leave them to the host.
#[test]
fn there_is_an_end_to_the_segments_of_a_process() {
    let Some(printed) = printed("crowd") else {
        return;
    };
    let expected = [
        "256 segments, then No space left on device",
        "room again: 1",
    ];
    assert_eq!(printed, expected);
}
