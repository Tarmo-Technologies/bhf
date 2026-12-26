/* SPDX-License-Identifier: Apache-2.0 */
/*
 * bhf native fork-server driver + edge-coverage / cmplog / value-profile
 * runtime, factored so a NON-C harness (a Rust staticlib exporting
 * `bhf_run_one`) can link the SAME persistent driver the C harness uses.
 *
 * This is a self-contained copy of the language-agnostic driver+runtime from
 * `harness_gen/src/templates/direct_harness.c.tera` (the default, non-AFL block):
 * it provides `main` (the persistent framed fork-server loop the builtin engine
 * drives via BHF_FRAMED, a fork of an unused process per input via
 * BHF_ZYGOTE, plus an argv[1]-file per-spawn isolation path), the
 * SanitizerCoverage edge bitmap (BHF_COV_SHM; inline 8-bit counters,
 * trace-pc-guard or trace-pc), AFL-style hit-count buckets (BHF_COV_CNT_SHM),
 * the laf-intel comparison-progress map (BHF_CMP_PROGRESS_SHM), the
 * RedQueen/cmplog operand ring (BHF_CMP_SHM), and the value-profile
 * dictionary log (BHF_VP_SHM). It declares — but does NOT define —
 * `bhf_run_one`, which the linked Rust staticlib provides.
 *
 * The marker string `BHF_FRAMED` below is what the engine greps for in the
 * sibling source to decide a harness speaks the persistent fork-server protocol;
 * `rust_generate` copies this file to `main.c` beside the binary so the engine
 * drives the Rust harness exactly like a C driver harness (fork-server, coverage,
 * cmplog, value-profile — all the native machinery, no third-party fuzzer).
 *
 * Keep the SHM layouts (sizes, per-edge/site/record bytes) in lock-step with
 * the readers in crates/cli/src/fuzz.rs, which also read what the older copy
 * of this runtime in direct_harness.c.tera and direct_harness.cpp.tera writes.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/* The Windows headers call getenv, fopen and more like them unsafe, with a
 * warning of ten lines at every use: they would be most of what a build says. */
#if defined(_WIN32) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif
/* They have functions in them too, fprintf for one, which are compiled with this
 * file and are no more the target's than the driver's own (see BHF_NOCOV). */
#if defined(_WIN32) && defined(__clang__)
#pragma clang attribute push(__attribute__((no_sanitize("coverage"))), apply_to = function)
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
/* Windows (mingw-w64) has no <unistd.h>/<sys/mman.h>. The shared coverage/cmplog
 * maps use Win32 file mapping; the framed-protocol pipe I/O uses the _-prefixed
 * CRT calls + _setmode for binary mode; windows.h supplies the unhandled
 * exception filter used by unsanitized builds (no ASan on mingw). */
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <signal.h>
#if defined(__clang__)
#pragma clang attribute pop
#endif
#define BHF_DEVNULL "NUL"
#define bhf_read _read
#define bhf_write _write
#define bhf_dup2 _dup2
#define bhf_close _close
#define bhf_open _open
#else
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <link.h>
#endif
#define BHF_DEVNULL "/dev/null"
#define bhf_read read
#define bhf_write write
#define bhf_dup2 dup2
#define bhf_close close
#define bhf_open open
#endif

/* MSVC (`cl.exe`, the MSVC harness lane): no GNU attributes or builtins.
 * `_ReturnAddress` is the intrinsic for `__builtin_return_address(0)`, the
 * slot `_AddressOfReturnAddress` names is a stack address of the current frame
 * as `__builtin_frame_address(0)` is, and a callback MSVC's `libsancov.lib`
 * looks up at start-up must be exported from the executable for it to be
 * found. */
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#pragma intrinsic(_ReturnAddress)
#pragma intrinsic(_AddressOfReturnAddress)
#define BHF_MSVC 1
#define BHF_RA _ReturnAddress()
#define BHF_FA _AddressOfReturnAddress()
#define BHF_MEMCPY memcpy
#define BHF_EXPORT __declspec(dllexport)
#define BHF_RARE(condition) (condition)
#define BHF_COLD __declspec(noinline)
#define BHF_NOINLINE __declspec(noinline)
#else
#define BHF_RA __builtin_return_address(0)
#define BHF_FA __builtin_frame_address(0)
#define BHF_MEMCPY __builtin_memcpy
#define BHF_EXPORT
#define BHF_RARE(condition) __builtin_expect(!!(condition), 0)
#define BHF_COLD __attribute__((noinline, cold))
#define BHF_NOINLINE __attribute__((noinline))
#endif

/* The Rust staticlib defines this; the driver only calls it. */
extern int bhf_run_one(const uint8_t *Data, size_t Size);
#if defined(BHF_MSVC)
/* MSVC has no weak symbols: an alternate name supplies the no-op default
 * when the harness does not define LLVMFuzzerInitialize. */
int bhf_no_fuzzer_initialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    return 0;
}
#if defined(_M_IX86)
#pragma comment(linker, "/alternatename:_LLVMFuzzerInitialize=_bhf_no_fuzzer_initialize")
#else
#pragma comment(linker, "/alternatename:LLVMFuzzerInitialize=bhf_no_fuzzer_initialize")
#endif
extern int LLVMFuzzerInitialize(int *argc, char ***argv);
#define BHF_FUZZER_INITIALIZE(argc, argv) LLVMFuzzerInitialize((argc), (argv))
#elif defined(__APPLE__)
/* Mach-O links a weak reference only to a definition that exists (a symbol no
 * image defines is an undefined-symbol error), so a weak no-op definition
 * stands in, and a harness's own LLVMFuzzerInitialize replaces it. */
__attribute__((weak)) int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    return 0;
}
#define BHF_FUZZER_INITIALIZE(argc, argv) LLVMFuzzerInitialize((argc), (argv))
#else
extern int LLVMFuzzerInitialize(int *argc, char ***argv) __attribute__((weak));
#define BHF_FUZZER_INITIALIZE(argc, argv) \
    do { if (LLVMFuzzerInitialize) LLVMFuzzerInitialize((argc), (argv)); } while (0)
#endif

/* Republish the fuzz input to the runtrace shim so fuzz-driven mode can route
 * the current iteration's bytes into fake fds / sockets / dlopen stubs. The
 * shim is Linux-only. COFF gives separate __attribute__((weak)) references
 * different fallback symbols in each translation unit, and link.exe rejects
 * those defaults with LNK1227 when this driver is linked to a generated
 * harness, so Windows must not emit the weak reference at all. Nor macOS:
 * Mach-O fails the link of a weak reference to a symbol no image defines,
 * and no shim is built there. */
#if defined(_WIN32) || defined(__APPLE__)
#define BHF_PUBLISH_INPUT(data, size) ((void)0)
#else
extern void bhf_shim_set_fuzz_input(const uint8_t *data, size_t size) __attribute__((weak));
#define BHF_PUBLISH_INPUT(data, size) do { \
    if (bhf_shim_set_fuzz_input) bhf_shim_set_fuzz_input((data), (size)); \
} while (0)
#endif

/* The coverage/cmplog runtime functions must NOT be instrumented themselves: a
 * compare inside a trace-cmp callback would re-enter it and recurse forever, and
 * self-edges would pollute the bitmap. GCC (incl. mingw) spells the opt-out
 * `no_sanitize_coverage`; clang spells it `no_sanitize("coverage")`. */
#if defined(__has_attribute)
#if defined(__clang__) && __has_attribute(no_sanitize)
#if defined(_WIN32)
/* On Windows AddressSanitizer's interceptors call the comparison hooks
 * below before the program starts, while its shadow memory is still being
 * set up, so an instrumented hook faulted there and the process died before
 * main (a clean input exited with an access violation). They are not
 * address-checked: they read only the bytes the compare read. */
#define BHF_NOCOV __attribute__((no_sanitize("coverage", "address")))
#else
#define BHF_NOCOV __attribute__((no_sanitize("coverage")))
#endif
#elif __has_attribute(no_sanitize_coverage)
#define BHF_NOCOV __attribute__((no_sanitize_coverage))
#elif __has_attribute(no_sanitize)
#define BHF_NOCOV __attribute__((no_sanitize("coverage")))
#endif
#endif
#ifndef BHF_NOCOV
#define BHF_NOCOV
#endif

/* AddressSanitizer calls `__asan_on_error` at the start of every report. The
 * report's symbolizer opens objects and debug files by name, and the runtrace
 * shim, in a faking pass, would hand it a fake file for each one it misses
 * (GCC's libasan then aborts with a nested error and the finding loses its
 * stack), so tell the shim, when it is loaded, to stop faking. Linux only,
 * like the shim, and for the reason BHF_PUBLISH_INPUT gives.
 *
 * The definition is strong on purpose: the sanitizer runtime's own (empty,
 * weak) one is linked ahead of every object when the runtime is static (clang,
 * gcc -static-libasan), and the first of two weak definitions wins, so a weak
 * one here would never run. A target that defines `__asan_on_error` itself
 * builds the driver with -DBHF_NO_ASAN_ON_ERROR (toolchain.cflags reach the
 * driver's -D words); its own hook then runs and the shim keeps its other
 * report-time protections (the symbolizer's paths are never faked). */
#if !defined(_WIN32) && !defined(__APPLE__) && !defined(BHF_NO_ASAN_ON_ERROR)
extern void bhf_shim_sanitizer_reporting(void) __attribute__((weak));
BHF_NOCOV void __asan_on_error(void) {
    if (bhf_shim_sanitizer_reporting) bhf_shim_sanitizer_reporting();
}
#endif

/* For the functions that read a module's counters, or the program's code, as one
 * array: a build that compiles this file with the target's own flags must not
 * check them. */
#if defined(__clang__)
#if __has_feature(hwaddress_sanitizer)
#define BHF_UNCHECKED __attribute__((no_sanitize("coverage", "hwaddress")))
#else
#define BHF_UNCHECKED \
    __attribute__((no_sanitize("coverage", "address", "undefined", "memory", "thread")))
#endif
#elif defined(__GNUC__)
#define BHF_UNCHECKED BHF_NOCOV __attribute__((no_sanitize_address))
#else
#define BHF_UNCHECKED BHF_NOCOV
#endif

/* Have MemorySanitizer know what this file stored in a local before a function of
 * the C library reads it. This file is compiled without the target's sanitizer
 * flags, so its stores tell the runtime nothing: it goes by what the frames that
 * were there before, the target's or its libraries', left, and would report the
 * driver in place of the target. */
#if defined(__linux__) && !defined(_WIN32)
extern void __msan_unpoison(const volatile void *at, size_t size) __attribute__((weak));
BHF_NOCOV static void bhf_stored(const volatile void *at, size_t size) {
    if (__msan_unpoison) __msan_unpoison(at, size);
}
#else
#define bhf_stored(at, size) ((void)0)
#endif

/* The engine's pipes: those of a process that it sends inputs to (BHF_FRAMED), and of
 * the zygote (BHF_ZYGOTE=1), which gets no input file. They are taken before the
 * target's own code runs, its constructors and its start-up: what these print would
 * be an answer. A start-up that closes every descriptor it does not know closes them,
 * and the process ends. The engine then starts one with BHF_PIPES_LATE, which takes
 * them after the start-up. */
static int bhf_requests = -1, bhf_answers = -1;

/* Whether to make a shared file that is not there. As a rule: a harness run by
 * hand has nobody else to, and a sweep names files it has not made. But not when
 * the engine, which has the other end of the pipe, was killed while a sandbox was
 * still starting this process: a later run may have cleaned up behind it, and
 * what is made here would be left lying around. */
BHF_NOCOV static int bhf_makes_files(void) {
#ifdef _WIN32
    HANDLE in = bhf_requests < 0 ? GetStdHandle(STD_INPUT_HANDLE)
                                 : (HANDLE)_get_osfhandle(bhf_requests);
    if (!getenv("BHF_FRAMED")) return 1;
    return PeekNamedPipe(in, NULL, 0, NULL, NULL, NULL) || GetLastError() != ERROR_BROKEN_PIPE;
#else
    struct pollfd in = {bhf_requests < 0 ? 0 : bhf_requests, POLLIN, 0};
    if (!getenv("BHF_FRAMED") && !getenv("BHF_ZYGOTE")) return 1;
    bhf_stored(&in, sizeof in);
    return poll(&in, 1, 0) <= 0 || (in.revents & (POLLIN | POLLHUP)) != POLLHUP;
#endif
}

/* Map a shared, file-backed region of `size` bytes at `path`, or 0 on failure.
 * Both platforms back the map with a real file so the engine (a separate
 * process on the host; under wine the host sees the same file) reads the same
 * bytes. POSIX: open+ftruncate (to grow it)+mmap(MAP_SHARED). Windows: CreateFileMapping +
 * MapViewOfFile, which writes through to the backing file. */
BHF_NOCOV static void *bhf_map_shared(const char *path, size_t size) {
#ifdef _WIN32
    HANDLE fh = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            bhf_makes_files() ? OPEN_ALWAYS : OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return NULL;
    HANDLE mh = CreateFileMappingA(fh, NULL, PAGE_READWRITE,
                                   (DWORD)(((uint64_t)size) >> 32),
                                   (DWORD)(size & 0xffffffffu), NULL);
    CloseHandle(fh); /* the mapping object keeps the file alive */
    if (!mh) return NULL;
    /* Keep `mh` open for the process lifetime: the view stays valid and the OS
     * reclaims both at exit. */
    return MapViewOfFile(mh, FILE_MAP_ALL_ACCESS, 0, 0, size);
#else
    int fd = bhf_open(path, bhf_makes_files() ? O_RDWR | O_CREAT : O_RDWR, 0600);
    if (fd < 0) return NULL;
    void *p = NULL;
    struct stat file;
    /* Only ever grown: the engine may have mapped more of it. */
    if (fstat(fd, &file) == 0
        && (file.st_size >= (off_t)size || ftruncate(fd, (off_t)size) == 0)) {
        void *m = mmap(0, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m != MAP_FAILED) p = m;
    }
    bhf_close(fd);
    return p;
#endif
}

#ifdef _WIN32
/* Report only unhandled exceptions. First-chance exceptions can be handled by
 * the target or by ASan (including its shadow-memory allocation), so treating
 * them as crashes makes a valid sanitized harness reject every input. Chain
 * the previous unhandled filter so ASan retains its diagnostics, then provide
 * a distinctive exit instead of a debugger dialog for unsanitized builds. */
#define BHF_WIN_CRASH_EXIT 0x39
static LPTOP_LEVEL_EXCEPTION_FILTER bhf_win_previous_filter;
static void bhf_at_end(void);
BHF_NOCOV static LONG WINAPI bhf_win_unhandled(EXCEPTION_POINTERS *info) {
    if (bhf_win_previous_filter) {
        LONG handled = bhf_win_previous_filter(info);
        if (handled == EXCEPTION_CONTINUE_EXECUTION) return handled;
    }
    bhf_at_end();
    DWORD code = info->ExceptionRecord->ExceptionCode;
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION:
    case EXCEPTION_STACK_OVERFLOW:
    case EXCEPTION_ILLEGAL_INSTRUCTION:
    case EXCEPTION_INT_DIVIDE_BY_ZERO:
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
    case EXCEPTION_DATATYPE_MISALIGNMENT:
        fprintf(stderr, "BHF_CRASH code=0x%lx\n", (unsigned long)code);
        fflush(stderr);
        TerminateProcess(GetCurrentProcess(), BHF_WIN_CRASH_EXIT);
        return EXCEPTION_CONTINUE_SEARCH; /* unreachable */
    default:
        return EXCEPTION_CONTINUE_SEARCH;
    }
}
BHF_NOCOV static void bhf_win_install_crash_handler(void) {
    bhf_win_previous_filter = SetUnhandledExceptionFilter(bhf_win_unhandled);
}
#endif

/* Edge-coverage bitmap (#385): one presence bit per instrumented edge in a
 * MAP_SHARED region named by BHF_COV_SHM, so coverage accumulates across
 * per-spawn children and within the persistent process. No-op when unset. */
#define BHF_COV_BITS (1u << 16)
#define BHF_COV_BITS_MAX (1u << 24)
static unsigned char *bhf_cov_map = 0;
static uint32_t bhf_cov_next = 0;
/* The edge and hit-count maps have a byte per edge: BHF_COV_BITS of them, or as
 * many as the engine names in BHF_COV_MAP_BYTES, a power of two, for a harness
 * with more edges than that. (It looks for that name in the binary first: a
 * driver without this code has 64 KiB maps.) An edge numbered past the maps
 * shares the byte of an earlier one, and is not seen as new once that one was.
 * This is one less than the size, which an edge's number is masked with. */
static uint32_t bhf_cov_mask = BHF_COV_BITS - 1u;
BHF_NOCOV static size_t bhf_cov_bytes(void) {
    static int known = 0;
    if (!known) {
        const char *p = getenv("BHF_COV_MAP_BYTES");
        uint32_t bytes = 0;
        known = 1;
        while (p && *p >= '0' && *p <= '9' && bytes <= BHF_COV_BITS_MAX)
            bytes = bytes * 10u + (uint32_t)(*p++ - '0');
        if (bytes >= BHF_COV_BITS && bytes <= BHF_COV_BITS_MAX && (bytes & (bytes - 1u)) == 0)
            bhf_cov_mask = bytes - 1u;
    }
    return (size_t)bhf_cov_mask + 1u;
}
BHF_NOCOV static void bhf_cov_open(void) {
    if (bhf_cov_map) return;
    const char *p = getenv("BHF_COV_SHM");
    if (!p || !*p) return;
    void *m = bhf_map_shared(p, bhf_cov_bytes());
    if (m) bhf_cov_map = (unsigned char *)m;
}

/* The loaded object (the program, a library) an address lies in, and what
 * stays the same about the address wherever the object is loaded: the next
 * process has it elsewhere (address space layout randomization), and so may
 * this one after a dlclose() and a dlopen(). */
struct bhf_object {
    uintptr_t at;    /* the address */
    uintptr_t load;  /* where its object is loaded */
    uintptr_t end;   /* the end of the segment the address is in */
    uint64_t name;   /* a hash of the object's path; 0 when no object has the address */
    int program;     /* the object is the program, which is never unloaded */
    int seen;
};
BHF_NOCOV static uint64_t bhf_path_hash(const char *path) {
    uint64_t hash = 1469598103934665603ull;
    for (; path && *path; path++) hash = (hash ^ (unsigned char)*path) * 1099511628211ull;
    return hash;
}
#if defined(__linux__)
BHF_NOCOV static int bhf_object_has(struct dl_phdr_info *info, size_t size, void *data) {
    struct bhf_object *object = (struct bhf_object *)data;
    int i;
    (void)size;
    object->seen++;
    for (i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t low = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        if (ph->p_type != PT_LOAD || object->at < low || object->at - low >= ph->p_memsz) continue;
        object->load = (uintptr_t)info->dlpi_addr;
        object->end = low + (uintptr_t)ph->p_memsz;
        /* The program is the first object reported. Some C libraries name it
         * by the path it was started with, which is no part of what it is. */
        object->program = object->seen == 1;
        object->name = bhf_path_hash(object->program ? 0 : info->dlpi_name);
        return 1;
    }
    return 0;
}
#elif defined(_WIN32)
BHF_NOCOV static void bhf_object_ask(struct bhf_object *object) {
    const IMAGE_NT_HEADERS *head;
    char path[MAX_PATH];
    MEMORY_BASIC_INFORMATION memory;
    HMODULE module;
    /* An image is at the base of its allocation. GetModuleHandleExA() is not in
     * the import library of MinGW.org's gcc, which GnuCOBOL's harnesses use. */
    if (!VirtualQuery((LPCVOID)object->at, &memory, sizeof memory) || memory.Type != MEM_IMAGE) return;
    module = (HMODULE)memory.AllocationBase;
    head = (const IMAGE_NT_HEADERS *)((const char *)module
                                      + ((const IMAGE_DOS_HEADER *)module)->e_lfanew);
    object->load = (uintptr_t)module;
    object->end = object->load + head->OptionalHeader.SizeOfImage;
    object->program = module == GetModuleHandleA(NULL);
    path[GetModuleFileNameA(module, path, sizeof path - 1)] = 0;
    object->name = bhf_path_hash(object->program ? 0 : path);
}
#endif
BHF_NOCOV static void bhf_object_of(const void *address, struct bhf_object *object) {
    memset(object, 0, sizeof *object);
    object->at = (uintptr_t)address;
#if defined(__linux__)
    dl_iterate_phdr(bhf_object_has, object);
#elif defined(_WIN32)
    bhf_object_ask(object);
#endif
}

/* What the comparison hooks record now, one bit for each recorder that is on.
 * Instrumented code calls a hook for every comparison it makes, and nothing is
 * recorded for nearly all of a campaign's inputs: a hook then reads this word
 * and returns. bhf_cmp_refresh() sets it before every input, since the engine
 * arms the operand ring for one input at a time. */
#define BHF_CMP_ON_EVIDENCE 1u
#define BHF_CMP_ON_RING 2u
#define BHF_CMP_ON_PROGRESS 4u
#define BHF_CMP_ON_TOKENS 8u
#define BHF_CMP_ON_LOG 16u
static unsigned bhf_cmp_on = 0;
/* The process takes inputs from the engine's loop (BHF_FRAMED), one after
 * another, rather than one input from a file. */
static int bhf_framed = 0;

/* Comparison evidence (BHF_CMP_EVIDENCE): when the variable names a file, every
 * comparison the instrumented code makes is appended to a MAP_SHARED record
 * array in it -- satisfied ones and zero operands included, unlike the cmplog
 * ring below, which keeps only what the mutator can use. `bhf` sets it for the
 * single replays that record which input bytes reach which comparison of one
 * finding's input; a fuzz campaign never sets it.
 * Layout MUST match crates/cli/src/gate_evidence.rs:
 *   header  [u32 magic "BHFE"][u32 version][u32 count][u32 flags]
 *           flags bit0: the target was entered; bit1: records were dropped
 *           (the target's, or the harness's when it never marked entry)
 *   record  [u8 kind][u8 len_a][u8 len_b][u8 flags][u32 site][u32 size]
 *           [u32 callers[CALLERS]][u8 a[OPMAX]][u8 b[OPMAX]]
 *           flags bit0: after target entry; bit1: a is a compile-time
 *           constant; bit2: b is; bit3: the operands compared equal
 * `site` is the caller's return address relative to the executable's start
 * (ELF), so the reader can symbolize it against the harness binary. Calls
 * from outside the executable (libc, the runtrace shim, libstdc++) are not
 * recorded: they are not the target's own comparisons. The AddressSanitizer
 * memcmp/bcmp interceptor hands its hook a pc inside the interceptor itself,
 * so a buffer or string record also carries the return addresses of the
 * frames above that pc (`callers`, same encoding, 0 for none or outside the
 * executable; glibc only, through backtrace()): the reader symbolizes them and
 * takes the first that is not the sanitizer runtime as the comparison's site.
 * Version 1 records had no `callers`. */
#define BHF_EV_MAGIC 0x45464842u
#define BHF_EV_VERSION 2u
#define BHF_EV_CAP 8192u
#define BHF_EV_OPMAX 32u
#define BHF_EV_CALLERS 4u
#define BHF_EV_HDR 16u
#define BHF_EV_REC (12u + 4u * BHF_EV_CALLERS + 2u * BHF_EV_OPMAX)
#define BHF_EV_BYTES (BHF_EV_HDR + BHF_EV_CAP * BHF_EV_REC)
#define BHF_EV_INT 1u
#define BHF_EV_SWITCH 2u
#define BHF_EV_FLOAT 3u
#define BHF_EV_DOUBLE 4u
#define BHF_EV_MEMCMP 5u
#define BHF_EV_STRNCMP 6u
#define BHF_EV_STRCMP 7u
#define BHF_EV_STRNCASECMP 8u
#define BHF_EV_STRCASECMP 9u
#define BHF_EV_CONST_A 2u
#define BHF_EV_CONST_B 4u
static unsigned char *bhf_ev_map = 0;
static unsigned char bhf_ev_entered = 0;
/* backtrace() for the callers of a buffer or string comparison (glibc). The
 * unwinder can itself compare strings through the sanitizer's interceptors
 * (loading libgcc_s on first use); those calls are not the target's, so every
 * comparison hook ignores the thread while it unwinds. */
#if defined(__GLIBC__) && !defined(_WIN32)
#include <execinfo.h>
#define BHF_EV_BACKTRACE 1
static __thread int bhf_ev_unwinding = 0;
#define BHF_EV_UNWINDING() (bhf_ev_unwinding)
#else
#define BHF_EV_UNWINDING() 0
#endif
/* The runtrace shim says when the calling thread is inside one of its hooks:
 * its own string and buffer compares reach the sanitizer's comparison hooks
 * too, and are not the target's. Not on Windows or macOS (see
 * BHF_PUBLISH_INPUT). */
#if defined(_WIN32) || defined(__APPLE__)
#define BHF_IN_SHIM() 0
#else
extern int bhf_shim_in_hook(void) __attribute__((weak));
#define BHF_IN_SHIM() (bhf_shim_in_hook && bhf_shim_in_hook())
#endif
#if defined(__ELF__)
extern char __executable_start[] __attribute__((weak));
extern char etext[] __attribute__((weak));
#endif
BHF_NOCOV static void bhf_ev_put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}
BHF_NOCOV static uint32_t bhf_ev_get32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
BHF_NOCOV static void bhf_ev_open(void) {
    const char *p;
    void *m;
    if (bhf_ev_map) return;
    p = getenv("BHF_CMP_EVIDENCE");
    if (!p || !*p) return;
    m = bhf_map_shared(p, BHF_EV_BYTES);
    if (!m) return;
    bhf_ev_map = (unsigned char *)m;
    bhf_cmp_on |= BHF_CMP_ON_EVIDENCE;
    bhf_ev_put32(bhf_ev_map, BHF_EV_MAGIC);
    bhf_ev_put32(bhf_ev_map + 4, BHF_EV_VERSION);
#if defined(BHF_EV_BACKTRACE)
    {
        /* The first backtrace() loads the unwinder; do it now, outside any hook. */
        void *warm[2];
        bhf_ev_unwinding = 1;
        (void)backtrace(warm, 2);
        bhf_ev_unwinding = 0;
    }
#endif
}
/* The caller's offset in the executable, or 0 when it lies outside it. */
BHF_NOCOV static int bhf_ev_site(const void *pc, uint32_t *site) {
    uintptr_t at = (uintptr_t)pc;
#if defined(__ELF__)
    if (__executable_start && etext) {
        if (at < (uintptr_t)__executable_start || at >= (uintptr_t)etext) return 0;
        *site = (uint32_t)(at - (uintptr_t)__executable_start);
        return 1;
    }
#endif
#if defined(_WIN32)
    {
        /* The image the process started: a compare from the C runtime or
         * another DLL is not the program's. */
        static uintptr_t base = 0, end = 0;
        if (!base) {
            const unsigned char *image = (const unsigned char *)GetModuleHandleA(NULL);
            const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)image;
            const IMAGE_NT_HEADERS *nt =
                (const IMAGE_NT_HEADERS *)(image + dos->e_lfanew);
            end = (uintptr_t)image + nt->OptionalHeader.SizeOfImage;
            base = (uintptr_t)image;
        }
        if (at < base || at >= end) return 0;
        *site = (uint32_t)(at - base);
        return 1;
    }
#else
    *site = (uint32_t)(at - (uintptr_t)&bhf_ev_open);
    return 1;
#endif
}
/* The return addresses of the frames above `pc` on this thread's stack, as
 * executable offsets (0 for none or outside it). `pc` is a return address a
 * sanitizer interceptor handed its hook; the frames above it are where the
 * call came from. All zero without glibc's backtrace(). */
BHF_NOCOV static void bhf_ev_callers(const void *pc, uint32_t *out) {
    unsigned i;
    for (i = 0; i < BHF_EV_CALLERS; i++) out[i] = 0;
#if defined(BHF_EV_BACKTRACE)
    {
        void *frames[24];
        int n, k, at = -1;
        unsigned j = 0;
        bhf_ev_unwinding = 1;
        n = backtrace(frames, 24);
        bhf_ev_unwinding = 0;
        for (k = 0; k < n; k++) {
            if (frames[k] == pc) {
                at = k;
                break;
            }
        }
        if (at < 0) return;
        for (k = at + 1; k < n && j < BHF_EV_CALLERS; k++, j++) {
            uint32_t site;
            if (bhf_ev_site(frames[k], &site)) out[j] = site;
        }
    }
#else
    (void)pc;
#endif
}
BHF_NOCOV static void bhf_ev_push(unsigned kind, unsigned flags, const void *pc,
                                  const unsigned char *a, unsigned la,
                                  const unsigned char *b, unsigned lb, uint32_t size,
                                  int with_callers) {
    unsigned char *m = bhf_ev_map, *r;
    uint32_t count, site, i;
    uint32_t callers[BHF_EV_CALLERS] = {0};
    if (!m || !bhf_ev_site(pc, &site)) return;
    count = bhf_ev_get32(m + 8);
    if (count >= BHF_EV_CAP) {
        m[12] |= 2u;
        return;
    }
    if (with_callers) bhf_ev_callers(pc, callers);
    if (la > BHF_EV_OPMAX) la = BHF_EV_OPMAX;
    if (lb > BHF_EV_OPMAX) lb = BHF_EV_OPMAX;
    r = m + BHF_EV_HDR + count * BHF_EV_REC;
    r[0] = (unsigned char)kind;
    r[1] = (unsigned char)la;
    r[2] = (unsigned char)lb;
    r[3] = (unsigned char)(flags | (bhf_ev_entered ? 1u : 0u));
    bhf_ev_put32(r + 4, site);
    bhf_ev_put32(r + 8, size);
    for (i = 0; i < BHF_EV_CALLERS; i++) bhf_ev_put32(r + 12 + 4 * i, callers[i]);
    r += 12 + 4 * BHF_EV_CALLERS;
    for (i = 0; i < la; i++) r[i] = a[i];
    for (i = 0; i < lb; i++) r[BHF_EV_OPMAX + i] = b[i];
    bhf_ev_put32(m + 8, count + 1);
}
BHF_NOCOV static void bhf_ev_int(unsigned kind, uint64_t a, uint64_t b, unsigned width,
                                 unsigned flags, const void *pc) {
    unsigned char ab[8], bb[8];
    unsigned i;
    if (!bhf_ev_map) return;
    if (width > 8) width = 8;
    for (i = 0; i < width; i++) {
        ab[i] = (unsigned char)(a >> (8 * i));
        bb[i] = (unsigned char)(b >> (8 * i));
    }
    bhf_ev_push(kind, flags | (a == b ? 8u : 0u), pc, ab, width, bb, width, width, 0);
}
BHF_NOCOV static unsigned bhf_ev_len(const unsigned char *s, unsigned max, int stop_at_nul) {
    unsigned i = 0;
    if (!stop_at_nul) return max;
    while (i < max && s[i]) i++;
    return i;
}
BHF_NOCOV static void bhf_ev_buf(unsigned kind, const void *pc, const void *s1, const void *s2,
                                 size_t n, int stop_at_nul, int result) {
    const unsigned char *a = (const unsigned char *)s1, *b = (const unsigned char *)s2;
    unsigned cap;
    if (!bhf_ev_map || !a || !b || BHF_IN_SHIM()) return;
    cap = n > BHF_EV_OPMAX ? BHF_EV_OPMAX : (unsigned)n;
    bhf_ev_push(kind, result == 0 ? 8u : 0u, pc, a, bhf_ev_len(a, cap, stop_at_nul), b,
                bhf_ev_len(b, cap, stop_at_nul), n > 0xffffffffu ? 0xffffffffu : (uint32_t)n, 1);
}

/* Runtime cmplog (BHF_CMPLOG=1) for sanitized harnesses. The sanitizer runtime
 * defines strcmp/strncmp/memcmp/bcmp in the executable itself, so the runtrace
 * shim's LD_PRELOAD hooks for them never run; its interceptors call the weak
 * hooks below instead. They append the shim's `{"e":"cmplog",...}` line to
 * BHF_RUNTRACE_LOG, which `bhf auto` folds into the next pass's dictionary,
 * with the comparison's site `"s":"<site>.<caller>"` (executable offsets of
 * the hook's pc and of the frame above it, which tells call sites apart when
 * the pc is the sanitizer's interceptor): the reader keeps an operand that
 * met more distinct values at one site than any value it met there. Each
 * distinct operand pair is written once per process, and at most
 * BHF_CMPLOG_MAX_BYTES in all. In the engine's loop only the inputs it arms
 * the operand ring for write to it (bhf_cmp_refresh): those are the inputs
 * that reached something new. */
#define BHF_CMPLOG_OPMAX 32u
#define BHF_CMPLOG_MAX_BYTES (1u << 20)
/* No process adds to a log of this size: the engine keeps no more of it, and a
 * target that crashes a lot has thousands of processes. */
#define BHF_CMPLOG_LOG_BYTES (8u << 20)
static int bhf_cmplog_fd = -2;
static uint32_t bhf_cmplog_written = 0;
static uint64_t bhf_cmplog_seen[4096];
#ifdef _WIN32
/* On Windows the log is opened for FILE_APPEND_DATA alone, which makes each
 * WriteFile an atomic append, as O_APPEND is on POSIX: the harness and the
 * fresh processes the engine starts beside it write the same log. */
static HANDLE bhf_cmplog_handle = INVALID_HANDLE_VALUE;
#endif
BHF_NOCOV static void bhf_cmplog_open(void) {
    const char *on, *path;
    if (bhf_cmplog_fd != -2) return;
    bhf_cmplog_fd = -1;
    on = getenv("BHF_CMPLOG");
    path = getenv("BHF_RUNTRACE_LOG");
    /* No strcmp here: under ASan it would call this driver's own weak hook. */
    if (!on || on[0] != '1' || on[1] != 0 || !path || !*path) return;
#ifdef _WIN32
    bhf_cmplog_handle = CreateFileA(path, FILE_APPEND_DATA,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (bhf_cmplog_handle != INVALID_HANDLE_VALUE) bhf_cmplog_fd = 0;
#else
    bhf_cmplog_fd = bhf_open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
#if defined(BHF_EV_BACKTRACE)
    if (bhf_cmplog_fd >= 0) {
        /* Each record names its caller; load the unwinder now, outside a hook. */
        void *warm[2];
        bhf_ev_unwinding = 1;
        (void)backtrace(warm, 2);
        bhf_ev_unwinding = 0;
    }
#endif
#endif
}
BHF_NOCOV static int bhf_cmplog_is_full(void) {
#ifdef _WIN32
    LARGE_INTEGER bytes;
    return GetFileSizeEx(bhf_cmplog_handle, &bytes) && bytes.QuadPart >= BHF_CMPLOG_LOG_BYTES;
#else
    return lseek(bhf_cmplog_fd, 0, SEEK_END) >= (off_t)BHF_CMPLOG_LOG_BYTES;
#endif
}
BHF_NOCOV static void bhf_cmplog_line(const char *kind, const void *pc, uint32_t site,
                                      const unsigned char *a, unsigned la,
                                      const unsigned char *b, unsigned lb,
                                      uint32_t *written, uint32_t budget) {
    static const char hex[] = "0123456789abcdef";
    char line[96 + 4 * BHF_CMPLOG_OPMAX];
    unsigned len = 0, need, i, k;
    uint64_t h = 1469598103934665603ull;
    uint32_t callers[BHF_EV_CALLERS];
    const char *p;
    if (bhf_cmplog_fd == -2) bhf_cmplog_open();
    if (bhf_cmplog_fd < 0 || (la == 0 && lb == 0)) return;
    if (la > BHF_CMPLOG_OPMAX) la = BHF_CMPLOG_OPMAX;
    if (lb > BHF_CMPLOG_OPMAX) lb = BHF_CMPLOG_OPMAX;
    /* The line's length: its fixed text, the kind, the 17-character site and
     * both operands in hex. A line that no longer fits under the cap is
     * dropped here, before the hashing and above all before the stack unwind,
     * which would otherwise cost every later comparison microseconds. */
    need = (unsigned)sizeof("{\"e\":\"cmplog\",\"k\":\"\",\"s\":\"\",\"a\":\"\",\"b\":\"\"}\n") - 1u
           + 17u + 2u * (la + lb);
    for (p = kind; *p; p++) need++;
    if (*written + need > budget) return;
    if (*written == 0 && bhf_cmplog_is_full()) {
        bhf_cmplog_fd = -1;
        return;
    }
    for (p = kind; *p; p++) { h ^= (unsigned char)*p; h *= 1099511628211ull; }
    for (i = 0; i < la; i++) { h ^= a[i]; h *= 1099511628211ull; }
    h ^= 0xffu; h *= 1099511628211ull;
    for (i = 0; i < lb; i++) { h ^= b[i]; h *= 1099511628211ull; }
    if (h == 0) h = 1;
    if (bhf_cmplog_seen[h & 4095u] == h) return;
    bhf_cmplog_seen[h & 4095u] = h;
    bhf_ev_callers(pc, callers);
#define BHF_CL_PUT(s) for (p = (s); *p; p++) line[len++] = *p
#define BHF_CL_HEX32(v) for (k = 0; k < 8; k++) line[len++] = hex[((v) >> (28 - 4 * k)) & 15u]
    BHF_CL_PUT("{\"e\":\"cmplog\",\"k\":\"");
    BHF_CL_PUT(kind);
    BHF_CL_PUT("\",\"s\":\"");
    BHF_CL_HEX32(site);
    line[len++] = '.';
    BHF_CL_HEX32(callers[0]);
#undef BHF_CL_HEX32
    BHF_CL_PUT("\",\"a\":\"");
    for (k = 0; k < la; k++) { line[len++] = hex[a[k] >> 4]; line[len++] = hex[a[k] & 15]; }
    BHF_CL_PUT("\",\"b\":\"");
    for (k = 0; k < lb; k++) { line[len++] = hex[b[k] >> 4]; line[len++] = hex[b[k] & 15]; }
    BHF_CL_PUT("\"}\n");
#undef BHF_CL_PUT
    if (*written + len > budget) return;
    *written += len;
#ifdef _WIN32
    {
        DWORD wrote = 0;
        (void)WriteFile(bhf_cmplog_handle, line, (DWORD)len, &wrote, NULL);
    }
#else
    bhf_stored(line, len);
    if (bhf_write(bhf_cmplog_fd, line, len) < 0) return;
#endif
}
BHF_NOCOV static void bhf_cmplog_pair(const char *kind, const void *pc, const unsigned char *a,
                                      unsigned la, const unsigned char *b, unsigned lb) {
    uint32_t site;
    /* Only the program's own compares: not libc's or a preloaded library's,
     * and not the runtrace shim's from inside its hooks. */
    if (bhf_cmplog_fd == -1 || !bhf_ev_site(pc, &site) || BHF_IN_SHIM()) return;
    bhf_cmplog_line(kind, pc, site, a, la, b, lb, &bhf_cmplog_written, BHF_CMPLOG_MAX_BYTES);
}
BHF_NOCOV static void bhf_cmplog_buf(const char *kind, const void *pc, const void *s1,
                                     const void *s2, size_t n, int stop_at_nul) {
    const unsigned char *a = (const unsigned char *)s1, *b = (const unsigned char *)s2;
    unsigned cap = n > BHF_CMPLOG_OPMAX ? BHF_CMPLOG_OPMAX : (unsigned)n;
    if (!a || !b) return;
    bhf_cmplog_pair(kind, pc, a, bhf_ev_len(a, cap, stop_at_nul), b,
                    bhf_ev_len(b, cap, stop_at_nul));
}
/* An integer comparison against a constant the compiler emitted
 * (`__sanitizer_cov_trace_const_cmp*`, whose first argument is the constant)
 * is an `"int"` record of the constant alone, little-endian at the
 * comparison's width (#221). A constant solved during one run, such as a
 * computed key folded to an immediate, then reaches the learned dictionary
 * the next run and the AFL++ and WinAFL lanes load. A constant of at most
 * 0xff, or of all ones, is left out: loop bounds, flags and -1 say nothing
 * about the input. Each constant is written once per process, against its
 * own BHF_CMPLOG_INT_MAX_BYTES, so integers cannot crowd out strings. */
#define BHF_CMPLOG_INT_MAX_BYTES (1u << 16)
static uint32_t bhf_cmplog_int_written = 0;
BHF_NOCOV static void bhf_cmplog_int(const void *pc, uint64_t constant, unsigned width) {
    unsigned char a[8];
    uint64_t ones = width >= 8 ? ~(uint64_t)0 : (((uint64_t)1 << (8 * width)) - 1);
    uint32_t site;
    unsigned i;
    if (bhf_cmplog_fd == -1) return;
    constant &= ones;
    if (constant <= 0xffu || constant == ones) return;
    if (!bhf_ev_site(pc, &site) || BHF_IN_SHIM()) return;
    for (i = 0; i < width; i++) a[i] = (unsigned char)(constant >> (8 * i));
    bhf_cmplog_line("int", pc, site, a, width, a, 0, &bhf_cmplog_int_written,
                    BHF_CMPLOG_INT_MAX_BYTES);
}

/* One-byte, cumulative proof that generated harness code crossed the boundary
 * immediately before the selected project target.  This is deliberately
 * separate from edge coverage: a driver/fork-server can execute and collect
 * its own edges without ever entering the endpoint. */
static unsigned char *bhf_target_map = 0;
BHF_NOCOV void bhf_target_enter(void) {
    /* Comparison evidence: the records so far are the harness's own decoding
     * of the input, which the reader leaves out once the target was entered.
     * Discard them at the first entry so a harness that compares every input
     * byte cannot use up the capacity the target's comparisons need. */
    if (bhf_ev_map && !bhf_ev_entered) {
        bhf_ev_put32(bhf_ev_map + 8, 0);
        bhf_ev_map[12] = (unsigned char)(bhf_ev_map[12] & ~2u);
    }
    bhf_ev_entered = 1;
    if (bhf_ev_map) bhf_ev_map[12] |= 1u;
    if (!bhf_target_map) {
        const char *p = getenv("BHF_TARGET_ENTRY_SHM");
        if (p && *p) {
            void *m = bhf_map_shared(p, 1);
            if (m) bhf_target_map = (unsigned char *)m;
        }
    }
    if (bhf_target_map) bhf_target_map[0] = 1;
}
/* AFL-style per-exec hit-count buckets (#420): a SECOND map, BHF_COV_CNT_SHM,
 * same size, one byte per edge, saturating, so the engine can bucket
 * loop/recursion depth. No-op when unset. */
static unsigned char *bhf_cov_cnt_map = 0;
BHF_NOCOV static void bhf_cov_cnt_open(void) {
    if (bhf_cov_cnt_map) return;
    const char *p = getenv("BHF_COV_CNT_SHM");
    if (!p || !*p) return;
    void *m = bhf_map_shared(p, bhf_cov_bytes());
    if (m) bhf_cov_cnt_map = (unsigned char *)m;
}
/* How much of the maps this harness writes, for the engine: a word named by
 * BHF_COV_EXTENT_SHM that holds the number of edges numbered so far. Edge n is
 * byte n of the edge and hit-count maps, and a target has a few thousand
 * edges, so the engine reads and clears that much of each map after an input
 * instead of all of it. Written again whenever a module registers its
 * guards or counters (a library loaded later has more). A build whose edges
 * are hashed return addresses (`trace-pc`) can write any byte: it says so with
 * the largest count. No-op when unset. */
static uint32_t *bhf_cov_extent_map = 0;
static int bhf_cov_hashed = 0;
BHF_NOCOV static void bhf_cov_extent_publish(void) {
    if (!bhf_cov_extent_map) {
        const char *p = getenv("BHF_COV_EXTENT_SHM");
        void *m;
        if (!p || !*p) return;
        m = bhf_map_shared(p, 8);
        if (!m) return;
        bhf_cov_extent_map = (uint32_t *)m;
    }
    *bhf_cov_extent_map = bhf_cov_hashed ? 0xffffffffu : bhf_cov_next;
}
/* What the engine has seen, in a file named by BHF_COV_SEEN_SHM: a page with two
 * words, then a byte for each byte of the hit-count map, with a bit for each
 * class of counts that an input the engine kept, or another one that ran, had
 * there (BHF_CLASSES). Nearly every input shows nothing that is not there. The
 * driver can tell, for the counters it adds to the maps itself, and leaves such an
 * input's out: the engine has nothing to read then, and nothing to clear.
 *   word 0  BHF_SEEN_WRITTEN once there is something in the maps, or
 *           BHF_SEEN_NOTHING_NEW after an input that added nothing to them; the
 *           engine clears it before each
 *   word 1  the engine's: not zero when it wants the counts of the next input
 *           whatever they are
 *   words 2 and 3, as one: the engine's, the depth in bytes from which on a stack
 *           is deeper than any it has seen
 *   words 4 to 6  for bhf_run_ahead(): which of the inputs made ahead runs, or ran
 *           last; how many there are; and for how many milliseconds to go on
 *           with them. From word 8 on: where each of them ends in the bytes that
 *           come after the classes
 *   word 7  1 when bhf_run_ahead() stops at an input that left something in the
 *           runtrace log (bhf_events), or when nothing would: there is no shim
 *   from byte BHF_SEEN_LIBRARIES on: the numbers that the edges of the libraries
 *           have (bhf_library_base), the driver's alone
 * The layout MUST match the CoverageTracker in crates/cli/src/fuzz.rs and
 * crates/cli/src/fuzz/ahead.rs. */
#define BHF_SEEN_CLASSES 4096u
#define BHF_SEEN_LIBRARIES 512u
#define BHF_AHEAD_MOST 64u
#define BHF_AHEAD_BYTES (256u << 10)
#define BHF_SEEN_WRITTEN 1u
#define BHF_SEEN_NOTHING_NEW 2u
#define BHF_SEEN_DEEPER_FROM() (((const volatile uint64_t *)bhf_seen)[1])
static volatile uint32_t *bhf_seen = 0;
BHF_NOCOV static void bhf_seen_open(void) {
    if (bhf_seen) return;
    const char *p = getenv("BHF_COV_SEEN_SHM");
    if (!p || !*p) return;
    bhf_seen = (volatile uint32_t *)bhf_map_shared(
        p, BHF_SEEN_CLASSES + bhf_cov_bytes() + BHF_AHEAD_BYTES);
}
/* Stack depth (#220): a FOURTH MAP_SHARED word named by BHF_STACK_DEPTH_SHM,
 * 8 bytes: the deepest this exec's stack reached, in bytes below the frame the
 * framed loop ran the input from. With clang's
 * -fsanitize-coverage=stack-depth every function keeps the lowest frame its
 * thread has reached in __sancov_lowest_stack, the measure libFuzzer takes.
 * Without it the callbacks note their own frame address, just below the
 * instrumented function's: those of the edges, and on Windows, where a target
 * that counts its edges itself has none, those of the comparisons. A frame more
 * than 64 MiB away is another thread's and is ignored. The engine zeroes it
 * before every exec and rewards a new deepest bucket. A no-op when unset. The
 * layout MUST stay in sync with the CoverageTracker reader in
 * crates/cli/src/fuzz.rs. */
static uint64_t *bhf_stack_map = 0;
static uintptr_t bhf_stack_base = 0, bhf_stack_low = 0;
#if defined(__linux__)
/* The sanitizer runtimes have a weak definition; a build without one has only
 * this. */
__attribute__((tls_model("initial-exec"))) __thread uintptr_t __sancov_lowest_stack = 0;
#define BHF_STACK_RESET() (__sancov_lowest_stack = bhf_stack_base)
#define BHF_STACK_LOWEST() \
    (__sancov_lowest_stack < bhf_stack_low ? __sancov_lowest_stack : bhf_stack_low)
#else
#define BHF_STACK_RESET() ((void)0)
#define BHF_STACK_LOWEST() (bhf_stack_low)
#endif
BHF_NOCOV static void bhf_stack_open(void) {
    if (bhf_stack_map) return;
    const char *p = getenv("BHF_STACK_DEPTH_SHM");
    if (!p || !*p) return;
    void *m = bhf_map_shared(p, 8);
    if (m) bhf_stack_map = (uint64_t *)m;
}
#define BHF_STACK_NOTE() do { \
    uintptr_t bhf_fp_ = (uintptr_t)BHF_FA; \
    if (bhf_fp_ < bhf_stack_low && bhf_stack_base - bhf_fp_ < ((uintptr_t)64 << 20)) \
        bhf_stack_low = bhf_fp_; \
} while (0)
#if defined(_WIN32)
#define BHF_CMP_STACK_NOTE() do { if (bhf_stack_map) BHF_STACK_NOTE(); } while (0)
#else
#define BHF_CMP_STACK_NOTE() ((void)0)
#endif
#define BHF_STACK_BEGIN() do { \
    if (bhf_stack_map) { \
        bhf_stack_base = bhf_stack_low = (uintptr_t)BHF_FA; \
        BHF_STACK_RESET(); \
    } \
} while (0)
#define BHF_STACK_END() do { \
    if (bhf_stack_map) { \
        uint64_t bhf_depth_ = (uint64_t)(bhf_stack_base - BHF_STACK_LOWEST()); \
        if (bhf_depth_ > *bhf_stack_map && bhf_depth_ < ((uint64_t)64 << 20)) \
            *bhf_stack_map = bhf_depth_; \
    } \
} while (0)
#define BHF_STACK_FORGET() do { if (bhf_stack_map) *bhf_stack_map = 0; } while (0)
/* Differential observation (#345): a 16-byte MAP_SHARED record named by
 * BHF_DIFF_SHM, which `bhf fuzz --differential-harness` reads after every exec
 * of each of the two builds it compares:
 *   [u64 hash][u32 observations][u32 state]          (host byte order)
 * `hash` is FNV-1a over what the exec observed: the length and bytes of each
 * bhf_diff_observe() call, the target's return value where the generated
 * harness hands it over (bhf_diff_result), and the return value of
 * bhf_run_one itself. `observations` counts the bhf_diff_observe and
 * bhf_diff_result calls. `state` is 0 while an exec runs and 1 once
 * bhf_run_one returned, so an exec that crashed or exited part way, or a
 * record no exec wrote, is never read as an observation. A no-op when unset.
 * The layout MUST match the reader in crates/cli/src/differential.rs. */
#define BHF_DIFF_BYTES 16u
#define BHF_DIFF_FNV_BASIS 0xcbf29ce484222325ull
#define BHF_DIFF_FNV_PRIME 0x100000001b3ull
static unsigned char *bhf_diff_map = 0;
static uint64_t bhf_diff_hash = BHF_DIFF_FNV_BASIS;
static uint32_t bhf_diff_count = 0;
BHF_NOCOV static void bhf_diff_open(void) {
    if (bhf_diff_map) return;
    const char *p = getenv("BHF_DIFF_SHM");
    if (!p || !*p) return;
    void *m = bhf_map_shared(p, BHF_DIFF_BYTES);
    if (m) bhf_diff_map = (unsigned char *)m;
}
BHF_NOCOV static void bhf_diff_fold(const unsigned char *bytes, size_t len) {
    uint64_t h = bhf_diff_hash;
    for (size_t i = 0; i < len; i++) {
        h ^= bytes[i];
        h *= BHF_DIFF_FNV_PRIME;
    }
    bhf_diff_hash = h;
}
BHF_NOCOV static void bhf_diff_fold_u64(uint64_t value) {
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; i++) bytes[i] = (unsigned char)(value >> (8 * i));
    bhf_diff_fold(bytes, sizeof bytes);
}
/* Fold `len` bytes at `data` into this exec's observation, so the two builds
 * are compared on it. A target calls it on what it computed (a decoded value,
 * a serialized output). Where the target is also built without bhf's driver,
 * declare it weak:
 *   extern void bhf_diff_observe(const void *, size_t) __attribute__((weak));
 *   if (bhf_diff_observe) bhf_diff_observe(out, out_len); */
BHF_NOCOV void bhf_diff_observe(const void *data, size_t len) {
    if (!bhf_diff_map) return;
    bhf_diff_fold_u64((uint64_t)len);
    if (data && len) bhf_diff_fold((const unsigned char *)data, len);
    bhf_diff_count++;
}
/* The generated harness's hook for the target's return value; `type_class` is
 * __builtin_classify_type of it. An integer, character, enumeration, boolean
 * or floating value of at most 8 bytes is observed whole, a pointer only as
 * null or not (the two builds' addresses differ), and anything else (a
 * struct, a long double with padding bytes) not at all. */
BHF_NOCOV void bhf_diff_result(int type_class, const void *value, size_t size) {
    unsigned char nonnull = 0;
    if (!bhf_diff_map || !value) return;
    switch (type_class) {
    case 1: /* integer */
    case 2: /* char */
    case 3: /* enumeration */
    case 4: /* boolean */
        bhf_diff_observe(value, size);
        break;
    case 8: /* floating */
        if (size <= 8) bhf_diff_observe(value, size);
        break;
    case 5: /* pointer */
        for (size_t i = 0; i < size; i++) nonnull |= ((const unsigned char *)value)[i];
        nonnull = (unsigned char)(nonnull != 0);
        bhf_diff_observe(&nonnull, 1);
        break;
    default:
        break;
    }
}
BHF_NOCOV static void bhf_diff_begin(void) {
    if (!bhf_diff_map) return;
    bhf_diff_hash = BHF_DIFF_FNV_BASIS;
    bhf_diff_count = 0;
    memset(bhf_diff_map + 12, 0, 4);
}
BHF_NOCOV static void bhf_diff_end(int rc) {
    uint32_t done = 1;
    if (!bhf_diff_map) return;
    bhf_diff_fold_u64((uint64_t)(uint32_t)rc);
    memcpy(bhf_diff_map, &bhf_diff_hash, 8);
    memcpy(bhf_diff_map + 8, &bhf_diff_count, 4);
    memcpy(bhf_diff_map + 12, &done, 4);
}
/* laf-intel comparison-progress (#421): a THIRD map, BHF_CMP_PROGRESS_SHM,
 * one byte per hashed compare site recording the MAX leading-byte match this
 * exec, so the engine can reward an input one byte closer to a multi-byte gate.
 * No-op when unset. */
#define BHF_CMPP_BITS (1u << 16)
static unsigned char *bhf_cmpp_map = 0;
BHF_NOCOV static void bhf_cmpp_open(void) {
    if (bhf_cmpp_map) return;
    const char *p = getenv("BHF_CMP_PROGRESS_SHM");
    if (!p || !*p) return;
    void *m = bhf_map_shared(p, BHF_CMPP_BITS);
    if (m) bhf_cmpp_map = (unsigned char *)m;
}
BHF_NOCOV static unsigned bhf_cmpp_slot(const void *ra) {
    uintptr_t rel = (uintptr_t)ra - (uintptr_t)&bhf_cmpp_open;
    return (unsigned)(rel * 2654435761u) & (BHF_CMPP_BITS - 1);
}
BHF_NOCOV static void bhf_cmpp_int(uint64_t a, uint64_t b, unsigned width, const void *ra) {
    unsigned m, i, slot;
    unsigned char p;
    if (!bhf_cmpp_map || a == b) return;
    if (width > 8) width = 8;
    m = 0;
    for (i = 0; i < width; i++) {
        if (((a >> (8 * i)) & 0xff) == ((b >> (8 * i)) & 0xff)) m++;
        else break;
    }
    if (m == 0) return;
    p = (unsigned char)(m > 7 ? 7 : m);
    slot = bhf_cmpp_slot(ra);
    if (bhf_cmpp_map[slot] < p) bhf_cmpp_map[slot] = p;
}
BHF_NOCOV static void bhf_cmpp_buf(const unsigned char *s1, const unsigned char *s2,
                                           unsigned n, int result, const void *pc) {
    unsigned m = 0, slot;
    unsigned char p;
    if (!bhf_cmpp_map || result == 0) return;
    if (n > 8u) n = 8u;
    while (m < n && s1[m] == s2[m]) m++;
    if (m == 0) return;
    p = (unsigned char)(m > 7 ? 7 : m);
    slot = bhf_cmpp_slot(pc);
    if (bhf_cmpp_map[slot] < p) bhf_cmpp_map[slot] = p;
}

/* RedQueen/cmplog operand ring (#400) in BHF_CMP_SHM. Layout MUST match
 * CmpShmReader in crates/cli/src/fuzz/comparisons.rs:
 *   header  [u32 armed][u32 used]
 *           used: BHF_CMP_RECORDS, and how many bytes of records follow. The
 *           older copies of this runtime in the harness templates write a
 *           count of fixed-size records there, without that bit.
 *   record  [u32 site][u8 flags][u8 len_a][u8 len_b][u8 0][a][b], padded to a
 *           multiple of four bytes
 *           flags bit0: an integer comparison, its operands little-endian;
 *           bit1: a is a compile-time constant; bit2: b is
 * `site` tells comparisons apart within one program (0 for a buffer or string
 * comparison, which reaches its hook through the sanitizer's interceptor).
 * An operand pair is recorded once per input, and a site's first
 * BHF_CMP_PER_SITE pairs only: a loop's thousands of comparisons would take
 * the room of everything compared after it. */
#define BHF_CMP_BYTES (1u << 18)
#define BHF_CMP_HDR 8u
#define BHF_CMP_RECORDS 0x80000000u
#define BHF_CMP_OPMAX 32u
#define BHF_CMP_PER_SITE 8u
#define BHF_CMP_SEEN 4096u
#define BHF_CMP_SITES 65536u
#define BHF_CMP_IS_INT 1u
#define BHF_CMP_CONST_A 2u
#define BHF_CMP_CONST_B 4u
/* Whether a value can be a user-space address of a 64-bit process. */
#define BHF_CMP_ADDRESS(v) ((v) >> 40 && !((v) >> 48))
static unsigned char *bhf_cmp_map = 0;
static uint32_t bhf_cmp_seen[BHF_CMP_SEEN];
static unsigned char bhf_cmp_site_pairs[BHF_CMP_SITES];
BHF_NOCOV static void bhf_cmp_open(void) {
    const char *p;
    if (bhf_cmp_map) return;
    p = getenv("BHF_CMP_SHM");
    if (!p || !*p) return;
    void *m = bhf_map_shared(p, BHF_CMP_BYTES);
    if (m) bhf_cmp_map = (unsigned char *)m;
}
/* Whether the engine armed the ring for the next input. It does for the one
 * capture run of a corpus entry. */
BHF_NOCOV static int bhf_cmp_armed(void) {
    uint32_t armed = 0;
    if (bhf_cmp_map) BHF_MEMCPY(&armed, bhf_cmp_map, 4);
    return armed != 0;
}
BHF_NOCOV static void bhf_cmp_begin(void) {
    uint32_t used = BHF_CMP_RECORDS;
    memset(bhf_cmp_seen, 0, sizeof bhf_cmp_seen);
    memset(bhf_cmp_site_pairs, 0, sizeof bhf_cmp_site_pairs);
    BHF_MEMCPY(bhf_cmp_map + 4, &used, 4);
}
/* A comparison's site, by the address after the call of its hook, and how many
 * pairs a site has recorded for this input. */
#define BHF_CMP_SITE(pc) ((uint32_t)((uintptr_t)(pc) - (uintptr_t)&bhf_cmp_open))
#define BHF_CMP_PAIRS(site) (&bhf_cmp_site_pairs[(site) * 2654435761u >> 16])
#define BHF_CMP_FULL(pc) (*BHF_CMP_PAIRS(BHF_CMP_SITE(pc)) >= BHF_CMP_PER_SITE)
BHF_NOCOV static void bhf_cmp_push(uint32_t site, unsigned flags, const unsigned char *a,
                                   unsigned la, const unsigned char *b, unsigned lb) {
    unsigned char *m = bhf_cmp_map, *r;
    uint32_t used, need, i, h = 2166136261u;
    if (!m) return;
    if (la > BHF_CMP_OPMAX) la = BHF_CMP_OPMAX;
    if (lb > BHF_CMP_OPMAX) lb = BHF_CMP_OPMAX;
    h = (h ^ site) * 16777619u;
    for (i = 0; i < la; i++) h = (h ^ a[i]) * 16777619u;
    h = (h ^ (0x100u + la)) * 16777619u;
    for (i = 0; i < lb; i++) h = (h ^ b[i]) * 16777619u;
    h ^= h >> 15;
    if (h == 0) h = 1;
    if (bhf_cmp_seen[h % BHF_CMP_SEEN] == h) return;
    if (site) {
        unsigned char *pairs = BHF_CMP_PAIRS(site);
        if (*pairs >= BHF_CMP_PER_SITE) return;
        ++*pairs;
    }
    bhf_cmp_seen[h % BHF_CMP_SEEN] = h;
    need = (8u + la + lb + 3u) & ~3u;
    BHF_MEMCPY(&used, m + 4, 4);
    used &= ~BHF_CMP_RECORDS;
    if (used > BHF_CMP_BYTES - BHF_CMP_HDR || need > BHF_CMP_BYTES - BHF_CMP_HDR - used) return;
    r = m + BHF_CMP_HDR + used;
    BHF_MEMCPY(r, &site, 4);
    r[4] = (unsigned char)flags;
    r[5] = (unsigned char)la;
    r[6] = (unsigned char)lb;
    r[7] = 0;
    for (i = 0; i < la; i++) r[8 + i] = a[i];
    for (i = 0; i < lb; i++) r[8 + la + i] = b[i];
    used = (used + need) | BHF_CMP_RECORDS;
    BHF_MEMCPY(m + 4, &used, 4);
}
BHF_NOCOV static void bhf_cmp_int(uint64_t a, uint64_t b, unsigned width, unsigned flags,
                                  const void *pc) {
    unsigned char ab[8], bb[8];
    const uint32_t site = BHF_CMP_SITE(pc);
    unsigned i;
    if (BHF_CMP_FULL(pc)) return;
    /* Equal operands are solved. A zero is found all over an input, so a
     * comparison with one is recorded only for a value of more than one byte,
     * which no small edit makes from it. */
    if (a == b || ((a == 0 || b == 0) && (a | b) <= 0xffu)) return;
    /* Two addresses are no input. */
    if (width >= 8 && BHF_CMP_ADDRESS(a) && BHF_CMP_ADDRESS(b) &&
        (a > b ? a - b : b - a) < ((uint64_t)1 << 32)) return;
    if (width > 8) width = 8;
    for (i = 0; i < width; i++) {
        ab[i] = (unsigned char)(a >> (8 * i));
        bb[i] = (unsigned char)(b >> (8 * i));
    }
    bhf_cmp_push(site ? site : 1u, BHF_CMP_IS_INT | flags, ab, width, bb, width);
}
BHF_NOCOV static void bhf_cmp_buf(const unsigned char *s1, const unsigned char *s2, size_t size,
                                  int stop_at_nul, int result) {
    unsigned n = size > BHF_CMP_OPMAX ? BHF_CMP_OPMAX : (unsigned)size;
    unsigned la, lb;
    if (result == 0 || !s1 || !s2 || BHF_IN_SHIM()) return;
    la = bhf_ev_len(s1, n, stop_at_nul);
    lb = bhf_ev_len(s2, n, stop_at_nul);
    if (la == 0 && lb == 0) return;
    bhf_cmp_push(0, 0, s1, la, s2, lb);
}

/* Value-profile token log (#398) in BHF_VP_SHM: [u32 cursor][ {u8 len}{len bytes} ... ],
 * each token once. */
#define BHF_VP_BYTES (1u << 16)
#define BHF_VP_OPMAX 32u
#define BHF_VP_TOKENS 4096u
static unsigned char *bhf_vp_map = 0;
/* The tokens in the log, each at the first free place from where its hash puts
 * it; at most half of the places are taken. `bhf_vp_known` is how much of the log
 * is in here: another process may have written to it, such as the one whose place
 * this one took. */
static uint64_t bhf_vp_seen[2 * BHF_VP_TOKENS];
static unsigned bhf_vp_count = 0;
static uint32_t bhf_vp_known = 0;
BHF_NOCOV static void bhf_vp_open(void) {
    if (bhf_vp_map) return;
    const char *p = getenv("BHF_VP_SHM");
    if (!p || !*p) return;
    void *m = bhf_map_shared(p, BHF_VP_BYTES);
    if (m) bhf_vp_map = (unsigned char *)m;
}
BHF_NOCOV static uint32_t bhf_vp_cursor(void) {
    uint32_t cursor;
    BHF_MEMCPY(&cursor, bhf_vp_map, 4);
    return cursor < BHF_VP_BYTES - 4u ? cursor : BHF_VP_BYTES - 4u;
}
/* Whether the log takes no more: it only grows. */
BHF_NOCOV static int bhf_vp_full(void) {
    return bhf_vp_count >= BHF_VP_TOKENS ||
           bhf_vp_cursor() + 4u + 1u + BHF_VP_OPMAX > BHF_VP_BYTES;
}
/* Note a token as known; whether it was not. */
BHF_NOCOV static int bhf_vp_note(const unsigned char *data, unsigned len) {
    uint64_t hash = len;
    unsigned at;
    for (unsigned i = 0; i < len; i++) hash = (hash ^ data[i]) * 1099511628211ull;
    hash = (hash ^ (hash >> 32)) * 0x9e3779b97f4a7c15ull | 1u;
    at = (unsigned)(hash >> 40) % (2 * BHF_VP_TOKENS);
    for (; bhf_vp_seen[at]; at = (at + 1) % (2 * BHF_VP_TOKENS))
        if (bhf_vp_seen[at] == hash) return 0;
    if (bhf_vp_count >= BHF_VP_TOKENS) return 0;
    bhf_vp_seen[at] = hash;
    bhf_vp_count++;
    return 1;
}
/* Take in what others have written to the log. */
BHF_NOCOV static void bhf_vp_catch_up(void) {
    const uint32_t cursor = bhf_vp_cursor();
    const unsigned char *log = bhf_vp_map + 4;
    while (bhf_vp_known < cursor) {
        const unsigned len = log[bhf_vp_known];
        if (len == 0 || len > BHF_VP_OPMAX || bhf_vp_known + 1u + len > cursor) break;
        bhf_vp_note(log + bhf_vp_known + 1, len);
        bhf_vp_known += 1u + len;
    }
    bhf_vp_known = cursor;
}
BHF_NOCOV static void bhf_vp_add(const unsigned char *data, unsigned len) {
    unsigned char any = 0, *to;
    uint32_t cursor;
    if (!bhf_vp_map || len == 0 || len > BHF_VP_OPMAX || bhf_vp_full()) return;
    /* Zeros are everywhere, and no use as a token. */
    for (unsigned i = 0; i < len; i++) any |= data[i];
    if (!any || !bhf_vp_note(data, len)) return;
    cursor = bhf_vp_cursor();
    to = bhf_vp_map + 4 + cursor;
    to[0] = (unsigned char)len;
    for (unsigned i = 0; i < len; i++) to[1 + i] = data[i];
    cursor += 1u + len;
    BHF_MEMCPY(bhf_vp_map, &cursor, 4);
    bhf_vp_known = cursor;
}
/* A constant the target compares with, as the tokens a file could hold it in:
 * its bytes in both orders, without the zeros a wide comparison pads it with.
 * The other side of the comparison is no token: it is a pointer, a counter or
 * a length far more often than it is input. Nor is a constant of at most 0xff
 * in a wider comparison, or one just below zero: loop bounds, flags and error
 * codes. */
BHF_NOCOV static void bhf_vp_constant(uint64_t value, unsigned width) {
    unsigned char little[8], big[8];
    uint64_t ones;
    unsigned i, len = 0;
    if (width > 8) width = 8;
    ones = width >= 8 ? ~(uint64_t)0 : (((uint64_t)1 << (8 * width)) - 1);
    value &= ones;
    if (width > 1 && (value <= 0xffu || value > ones - 0x100u)) return;
    while (len < width && (value >> (8 * len))) {
        little[len] = (unsigned char)(value >> (8 * len));
        len++;
    }
    bhf_vp_add(little, len);
    if (len < 2) return;
    for (i = 0; i < len; i++) big[i] = little[len - 1 - i];
    bhf_vp_add(big, len);
}
/* Whether the constant, or the table of them, that the comparison at `pc` always
 * has was noted: what is in the log stays there. */
#define BHF_VP_PLACES 4096u
static uint64_t bhf_vp_noted[BHF_VP_PLACES];
#define BHF_VP_PLACE(pc) (&bhf_vp_noted[(uint32_t)((uintptr_t)(pc) * 2654435761u) >> 20])
#define BHF_VP_KEY(pc, constant) \
    (((uint64_t)(uintptr_t)(pc) ^ ((uint64_t)(constant) * 0x9e3779b97f4a7c15ull)) | 1u)
#define BHF_VP_NOTED(pc, constant) (*BHF_VP_PLACE(pc) == BHF_VP_KEY(pc, constant))

/* Set what the hooks record for the next input. The token log and the
 * JSONL log learn what the target compares with, and an input that reaches no
 * new code meets no new comparison: in the engine's loop they are written for
 * the inputs the engine arms the ring for, one run of each entry it keeps. */
static void bhf_calls_put(int back);
BHF_NOCOV static void bhf_cmp_refresh(void) {
    int armed = bhf_cmp_armed();
    int learning = armed || !bhf_framed || !bhf_cmp_map;
    unsigned on = 0;
    if (bhf_ev_map) on |= BHF_CMP_ON_EVIDENCE;
    if (armed) {
        on |= BHF_CMP_ON_RING;
        bhf_cmp_begin();
    }
    if (bhf_cmpp_map) on |= BHF_CMP_ON_PROGRESS;
    if (learning && bhf_vp_map) {
        bhf_vp_catch_up();
        if (!bhf_vp_full()) on |= BHF_CMP_ON_TOKENS;
    }
    if (learning && bhf_cmplog_fd >= 0) on |= BHF_CMP_ON_LOG;
    bhf_cmp_on = on;
    bhf_calls_put(on != 0);
}

/* The instrumented modules (the program and its libraries). Each registers its
 * guards or its counters when it is loaded, and its edges get the next numbers.
 * A library that is loaded again gets the numbers it had: a target that loads a
 * plug-in for every input would otherwise reach edges never seen before with
 * each of them. */
#define BHF_MODULES 1024u
struct bhf_module {
    uint64_t key;            /* the object's path and the array's place in it; 0 if not known */
    unsigned char *counters; /* its inline counters; NULL for guards, or once it is unloaded */
    uint32_t base;           /* its edges are numbered base + 1 ... base + edges */
    uint32_t edges;
    int library;             /* it can be unloaded */
};
static struct bhf_module bhf_modules[BHF_MODULES];
static unsigned bhf_module_count = 0;
static unsigned bhf_counter_modules = 0;
static unsigned bhf_counter_libraries = 0;
BHF_NOCOV static uint64_t bhf_module_key(const void *array, int *library) {
    struct bhf_object object;
    uint64_t key;
    bhf_object_of(array, &object);
    if (library) *library = object.name != 0 && !object.program;
    if (!object.name) return 0;
    key = (object.name ^ (uint64_t)(object.at - object.load)) * 0x9e3779b97f4a7c15ull;
    return key ? key : 1;
}
#if defined(__linux__)
BHF_NOCOV static int bhf_unloads_read(struct dl_phdr_info *info, size_t size, void *data) {
    if (size >= offsetof(struct dl_phdr_info, dlpi_subs) + sizeof info->dlpi_subs)
        *(unsigned long long *)data = (unsigned long long)info->dlpi_subs;
    return 1;
}
#endif
/* Forget the counters of the libraries that were unloaded: their memory is
 * gone, or something else's. (On Windows the loader says so: bhf_on_dll.) */
BHF_NOCOV static void bhf_modules_check(void) {
    if (!bhf_counter_libraries) return;
#if defined(__linux__)
    static unsigned long long known = 0;
    unsigned long long unloads = 0;
    unsigned i;
    dl_iterate_phdr(bhf_unloads_read, &unloads);
    if (unloads == known) return;
    known = unloads;
    for (i = 0; i < bhf_module_count; i++) {
        struct bhf_module *module = &bhf_modules[i];
        if (module->library && module->counters
            && bhf_module_key(module->counters, 0) != module->key)
            module->counters = 0;
    }
#endif
}
/* Where the numbers of a library's edges begin. The processes of a run, each of
 * which goes on where the last one ended, share the maps: one that loads its
 * plug-ins in another order gives the same edge the same number. The first to
 * load a library writes it down. */
struct bhf_library {
    uint64_t key;
    uint32_t base;
    uint32_t edges;
};
struct bhf_libraries {
    uint32_t next; /* no library's numbers begin here or later */
    uint32_t count;
    uint64_t unused;
    struct bhf_library known[(BHF_SEEN_CLASSES - BHF_SEEN_LIBRARIES) / 16u - 1u];
};
BHF_NOCOV static uint32_t bhf_library_base(uint64_t key, uint32_t edges) {
    const uint32_t most = (BHF_SEEN_CLASSES - BHF_SEEN_LIBRARIES) / 16u - 1u;
    struct bhf_libraries *libraries;
    struct bhf_library *added;
    uint32_t base = bhf_cov_next, i;
    bhf_seen_open();
    if (!bhf_seen) return base;
    libraries = (struct bhf_libraries *)((char *)bhf_seen + BHF_SEEN_LIBRARIES);
    for (i = 0; i < libraries->count && i < most; i++)
        if (libraries->known[i].key == key && libraries->known[i].edges == edges)
            return libraries->known[i].base;
    if (libraries->next > base) base = libraries->next;
    if (i == most) return base;
    added = &libraries->known[i];
    added->key = key;
    added->base = base;
    added->edges = edges;
    libraries->next = base + edges;
    libraries->count = i + 1;
    return base;
}
/* The module whose guards or counters `array` holds, numbered now unless it was
 * before. NULL past BHF_MODULES of them. */
BHF_NOCOV static struct bhf_module *bhf_module_of(const void *array, size_t edges, int counters) {
    struct bhf_module *module;
    int library = 0;
    uint64_t key = bhf_module_key(array, &library);
    unsigned i;
    if (counters) bhf_modules_check();
    for (i = 0; i < bhf_module_count; i++) {
        module = &bhf_modules[i];
        if (counters && module->counters == (const unsigned char *)array) return module;
        if (!key || module->key != key || module->edges != edges) continue;
        /* Loaded twice at the same time (dlmopen): two modules. */
        if (counters && module->counters) continue;
        return module;
    }
    if (bhf_module_count == BHF_MODULES) return 0;
    module = &bhf_modules[bhf_module_count];
    module->key = key;
    module->base = library && key ? bhf_library_base(key, (uint32_t)edges) : bhf_cov_next;
    module->edges = (uint32_t)edges;
    module->library = library;
    if (module->base + module->edges > bhf_cov_next) bhf_cov_next = module->base + module->edges;
    bhf_module_count++;
    if (counters) {
        bhf_counter_modules++;
        if (library) bhf_counter_libraries++;
    }
    return module;
}
BHF_NOCOV static void bhf_maps_open(void) {
    bhf_cov_open();
    bhf_cov_cnt_open();
    bhf_cov_extent_publish();
    bhf_seen_open();
    bhf_stack_open();
    bhf_cmp_open();
    bhf_cmpp_open();
    bhf_ev_open();
}

/* Whether the driver learns of a library that is unloaded, before it reads the
 * counters again that were the library's. */
#if defined(_WIN32)
static int bhf_unloads_told(void);
#define BHF_UNLOADS_KNOWN() bhf_unloads_told()
#else
#define BHF_UNLOADS_KNOWN() 1
#endif
/* Inline 8-bit counters (`-fsanitize-coverage=inline-8bit-counters`): the
 * instrumented code increments one byte per edge itself, which costs a target a
 * fraction of what a call per edge does. The counters are the module's own
 * memory: they are added to the edge and hit-count maps, and cleared, after
 * each input, and once more when the process ends in the middle of one
 * (bhf_at_end). */
static void bhf_libraries_wrap(const void *only);
BHF_NOCOV BHF_EXPORT void __sanitizer_cov_8bit_counters_init(unsigned char *start, unsigned char *stop) {
    struct bhf_module *module;
    if (start == stop) return;
    bhf_libraries_wrap(start);
    module = bhf_module_of(start, (size_t)(stop - start), 1);
    if (!module || module->counters == start) return;
    if (module->library && !BHF_UNLOADS_KNOWN()) return;
    module->counters = start;
    bhf_maps_open();
}
/* Add a module's counters to the maps, and clear them unless the process is
 * ending. Most of a target's edges are not reached by any one input, so the
 * counters are read 64 at a time. */
BHF_UNCHECKED static void bhf_c8_fold(const struct bhf_module *module, int clear) {
    unsigned char *cov = bhf_cov_map, *counts = bhf_cov_cnt_map;
    unsigned char *p = module->counters, *stop = p + module->edges;
    const uint32_t mask = bhf_cov_mask;
    uint32_t edge = module->base + 1u;
    if (bhf_seen) *bhf_seen = BHF_SEEN_WRITTEN;
    while (p < stop) {
        size_t left = (size_t)(stop - p);
        unsigned step = left < 8 ? (unsigned)left : 8u, i;
        if (left >= 64) {
            uint64_t w[8];
            BHF_MEMCPY(w, p, 64);
            if ((w[0] | w[1] | w[2] | w[3] | w[4] | w[5] | w[6] | w[7]) == 0) {
                p += 64;
                edge += 64;
                continue;
            }
        }
        if (step == 8) {
            uint64_t word;
            BHF_MEMCPY(&word, p, 8);
            if (word == 0) {
                p += 8;
                edge += 8;
                continue;
            }
        }
        for (i = 0; i < step; i++) {
            unsigned hits = p[i];
            uint32_t slot;
            if (!hits) continue;
            if (clear) p[i] = 0;
            slot = (edge + i) & mask;
            if (cov && !cov[slot]) cov[slot] = 1;
            if (counts) {
                hits += counts[slot];
                counts[slot] = (unsigned char)(hits > 255 ? 255 : hits);
            }
        }
        p += step;
        edge += step;
    }
}
/* Whether there is a map to add the counters to: not in a run of one input, which
 * is looked at for how it ends. */
BHF_NOCOV static int bhf_cov_wanted(void) { return bhf_cov_map || bhf_cov_cnt_map; }
BHF_NOCOV static void bhf_c8_flush(void) {
    unsigned i;
    if (!bhf_counter_modules || !bhf_cov_wanted()) return;
    bhf_modules_check();
    for (i = 0; i < bhf_module_count; i++)
        if (bhf_modules[i].counters) bhf_c8_fold(&bhf_modules[i], 1);
}
#if defined(_WIN32)
/* What the loader tells of a DLL, as LdrRegisterDllNotification() is documented:
 * no header has it. */
struct bhf_dll_notice {
    ULONG flags;
    const void *path, *name;
    void *base;
    ULONG size;
};
#define BHF_DLL_UNLOADED 2u
typedef void(NTAPI *bhf_dll_callback)(ULONG what, const struct bhf_dll_notice *dll, void *context);
typedef LONG(NTAPI *bhf_dll_register)(ULONG flags, bhf_dll_callback told, void *context, void **cookie);
/* A DLL goes, and its counters with it: add them to the maps now. Whether it is
 * still mapped then is not documented, so that is asked. */
BHF_NOCOV static void NTAPI bhf_on_dll(ULONG what, const struct bhf_dll_notice *dll, void *context) {
    unsigned i;
    (void)context;
    if (what != BHF_DLL_UNLOADED) return;
    for (i = 0; i < bhf_module_count; i++) {
        struct bhf_module *module = &bhf_modules[i];
        MEMORY_BASIC_INFORMATION memory;
        if (!module->counters || (uintptr_t)module->counters - (uintptr_t)dll->base >= dll->size)
            continue;
        if (bhf_cov_wanted() && VirtualQuery(module->counters, &memory, sizeof memory)
            && memory.State == MEM_COMMIT)
            bhf_c8_fold(module, 1);
        module->counters = 0;
    }
}
/* Whether the loader tells the driver of a DLL that it unloads. */
BHF_NOCOV static int bhf_unloads_told(void) {
    static int told = -1;
    if (told < 0) {
        void *cookie;
        bhf_dll_register ask = (bhf_dll_register)(void (*)(void))GetProcAddress(
            GetModuleHandleA("ntdll.dll"), "LdrRegisterDllNotification");
        told = ask && ask(0, bhf_on_dll, NULL, &cookie) == 0;
    }
    return told;
}
#endif
/* An input is running, or the target's own start-up is. */
static volatile int bhf_input_running = 1;
#if defined(__linux__)
/* Whether every page of a library's counters is still mapped. */
BHF_NOCOV static int bhf_c8_mapped(const struct bhf_module *module) {
    uintptr_t at = (uintptr_t)module->counters & ~(uintptr_t)4095;
    uintptr_t end = (uintptr_t)module->counters + module->edges;
    unsigned char resident;
    for (; at < end; at += 4096)
        if (mincore((void *)at, 1, &resident) != 0) return 0;
    return 1;
}
#include <sys/prctl.h>
#include <sys/syscall.h>
/* This process's number, and what else the driver asks the system for itself
 * (bhf_now_ms and the functions beside it). By system call: the runtrace shim,
 * preloaded into the target's process, stands in for the libc functions, with
 * numbers and a clock that are the same in every run, memory that no process
 * shares, and a record of the files the target opens and closes. */
BHF_NOCOV static pid_t bhf_pid(void) { return (pid_t)syscall(SYS_getpid); }
BHF_NOCOV static int bhf_open_own(const char *path, int flags) {
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags | O_CLOEXEC, 0);
}
BHF_NOCOV static void bhf_close_own(int fd) { syscall(SYS_close, fd); }
#include <errno.h>
#include <sys/file.h>
/* The files of a target that takes the path of one, in memory where the host has
 * a place for that: a file on a disk takes longer to make than most targets take
 * to read it. A process has a directory of its own for them, and a lock on it for
 * as long as it lives. What the target leaves in there goes when its input is
 * done, and what a process that died in one leaves when the next takes the
 * directory over. Each input has a name of its own, since a target can remember
 * by name what it has read. */
static char bhf_files_dir[40];
static pid_t bhf_files_pid = 0;
static unsigned bhf_files_made = 0;
/* Whether the input under way has one. */
static int bhf_files_used = 0;
BHF_NOCOV static int bhf_files_take(const char *root) {
    unsigned n;
    for (n = 0; n < 256; n++) {
        struct stat dir;
        int fd;
        snprintf(bhf_files_dir, sizeof bhf_files_dir, "%s/bhf_in-%lu-%03u", root,
                 (unsigned long)getuid(), n);
        if (syscall(SYS_mkdirat, AT_FDCWD, bhf_files_dir, 0700) != 0 && errno != EEXIST) return 0;
        fd = bhf_open_own(bhf_files_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (fd < 0) continue;
        if (fstat(fd, &dir) == 0 && dir.st_uid == getuid()
            && syscall(SYS_flock, fd, LOCK_EX | LOCK_NB) == 0)
            return 1; /* and the descriptor stays open */
        bhf_close_own(fd);
    }
    return 0;
}
/* Remove what is in the directory `dir`: that of the inputs, `top`, or one in it.
 * To empty one in it moves those that are in there up, where their turn comes, so
 * that a tree of any depth takes no more stack and descriptors than a flat one.
 * How many of those in `top` were emptied. */
BHF_NOCOV static unsigned bhf_files_unlink(int top, int dir) {
    static union {
        uint64_t aligned;
        char bytes[4096];
    } lists[2];
    static unsigned moved = 0;
    char *list = lists[dir != top].bytes;
    unsigned emptied = 0;
    long size, at;
    while ((size = syscall(SYS_getdents64, dir, list, sizeof lists[0].bytes)) > 0) {
        for (at = 0; at < size;) {
            /* An entry: 16 bytes, its length, a byte for its kind, the name. */
            const char *name = list + at + 19;
            char up[16];
            unsigned short length;
            int inner;
            memcpy(&length, list + at + 16, sizeof length);
            at += length;
            if (!strcmp(name, ".") || !strcmp(name, "..")
                || syscall(SYS_unlinkat, dir, name, 0) == 0
                || syscall(SYS_unlinkat, dir, name, AT_REMOVEDIR) == 0)
                continue;
            /* A target can give a directory a mode that keeps its owner out. */
            syscall(SYS_fchmodat, dir, name, 0700);
            if (dir != top) {
                snprintf(up, sizeof up, "up-%08x", moved++);
#ifdef SYS_renameat
                syscall(SYS_renameat, dir, name, top, up);
#else
                syscall(SYS_renameat2, dir, name, top, up, 0);
#endif
                continue;
            }
            inner = (int)syscall(SYS_openat, top, name,
                                 O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
            if (inner < 0) continue;
            bhf_files_unlink(top, inner);
            bhf_close_own(inner);
            emptied += syscall(SYS_unlinkat, top, name, AT_REMOVEDIR) == 0;
        }
    }
    return emptied;
}
BHF_NOCOV static void bhf_files_empty(void) {
    unsigned rounds, emptied = 1;
    /* Each goes one directory deeper. A process that the target left running can
     * make new ones for ever. */
    for (rounds = 0; emptied && rounds < 4096; rounds++) {
        int top = bhf_open_own(bhf_files_dir, O_RDONLY | O_DIRECTORY);
        if (top < 0) return;
        emptied = bhf_files_unlink(top, top);
        bhf_close_own(top);
    }
}
/* The input is done. */
#define BHF_FILES_END() do { \
    if (bhf_files_used) bhf_files_empty(); \
    bhf_files_used = 0; \
} while (0)
/* A new file of these bytes, and its name in the `room` bytes at `path`: what
 * bhf_make_tempfile (bhf_decode.h) has where a harness is built with this driver.
 * NULL when it cannot be made. */
BHF_NOCOV const char *bhf_driver_tempfile(const uint8_t *data, size_t size, char *path,
                                          size_t room) {
    size_t written = 0;
    int fd;
    if (bhf_files_pid != bhf_pid()) {
        if (!bhf_files_take("/dev/shm") && !bhf_files_take("/tmp")) return NULL;
        bhf_files_pid = bhf_pid();
        bhf_files_empty();
    }
    bhf_files_used = 1;
    snprintf(path, room, "%s/%08x", bhf_files_dir, bhf_files_made++);
    fd = (int)syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return NULL;
    while (written < size) {
        long now = syscall(SYS_write, fd, data + written, size - written);
        if (now <= 0) break;
        written += (size_t)now;
    }
    bhf_close_own(fd);
    if (written == size) return path;
    syscall(SYS_unlinkat, AT_FDCWD, path, 0);
    return NULL;
}
/* What the zygote (below) knows of the process that runs one input after
 * another for it; NULL in every other process. */
struct bhf_watch {
    volatile uint32_t started; /* when the input under way was, in ms; 0 between two */
    volatile uint32_t done;    /* the inputs it ran */
    volatile uint32_t exited;  /* the target called exit() or _exit() */
    volatile uint32_t renewed; /* it ended itself, for another one to go on */
    volatile uint32_t held;    /* it was seen to hold more than this, in MiB; or 0 */
    volatile uint32_t kept;    /* the input that called exit() left blocks on the heap */
};
static struct bhf_watch *bhf_watched = 0;
static pid_t bhf_watched_pid = 0;
#define BHF_WATCH_BEGIN(now) do { \
    if (bhf_watched) bhf_watched->started = (now) ? (now) : 1; \
} while (0)
#define BHF_WATCH_END() do { \
    if (bhf_watched) { \
        bhf_watched->started = 0; \
        bhf_watched->done++; \
    } \
} while (0)
/* The input under way runs in a child of its own (bhf_run_framed): how that ends is
 * what is to be known. Once it has, and it was no end but of the child, nothing is. */
extern void __sanitizer_set_report_fd(void *fd) __attribute__((weak));
/* Where the zygote reads the report of a persistent process; -1 where it does not. */
static int bhf_report_fd = -1;
BHF_NOCOV static void bhf_watch_child(void) {
    bhf_watched_pid = bhf_pid();
    /* A sanitizer writes its report to a file of its own in a process other than the
     * one it was told this in. */
    if (bhf_report_fd >= 0 && __sanitizer_set_report_fd)
        __sanitizer_set_report_fd((void *)(uintptr_t)bhf_report_fd);
}
#define BHF_WATCH_CHILD() bhf_watch_child()
#define BHF_WATCH_CHILD_DONE() do { \
    if (bhf_watched) bhf_watched->exited = bhf_watched->kept = 0; \
} while (0)
/* End this process as such a child did. What _exit() goes through here (__wrap__exit)
 * would have it that the target called that, and a crash is no crash then. */
#define BHF_END_AS_CHILD(code) syscall(SYS_exit_group, code)
/* A process of the target's own, forked or vforked, that ends does not count. */
BHF_NOCOV static void bhf_watch_exit(int exited) {
    if (bhf_watched && bhf_watched->started && bhf_pid() == bhf_watched_pid)
        bhf_watched->exited = (uint32_t)exited;
}
/* The process is ending: if that is in the middle of an input, what it reached
 * so far is still only in the counters. Runs in a signal handler and under a
 * sanitizer's report, so it takes no lock (bhf_modules_check does) and leaves
 * the counters as they are. */
BHF_NOCOV static void bhf_at_end(void) {
    /* By process: a vfork() child that ends writes to its parent's memory. */
    static volatile pid_t ended = 0;
    unsigned i;
    if (!bhf_counter_modules || !bhf_cov_wanted() || (bhf_framed && !bhf_input_running)
        || ended == bhf_pid())
        return;
    ended = bhf_pid();
    for (i = 0; i < bhf_module_count; i++) {
        const struct bhf_module *module = &bhf_modules[i];
        if (module->counters && (!module->library || bhf_c8_mapped(module)))
            bhf_c8_fold(module, 0);
    }
}
#define BHF_AT_END() do { \
    bhf_watch_exit(1); \
    bhf_at_end(); \
} while (0)
BHF_NOCOV static unsigned char bhf_heap_answer(void);
/* exit(), which is where a process of its own would be looked at for leaks: one that
 * runs input after input says instead whether this one may have lost a block. */
__attribute__((destructor)) BHF_NOCOV static void bhf_at_exit(void) {
    if (bhf_watched && bhf_watched->started && bhf_pid() == bhf_watched_pid)
        bhf_watched->kept = bhf_heap_answer() != 1;
    BHF_AT_END();
}
/* Whether a crash may dump core. Where the kernel hands a dump to a program
 * (Ubuntu's apport, systemd-coredump) one takes a tenth of a second or more,
 * whatever RLIMIT_CORE says: most of the time of a run that aborts, and bhf
 * reads the report, never the dump. */
static int bhf_dumps_core = 1;
/* The process is about to die of a signal. Not said before then: one that may
 * not be dumped cannot open its own /proc/self/environ or mem either. */
BHF_NOCOV static void bhf_on_crash(void) {
    bhf_at_end();
    if (!bhf_dumps_core) prctl(PR_SET_DUMPABLE, 0);
}
/* A sanitizer's report ends the process, in an exit handler too. */
BHF_NOCOV static void bhf_on_death(void) {
    bhf_watch_exit(0);
    bhf_on_crash();
}
/* An abort(), or a trap, no sanitizer reports. The signal still ends the
 * process: raised again here, it is delivered with its default action as the
 * handler returns. */
BHF_NOCOV static void bhf_on_abort(int sig) {
    bhf_on_crash();
    raise(sig);
}
extern void __sanitizer_set_death_callback(void (*callback)(void)) __attribute__((weak));
/* See the ends a run of the target can come to that return nothing: a
 * sanitizer's report, abort(), exit() (the destructor above) and _exit()
 * (__wrap__exit below), in the program and in its libraries. */
BHF_NOCOV static void bhf_ends_install(void) {
    static const int signals[] = {SIGABRT, SIGILL, SIGTRAP};
    struct sigaction action, previous;
    unsigned i;
    bhf_libraries_wrap(NULL);
    if (__sanitizer_set_death_callback) __sanitizer_set_death_callback(bhf_on_death);
    if (!bhf_counter_modules && bhf_dumps_core) return;
    memset(&action, 0, sizeof action);
    action.sa_handler = bhf_on_abort;
    action.sa_flags = SA_RESETHAND;
    sigemptyset(&action.sa_mask);
    bhf_stored(&action, sizeof action);
    for (i = 0; i < sizeof signals / sizeof signals[0]; i++) {
        if (sigaction(signals[i], NULL, &previous) != 0 || (previous.sa_flags & SA_SIGINFO)
            || previous.sa_handler != SIG_DFL)
            continue;
        sigaction(signals[i], &action, NULL);
    }
}
#define BHF_ENDS_INSTALL() bhf_ends_install()
#else
#define BHF_AT_END() ((void)0)
#if defined(_WIN32)
/* The process is ending: if that is in the middle of an input, what it reached
 * so far is still only in the counters. */
BHF_NOCOV static void bhf_at_end(void) {
    static volatile int ended = 0;
    unsigned i;
    if (ended || !bhf_counter_modules || !bhf_cov_wanted() || (bhf_framed && !bhf_input_running))
        return;
    ended = 1;
    for (i = 0; i < bhf_module_count; i++)
        if (bhf_modules[i].counters) bhf_c8_fold(&bhf_modules[i], 0);
}
BHF_NOCOV static void __cdecl bhf_on_exit(void) { bhf_at_end(); }
/* abort() ends the process when this returns. */
BHF_NOCOV static void __cdecl bhf_on_abort(int sig) {
    (void)sig;
    bhf_at_end();
}
#if defined(_MSC_VER)
/* _exit() and ExitProcess() tell nobody in the program but the callbacks that it
 * has for the storage of its threads, which are the pointers in this section. */
BHF_NOCOV static void NTAPI bhf_on_detach(PVOID module, DWORD reason, PVOID reserved) {
    (void)module;
    (void)reserved;
    if (reason == DLL_PROCESS_DETACH) bhf_at_end();
}
#if defined(_WIN64)
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:bhf_detach_callback")
#pragma const_seg(".CRT$XLF")
extern const PIMAGE_TLS_CALLBACK bhf_detach_callback;
const PIMAGE_TLS_CALLBACK bhf_detach_callback = bhf_on_detach;
#pragma const_seg()
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_bhf_detach_callback")
#pragma data_seg(".CRT$XLF")
PIMAGE_TLS_CALLBACK bhf_detach_callback = bhf_on_detach;
#pragma data_seg()
#endif
#endif
/* A function of the system library, by a type for it: some headers know it by
 * another name, which needs another library to link. */
#define BHF_KERNEL32(type, name) \
    ((type)(void (*)(void))GetProcAddress(GetModuleHandleA("kernel32.dll"), name))
typedef BOOL(WINAPI *bhf_list_modules)(HANDLE process, HMODULE *modules, DWORD size, DWORD *bytes);
typedef void(__cdecl *bhf_set_callback)(void(__cdecl *callback)(void));
/* See the ends a run of the target can come to that return nothing: a
 * sanitizer's report, abort() and exit(). (bhf_win_unhandled sees an exception that
 * nobody handles.) The sanitizer's runtime is a library, or part of the program,
 * and is looked for by what it exports: a build without one must link too. */
BHF_NOCOV static void bhf_ends_install(void) {
    HMODULE modules[256];
    DWORD bytes = 0, i;
    void(__cdecl * previous)(int);
    bhf_list_modules list;
    if (!bhf_counter_modules) return;
    atexit(bhf_on_exit);
    previous = signal(SIGABRT, bhf_on_abort);
    if (previous != SIG_DFL) signal(SIGABRT, previous);
    list = BHF_KERNEL32(bhf_list_modules, "K32EnumProcessModules");
    if (!list || !list(GetCurrentProcess(), modules, sizeof modules, &bytes)) return;
    for (i = 0; i < bytes / sizeof modules[0] && i < sizeof modules / sizeof modules[0]; i++) {
        bhf_set_callback set = (bhf_set_callback)(void (*)(void))GetProcAddress(
            modules[i], "__sanitizer_set_death_callback");
        if (set) set(bhf_on_exit);
    }
}
#define BHF_ENDS_INSTALL() bhf_ends_install()
#else
#define BHF_ENDS_INSTALL() ((void)0)
#endif
/* No shim there. */
#define bhf_pid getpid
#define bhf_open_own bhf_open
#define bhf_close_own bhf_close
#define BHF_FILES_END() ((void)0)
#endif

BHF_NOCOV void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    struct bhf_module *module;
    uint32_t edge, *x;
    if (start == stop || *start) return;
    module = bhf_module_of(start, (size_t)(stop - start), 0);
    if (!module) return;
    edge = module->base;
    for (x = start; x < stop; x++) *x = ++edge;
    bhf_maps_open();
}
BHF_NOCOV void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    /* Read once: a store to a map could be to the guard, for all the
     * compiler knows, and it would load the guard again after each. */
    uint32_t edge = *guard;
    unsigned char *counts;
    if (!edge || !bhf_cov_map) return;
    if (bhf_stack_map) BHF_STACK_NOTE();
    edge &= bhf_cov_mask;
    bhf_cov_map[edge] = 1;
    counts = bhf_cov_cnt_map;
    if (counts) {
        unsigned hits = counts[edge] + 1u;
        counts[edge] = (unsigned char)(hits - (hits >> 8));
    }
}
/* GCC has no `trace-pc-guard`; GCC-family builds instrument with
 * `-fsanitize-coverage=trace-pc`, which calls this guard-less hook at each edge.
 * Hash the return address into the SAME bitmap the guard path fills so the
 * engine's coverage reader stays platform-agnostic. The address is taken from
 * where its object is loaded: a position-independent program is loaded
 * somewhere else in every process, and the raw address gave each restart of the
 * harness a set of edges the campaign had never seen. */
#define BHF_PC_OBJECTS 64u
static struct bhf_object bhf_pc_objects[BHF_PC_OBJECTS];
static unsigned bhf_pc_object_count = 0;
BHF_COLD BHF_NOCOV static uintptr_t bhf_pc_place_new(uintptr_t pc) {
    struct bhf_object object;
    bhf_object_of((const void *)pc, &object);
    if (!object.name) return pc - (uintptr_t)&bhf_cov_open;
    if (bhf_pc_object_count < BHF_PC_OBJECTS) {
        bhf_pc_objects[bhf_pc_object_count] = object;
        bhf_pc_object_count++;
    }
    return (pc - object.load) ^ (uintptr_t)object.name;
}
BHF_NOCOV static uintptr_t bhf_pc_place(uintptr_t pc) {
    unsigned i;
    for (i = 0; i < bhf_pc_object_count; i++) {
        const struct bhf_object *object = &bhf_pc_objects[i];
        if (pc >= object->load && pc < object->end)
            return (pc - object->load) ^ (uintptr_t)object->name;
    }
    return bhf_pc_place_new(pc);
}
BHF_NOCOV void __sanitizer_cov_trace_pc(void) {
    uint32_t h;
    if (!bhf_cov_map) return;
    if (!bhf_cov_hashed) {
        bhf_cov_hashed = 1;
        bhf_cov_extent_publish();
    }
    if (bhf_stack_map) BHF_STACK_NOTE();
    h = (uint32_t)bhf_pc_place((uintptr_t)BHF_RA) * 2654435761u;
    h = (h ^ (h >> 15)) & bhf_cov_mask;
    bhf_cov_map[h] = 1;
    if (bhf_cov_cnt_map && bhf_cov_cnt_map[h] != 255)
        bhf_cov_cnt_map[h]++;
}

/* The comparison hooks. `flags` says which operand is a compile-time constant
 * (BHF_EV_CONST_A or BHF_EV_CONST_B, the same bits as the ring's). */
BHF_COLD BHF_NOCOV static void bhf_cmp_record(unsigned kind, uint64_t a, uint64_t b,
                                              unsigned width, unsigned flags, const void *pc) {
    unsigned on = bhf_cmp_on;
    if (on & BHF_CMP_ON_EVIDENCE) bhf_ev_int(kind, a, b, width, flags, pc);
    if (on & BHF_CMP_ON_RING) bhf_cmp_int(a, b, width, flags, pc);
    if (on & BHF_CMP_ON_PROGRESS) bhf_cmpp_int(a, b, width, pc);
    if (flags & BHF_EV_CONST_A) {
        if ((on & BHF_CMP_ON_TOKENS) && !BHF_VP_NOTED(pc, a)) {
            bhf_vp_constant(a, width);
            *BHF_VP_PLACE(pc) = BHF_VP_KEY(pc, a);
        }
        if ((on & BHF_CMP_ON_LOG) && width > 1) bhf_cmplog_int(pc, a, width);
    }
}
/* Whether the comparison at `pc` has something to record: one in a loop comes
 * here again and again after its site has all the pairs it may have for this
 * input. */
#define BHF_CMP_WANTED(pc, has_constant, constant) \
    (BHF_RARE(bhf_cmp_on) \
     && ((bhf_cmp_on & ~(BHF_CMP_ON_RING | BHF_CMP_ON_TOKENS)) || !BHF_CMP_FULL(pc) \
         || ((bhf_cmp_on & BHF_CMP_ON_TOKENS) && (has_constant) && !BHF_VP_NOTED(pc, constant))))
#define BHF_CMP_HOOK(kind, a, b, width, flags) do { \
    BHF_CMP_STACK_NOTE(); \
    if (BHF_CMP_WANTED(BHF_RA, (flags) & BHF_EV_CONST_A, a)) \
        bhf_cmp_record((kind), (a), (b), (width), (flags), BHF_RA); \
} while (0)
BHF_NOCOV void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { BHF_CMP_HOOK(BHF_EV_INT, a, b, 1, 0); }
BHF_NOCOV void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { BHF_CMP_HOOK(BHF_EV_INT, a, b, 2, 0); }
BHF_NOCOV void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { BHF_CMP_HOOK(BHF_EV_INT, a, b, 4, 0); }
BHF_NOCOV void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { BHF_CMP_HOOK(BHF_EV_INT, a, b, 8, 0); }
/* Float/double comparison hooks (Fortran numeric code + float-heavy C/C++ emit
 * these under trace-cmp; missing them fails the link). Feed the bit patterns to
 * the same cmplog so a magic float/double constant stays learnable. */
BHF_NOCOV void __sanitizer_cov_trace_cmpf(float a, float b) {
    uint32_t ua, ub;
    BHF_CMP_STACK_NOTE();
    if (!BHF_RARE(bhf_cmp_on)) return;
    BHF_MEMCPY(&ua, &a, 4);
    BHF_MEMCPY(&ub, &b, 4);
    bhf_cmp_record(BHF_EV_FLOAT, ua, ub, 4, 0, BHF_RA);
}
BHF_NOCOV void __sanitizer_cov_trace_cmpd(double a, double b) {
    uint64_t ua, ub;
    BHF_CMP_STACK_NOTE();
    if (!BHF_RARE(bhf_cmp_on)) return;
    BHF_MEMCPY(&ua, &a, 8);
    BHF_MEMCPY(&ub, &b, 8);
    bhf_cmp_record(BHF_EV_DOUBLE, ua, ub, 8, 0, BHF_RA);
}
/* In a const_cmp callback the FIRST argument is the compile-time constant. */
BHF_NOCOV void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) { BHF_CMP_HOOK(BHF_EV_INT, a, b, 1, BHF_EV_CONST_A); }
BHF_NOCOV void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) { BHF_CMP_HOOK(BHF_EV_INT, a, b, 2, BHF_EV_CONST_A); }
BHF_NOCOV void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) { BHF_CMP_HOOK(BHF_EV_INT, a, b, 4, BHF_EV_CONST_A); }
BHF_NOCOV void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) { BHF_CMP_HOOK(BHF_EV_INT, a, b, 8, BHF_EV_CONST_A); }
BHF_COLD BHF_NOCOV static void bhf_cmp_record_switch(uint64_t val, const uint64_t *cases,
                                                     const void *pc) {
    uint64_t n = cases[0], i;
    unsigned len = (unsigned)(cases[1] / 8), on = bhf_cmp_on, full = 1;
    if (len < 1) len = 1;
    if (len > 8) len = 8;
    if ((on & BHF_CMP_ON_TOKENS) && !BHF_VP_NOTED(pc, (uintptr_t)cases)) {
        for (i = 0; i < n; i++) bhf_vp_constant(cases[2 + i], len);
        *BHF_VP_PLACE(pc) = BHF_VP_KEY(pc, (uintptr_t)cases);
    }
    for (i = 0; i < n && i < 64; i++) {
        uint64_t label = cases[2 + i];
        if (on & BHF_CMP_ON_EVIDENCE)
            bhf_ev_int(BHF_EV_SWITCH, val, label, len, BHF_EV_CONST_B, pc);
        /* Each label is a comparison of its own. */
        if (on & BHF_CMP_ON_RING) {
            const char *const site = (const char *)pc + ((i + 1) << 20);
            bhf_cmp_int(val, label, len, BHF_EV_CONST_B, site);
            full &= BHF_CMP_FULL(site);
        }
    }
    if ((on & BHF_CMP_ON_RING) && full) *BHF_CMP_PAIRS(BHF_CMP_SITE(pc)) = BHF_CMP_PER_SITE;
}
BHF_NOCOV void __sanitizer_cov_trace_switch(uint64_t val, void *cases) {
    BHF_CMP_STACK_NOTE();
    if (BHF_CMP_WANTED(BHF_RA, 1, (uintptr_t)cases))
        bhf_cmp_record_switch(val, (const uint64_t *)cases, BHF_RA);
}
/* Division hooks (`trace-div`): a divisor the input controls is compared with
 * zero, which is what makes a division-by-zero reachable. */
BHF_NOCOV void __sanitizer_cov_trace_div4(uint32_t val) { BHF_CMP_HOOK(BHF_EV_INT, val, 0, 4, BHF_EV_CONST_B); }
BHF_NOCOV void __sanitizer_cov_trace_div8(uint64_t val) { BHF_CMP_HOOK(BHF_EV_INT, val, 0, 8, BHF_EV_CONST_B); }
/* ASan's str/mem-cmp interceptors call these weak hooks (even without libFuzzer
 * linked), feeding multi-byte string/buffer gates into the RedQueen ring, the
 * runtime cmplog and comparison evidence. memcmp's hook also covers bcmp, which
 * clang emits for `memcmp(...) == 0`: ASan routes both through it. A call made
 * while the evidence recorder unwinds the stack is the unwinder's, not the
 * program's, and is ignored. */
BHF_COLD BHF_NOCOV static void bhf_cmp_record_buf(unsigned kind, const char *name, const void *pc,
                                                  const void *s1, const void *s2, size_t n,
                                                  int stop_at_nul, int result) {
    const unsigned char *a = (const unsigned char *)s1, *b = (const unsigned char *)s2;
    unsigned on = bhf_cmp_on;
    if (BHF_EV_UNWINDING()) return;
    if (on & BHF_CMP_ON_EVIDENCE) bhf_ev_buf(kind, pc, s1, s2, n, stop_at_nul, result);
    if (on & BHF_CMP_ON_LOG) bhf_cmplog_buf(name, pc, s1, s2, n, stop_at_nul);
    if (on & BHF_CMP_ON_RING) bhf_cmp_buf(a, b, n, stop_at_nul, result);
    if (on & BHF_CMP_ON_PROGRESS)
        bhf_cmpp_buf(a, b, n > 8 ? 8u : (unsigned)n, result, pc);
}
/* The searches: strstr, strcasestr and memmem look for `needle` anywhere in
 * `text`. One that did not find it is recorded for the ring as what to put it in
 * the place of: the start of the text, and its middle, for a target that has to
 * see something before it. A needle that is not wholly recorded finds nothing. A
 * search is no gate that one operand passes by being the other, so the evidence
 * and the progress map do not have it. */
#define BHF_CMP_TEXT (1u << 16)
BHF_COLD BHF_NOCOV static void bhf_cmp_record_search(const char *name, const void *pc,
                                                     const void *text, size_t room,
                                                     const void *needle, size_t size,
                                                     int stop_at_nul, const void *found) {
    const unsigned char *in = (const unsigned char *)text, *what = (const unsigned char *)needle;
    unsigned on = bhf_cmp_on, len, most;
    if (!in || !what || BHF_EV_UNWINDING() || BHF_IN_SHIM()) return;
    len = bhf_ev_len(what, size > BHF_CMP_OPMAX ? BHF_CMP_OPMAX + 1 : (unsigned)size, stop_at_nul);
    if (len < 2 || len > BHF_CMP_OPMAX) return;
    room = bhf_ev_len(in, room > BHF_CMP_TEXT ? BHF_CMP_TEXT : (unsigned)room, stop_at_nul);
    most = room < len ? (unsigned)room : len;
    if (on & BHF_CMP_ON_TOKENS) bhf_vp_add(what, len);
    if (on & BHF_CMP_ON_LOG) bhf_cmplog_pair(name, pc, in, most, what, len);
    if (found || !most || !(on & BHF_CMP_ON_RING)) return;
    bhf_cmp_push(0, BHF_CMP_CONST_B, in, most, what, len);
    if (room >= 2 * (size_t)len) bhf_cmp_push(0, BHF_CMP_CONST_B, in + room / 2, most, what, len);
}
/* strcmp and strcasecmp compare up to a NUL: each recorder keeps at most this
 * many bytes of an operand. */
#define BHF_CMP_STRING 32u
BHF_NOCOV void __sanitizer_weak_hook_memcmp(void *pc, const void *s1, const void *s2, size_t n, int result) {
    if (BHF_RARE(bhf_cmp_on)) bhf_cmp_record_buf(BHF_EV_MEMCMP, "memcmp", pc, s1, s2, n, 0, result);
}
BHF_NOCOV void __sanitizer_weak_hook_strncmp(void *pc, const char *s1, const char *s2, size_t n, int result) {
    if (BHF_RARE(bhf_cmp_on)) bhf_cmp_record_buf(BHF_EV_STRNCMP, "strncmp", pc, s1, s2, n, 1, result);
}
BHF_NOCOV void __sanitizer_weak_hook_strcmp(void *pc, const char *s1, const char *s2, int result) {
    if (BHF_RARE(bhf_cmp_on)) bhf_cmp_record_buf(BHF_EV_STRCMP, "strcmp", pc, s1, s2, BHF_CMP_STRING, 1, result);
}
BHF_NOCOV void __sanitizer_weak_hook_strncasecmp(void *pc, const char *s1, const char *s2, size_t n, int result) {
    if (BHF_RARE(bhf_cmp_on)) bhf_cmp_record_buf(BHF_EV_STRNCASECMP, "strncasecmp", pc, s1, s2, n, 1, result);
}
BHF_NOCOV void __sanitizer_weak_hook_strcasecmp(void *pc, const char *s1, const char *s2, int result) {
    if (BHF_RARE(bhf_cmp_on)) bhf_cmp_record_buf(BHF_EV_STRCASECMP, "strcasecmp", pc, s1, s2, BHF_CMP_STRING, 1, result);
}
BHF_NOCOV void __sanitizer_weak_hook_strstr(void *pc, const char *text, const char *needle, char *found) {
    if (BHF_RARE(bhf_cmp_on)) bhf_cmp_record_search("strstr", pc, text, SIZE_MAX, needle, SIZE_MAX, 1, found);
}
BHF_NOCOV void __sanitizer_weak_hook_strcasestr(void *pc, const char *text, const char *needle, char *found) {
    if (BHF_RARE(bhf_cmp_on)) bhf_cmp_record_search("strcasestr", pc, text, SIZE_MAX, needle, SIZE_MAX, 1, found);
}
BHF_NOCOV void __sanitizer_weak_hook_memmem(void *pc, const void *text, size_t room, const void *needle, size_t size, void *found) {
    if (BHF_RARE(bhf_cmp_on)) bhf_cmp_record_search("memmem", pc, text, room, needle, size, 0, found);
}

/* The same hooks for a build without a sanitizer runtime, such as a cross
 * build run under an emulator: no interceptor calls the hooks above there, so
 * bhf links that harness with `-Wl,--wrap=<name>` for each function below. The
 * linker then sends the program's own calls here; each one forwards to the real
 * function and hands the hook its operands and result. In every other build the
 * wrappers are unused and their `__real_` references stay unresolved, hence
 * weak. They do in a static program too, for a function that nothing but the
 * program's own calls would have taken from the C library: a weak reference
 * takes nothing. The wrapper then does the work itself. */
#if defined(__ELF__) && !defined(_WIN32)
BHF_NOCOV static int bhf_compare(const void *s1, const void *s2, size_t n, int strings,
                                 int folded) {
    const unsigned char *a = (const unsigned char *)s1, *b = (const unsigned char *)s2;
    for (; n; n--, a++, b++) {
        int x = *a, y = *b;
        if (folded && x >= 'A' && x <= 'Z') x += 'a' - 'A';
        if (folded && y >= 'A' && y <= 'Z') y += 'a' - 'A';
        if (x != y) return x - y;
        if (strings && !x) break;
    }
    return 0;
}
BHF_NOCOV static void *bhf_find(const void *text, size_t room, const void *needle, size_t size,
                                int folded) {
    const unsigned char *at = (const unsigned char *)text;
    for (; room >= size; room--, at++)
        if (bhf_compare(at, needle, size, 0, folded) == 0) return (void *)(uintptr_t)at;
    return NULL;
}
#define BHF_WRAP_COMPARE(name, hook, params, args, own) \
    extern int __real_##name params __attribute__((weak)); \
    BHF_NOCOV int __wrap_##name params { \
        int result = __real_##name ? __real_##name args : own; \
        hook; \
        return result; \
    }
BHF_WRAP_COMPARE(memcmp, __sanitizer_weak_hook_memcmp(BHF_RA, s1, s2, n, result),
                 (const void *s1, const void *s2, size_t n), (s1, s2, n),
                 bhf_compare(s1, s2, n, 0, 0))
BHF_WRAP_COMPARE(bcmp, __sanitizer_weak_hook_memcmp(BHF_RA, s1, s2, n, result),
                 (const void *s1, const void *s2, size_t n), (s1, s2, n),
                 bhf_compare(s1, s2, n, 0, 0))
BHF_WRAP_COMPARE(strcmp, __sanitizer_weak_hook_strcmp(BHF_RA, s1, s2, result),
                 (const char *s1, const char *s2), (s1, s2), bhf_compare(s1, s2, SIZE_MAX, 1, 0))
BHF_WRAP_COMPARE(strncmp, __sanitizer_weak_hook_strncmp(BHF_RA, s1, s2, n, result),
                 (const char *s1, const char *s2, size_t n), (s1, s2, n),
                 bhf_compare(s1, s2, n, 1, 0))
BHF_WRAP_COMPARE(strcasecmp, __sanitizer_weak_hook_strcasecmp(BHF_RA, s1, s2, result),
                 (const char *s1, const char *s2), (s1, s2), bhf_compare(s1, s2, SIZE_MAX, 1, 1))
BHF_WRAP_COMPARE(strncasecmp, __sanitizer_weak_hook_strncasecmp(BHF_RA, s1, s2, n, result),
                 (const char *s1, const char *s2, size_t n), (s1, s2, n),
                 bhf_compare(s1, s2, n, 1, 1))
#define BHF_WRAP_SEARCH(type, name, hook, params, args, own) \
    extern type *__real_##name params __attribute__((weak)); \
    BHF_NOCOV type *__wrap_##name params { \
        type *found = (type *)(__real_##name ? __real_##name args : own); \
        hook; \
        return found; \
    }
BHF_WRAP_SEARCH(char, strstr, __sanitizer_weak_hook_strstr(BHF_RA, text, needle, found),
                (const char *text, const char *needle), (text, needle),
                bhf_find(text, strlen(text), needle, strlen(needle), 0))
BHF_WRAP_SEARCH(char, strcasestr, __sanitizer_weak_hook_strcasestr(BHF_RA, text, needle, found),
                (const char *text, const char *needle), (text, needle),
                bhf_find(text, strlen(text), needle, strlen(needle), 1))
BHF_WRAP_SEARCH(void, memmem, __sanitizer_weak_hook_memmem(BHF_RA, text, room, needle, size, found),
                (const void *text, size_t room, const void *needle, size_t size),
                (text, room, needle, size), bhf_find(text, room, needle, size, 0))
/* A build with inline counters is linked with `-Wl,--wrap=` for these: _exit()
 * runs no destructor, and a target that parses in a forked child ends the child
 * with it; dlclose() takes a library's counters away with the library. Each
 * reaches whichever definition the program would have called. In a static link
 * that is none: nothing else asks libc.a for them, and a weak reference does not. */
__attribute__((noreturn)) BHF_NOCOV static void bhf_end_process(int status) {
#if defined(__linux__)
    syscall(SYS_exit_group, status);
#else
    (void)status;
#endif
    __builtin_trap();
}
extern void __real__exit(int) __attribute__((weak, noreturn));
extern void __real__Exit(int) __attribute__((weak, noreturn));
extern int __real_dlclose(void *) __attribute__((weak));
__attribute__((noreturn)) BHF_NOCOV void __wrap__exit(int status) {
    BHF_AT_END();
    if (__real__exit) __real__exit(status);
    bhf_end_process(status);
}
__attribute__((noreturn)) BHF_NOCOV void __wrap__Exit(int status) {
    BHF_AT_END();
    if (__real__Exit) __real__Exit(status);
    bhf_end_process(status);
}
BHF_NOCOV int __wrap_dlclose(void *handle) {
    bhf_c8_flush();
    return __real_dlclose ? __real_dlclose(handle) : -1;
}
#endif

/* The linker's `--wrap` is for the calls in what it links. A shared library has the
 * addresses of the functions it calls from the loader, in a table of its own: put
 * the wrappers above there in place of what they call. */
#if defined(__linux__) && defined(__ELF__) && defined(__GNUC__) && \
    ((defined(__LP64__) && (defined(__x86_64__) || defined(__aarch64__))) \
     || defined(__i386__) || defined(__arm__))
#if defined(__x86_64__)
#define BHF_IS_ADDRESS_OF(type) ((type) == R_X86_64_JUMP_SLOT || (type) == R_X86_64_GLOB_DAT)
#elif defined(__aarch64__)
#define BHF_IS_ADDRESS_OF(type) ((type) == R_AARCH64_JUMP_SLOT || (type) == R_AARCH64_GLOB_DAT)
#elif defined(__i386__)
#define BHF_IS_ADDRESS_OF(type) ((type) == R_386_JMP_SLOT || (type) == R_386_GLOB_DAT)
#else
#define BHF_IS_ADDRESS_OF(type) ((type) == R_ARM_JUMP_SLOT || (type) == R_ARM_GLOB_DAT)
#endif
#if defined(__LP64__)
typedef Elf64_Rela bhf_relocation;
#define BHF_RELOCATIONS DT_RELA
#define BHF_RELOCATIONS_SIZE DT_RELASZ
#define BHF_R_TYPE(info) ELF64_R_TYPE(info)
#define BHF_R_SYM(info) ELF64_R_SYM(info)
#else
typedef Elf32_Rel bhf_relocation;
#define BHF_RELOCATIONS DT_REL
#define BHF_RELOCATIONS_SIZE DT_RELSZ
#define BHF_R_TYPE(info) ELF32_R_TYPE(info)
#define BHF_R_SYM(info) ELF32_R_SYM(info)
#endif
/* Whether the libraries the program started with have been seen to. */
static int bhf_libraries_wrapped = 0;
/* What the loader has of a library. */
struct bhf_loaded {
    uintptr_t base;
    const ElfW(Sym) *symbols;
    const char *names;
    /* The addresses that the loader makes read-only once they are there. */
    uintptr_t sealed, sealed_end;
};
BHF_UNCHECKED static int bhf_same_name(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}
BHF_UNCHECKED static void bhf_library_calls(const struct bhf_loaded *library,
                                            const bhf_relocation *at, size_t size) {
    const uintptr_t in_page = (uintptr_t)sysconf(_SC_PAGESIZE) - 1u;
    const bhf_relocation *end = at + size / sizeof *at;
    for (; at < end; at++) {
        const ElfW(Sym) *symbol;
        const char *name;
        uintptr_t wrapper, slot, page;
        if (!BHF_IS_ADDRESS_OF(BHF_R_TYPE(at->r_info))) continue;
        symbol = &library->symbols[BHF_R_SYM(at->r_info)];
        /* A function of its own by that name is the library's business. */
        if (symbol->st_shndx != SHN_UNDEF) continue;
        name = library->names + symbol->st_name;
        if (bhf_same_name(name, "_exit")) wrapper = (uintptr_t)__wrap__exit;
        else if (bhf_same_name(name, "_Exit")) wrapper = (uintptr_t)__wrap__Exit;
        else if (bhf_same_name(name, "dlclose") && __real_dlclose) wrapper = (uintptr_t)__wrap_dlclose;
        else continue;
        slot = library->base + (uintptr_t)at->r_offset;
        if (*(volatile uintptr_t *)slot == wrapper) continue;
        page = slot & ~in_page;
        /* As the loader rounds it: a page that is not all to be sealed is not. */
        if (page >= (library->sealed & ~in_page) && page < (library->sealed_end & ~in_page)) {
            if (syscall(SYS_mprotect, page, sizeof slot, PROT_READ | PROT_WRITE)) continue;
            *(volatile uintptr_t *)slot = wrapper;
            syscall(SYS_mprotect, page, sizeof slot, PROT_READ);
        } else {
            *(volatile uintptr_t *)slot = wrapper;
        }
    }
}
/* `only`: an address in the one library that is meant, or null for all but the
 * object that this file is linked into, whose own calls the linker sends here: what
 * the wrappers call is in its table. */
BHF_UNCHECKED static int bhf_library_of(struct dl_phdr_info *info, size_t size, void *only) {
    struct bhf_loaded library = {0, 0, 0, 0, 0};
    const ElfW(Dyn) *entry = 0;
    const bhf_relocation *calls = 0, *others = 0;
    size_t calls_size = 0, others_size = 0;
    int i, meant = !only, own = 0;
    (void)size;
    library.base = (uintptr_t)info->dlpi_addr;
    for (i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        const uintptr_t from = library.base + (uintptr_t)ph->p_vaddr;
        if (ph->p_type == PT_LOAD) {
            if ((uintptr_t)only - from < ph->p_memsz) meant = 1;
            if ((uintptr_t)&bhf_libraries_wrapped - from < ph->p_memsz) own = 1;
        }
        if (ph->p_type == PT_DYNAMIC) entry = (const ElfW(Dyn) *)from;
        if (ph->p_type == PT_GNU_RELRO) {
            library.sealed = from;
            library.sealed_end = from + (uintptr_t)ph->p_memsz;
        }
    }
    if (!meant) return 0;
    if (own || !entry) return only != 0;
    for (; entry->d_tag != DT_NULL; entry++) {
        uintptr_t at = (uintptr_t)entry->d_un.d_ptr;
        /* musl leaves what the file has, an offset; glibc has added the base. */
        if (at < library.base) at += library.base;
        switch (entry->d_tag) {
        case DT_SYMTAB: library.symbols = (const ElfW(Sym) *)at; break;
        case DT_STRTAB: library.names = (const char *)at; break;
        case DT_JMPREL: calls = (const bhf_relocation *)at; break;
        case BHF_RELOCATIONS: others = (const bhf_relocation *)at; break;
        case DT_PLTRELSZ: calls_size = (size_t)entry->d_un.d_val; break;
        case BHF_RELOCATIONS_SIZE: others_size = (size_t)entry->d_un.d_val; break;
        default: break;
        }
    }
    if (library.symbols && library.names) {
        if (calls) bhf_library_calls(&library, calls, calls_size);
        if (others) bhf_library_calls(&library, others, others_size);
    }
    return only != 0;
}
/* Those the program started with, and then each that comes with counters, as it is
 * loaded. Only in a harness linked with `--wrap`, whose wrappers know what they
 * wrap. */
BHF_NOCOV static void bhf_libraries_wrap(const void *only) {
    if (!__real__exit || !__real__Exit || (only && !bhf_libraries_wrapped)) return;
    bhf_libraries_wrapped = 1;
    dl_iterate_phdr(bhf_library_of, (void *)(uintptr_t)only);
}
#else
BHF_NOCOV static void bhf_libraries_wrap(const void *only) { (void)only; }
#endif

/* Fatal-signal report for a build without a sanitizer runtime (a cross build
 * run under an emulator, or a plain native build). Such a crash prints nothing
 * by itself, so every one of a harness's SIGSEGVs looked the same. The handler
 * writes one line naming the signal, the faulting pc, the fault address and,
 * when the pc is in the executable, its offset there (a file address, the same
 * in every run whatever ASLR does), then lets the signal kill the process as
 * before:
 *   bhf: fatal signal SIGSEGV pc=0x55d0c1a2b3c4 addr=0x0 exe_offset=0x13c4
 * It uses write(2) only. A sanitizer runtime reports these signals itself, so
 * the handler is installed only when none is linked and only for a signal
 * nothing else handles. */
#if defined(__linux__) && !defined(_WIN32)
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(memory_sanitizer) || \
    __has_feature(thread_sanitizer)
#define BHF_FATAL_SIGNAL_SANITIZED 1
#endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define BHF_FATAL_SIGNAL_SANITIZED 1
#endif
#endif
#if defined(__linux__) && !defined(_WIN32) && !defined(BHF_FATAL_SIGNAL_SANITIZED)
#include <ucontext.h>
/* Present in every sanitizer runtime (ASan, UBSan, MSan, TSan, LSan). */
extern void __sanitizer_print_stack_trace(void) __attribute__((weak));
static uintptr_t bhf_fs_bias, bhf_fs_lo, bhf_fs_hi;
static char bhf_fs_altstack[64 * 1024];

/* The executable is the first object dl_iterate_phdr reports: keep its load
 * bias and the span of its executable segments. */
BHF_NOCOV static int bhf_fs_exe_span(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    (void)data;
    bhf_fs_bias = (uintptr_t)info->dlpi_addr;
    for (int i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        uintptr_t lo = bhf_fs_bias + (uintptr_t)ph->p_vaddr;
        uintptr_t hi = lo + (uintptr_t)ph->p_memsz;
        if (!bhf_fs_lo || lo < bhf_fs_lo) bhf_fs_lo = lo;
        if (hi > bhf_fs_hi) bhf_fs_hi = hi;
    }
    return 1;
}

BHF_NOCOV static uintptr_t bhf_fs_pc(void *context) {
    ucontext_t *uc = (ucontext_t *)context;
    if (!uc) return 0;
#if defined(__x86_64__)
    return (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
#elif defined(__i386__)
    return (uintptr_t)uc->uc_mcontext.gregs[REG_EIP];
#elif defined(__aarch64__)
    return (uintptr_t)uc->uc_mcontext.pc;
#elif defined(__arm__)
    return (uintptr_t)uc->uc_mcontext.arm_pc;
#elif defined(__riscv)
    return (uintptr_t)uc->uc_mcontext.__gregs[0];
#elif defined(__powerpc64__)
    return (uintptr_t)uc->uc_mcontext.gp_regs[32];
#elif defined(__mips__)
    return (uintptr_t)uc->uc_mcontext.pc;
#else
    return 0;
#endif
}

BHF_NOCOV static size_t bhf_fs_put(char *out, size_t at, size_t cap, const char *text) {
    while (*text && at < cap) out[at++] = *text++;
    return at;
}

BHF_NOCOV static size_t bhf_fs_hex(char *out, size_t at, size_t cap, uintptr_t value) {
    char digits[2 * sizeof(uintptr_t)];
    int n = 0;
    do {
        digits[n++] = "0123456789abcdef"[value & 0xf];
        value >>= 4;
    } while (value && n < (int)sizeof digits);
    at = bhf_fs_put(out, at, cap, "0x");
    while (n > 0 && at < cap) out[at++] = digits[--n];
    return at;
}

BHF_NOCOV static const char *bhf_fs_name(int sig) {
    switch (sig) {
    case SIGSEGV: return "SIGSEGV";
    case SIGBUS: return "SIGBUS";
    case SIGILL: return "SIGILL";
    case SIGFPE: return "SIGFPE";
    case SIGTRAP: return "SIGTRAP";
    default: return "signal";
    }
}

BHF_NOCOV static void bhf_fs_handler(int sig, siginfo_t *info, void *context) {
    char line[192];
    size_t n = 0;
    uintptr_t pc = bhf_fs_pc(context);
    n = bhf_fs_put(line, n, sizeof line, "bhf: fatal signal ");
    n = bhf_fs_put(line, n, sizeof line, bhf_fs_name(sig));
    if (pc) {
        n = bhf_fs_put(line, n, sizeof line, " pc=");
        n = bhf_fs_hex(line, n, sizeof line, pc);
    }
    /* A signal the kernel raised for a fault carries the fault address; one
     * sent by raise() or kill() does not. */
    if (info && info->si_code > 0) {
        n = bhf_fs_put(line, n, sizeof line, " addr=");
        n = bhf_fs_hex(line, n, sizeof line, (uintptr_t)info->si_addr);
    }
    if (pc && pc >= bhf_fs_lo && pc < bhf_fs_hi) {
        n = bhf_fs_put(line, n, sizeof line, " exe_offset=");
        n = bhf_fs_hex(line, n, sizeof line, pc - bhf_fs_bias);
    }
    n = bhf_fs_put(line, n, sizeof line, "\n");
    if (write(2, line, n) < 0) {
        /* Nothing more can be reported. */
    }
    bhf_on_crash();
    /* SA_RESETHAND restored the default action: the raised signal kills the
     * process as soon as the handler returns (a fault would re-fault too). */
    raise(sig);
}

BHF_NOCOV static void bhf_fatal_signal_install(void) {
    static const int signals[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP};
    struct sigaction action;
    stack_t current;
    if (__sanitizer_print_stack_trace) return;
    dl_iterate_phdr(bhf_fs_exe_span, NULL);
    if (sigaltstack(NULL, &current) == 0 && (current.ss_flags & SS_DISABLE)) {
        stack_t alt;
        alt.ss_sp = bhf_fs_altstack;
        alt.ss_size = sizeof bhf_fs_altstack;
        alt.ss_flags = 0;
        sigaltstack(&alt, NULL);
    }
    memset(&action, 0, sizeof action);
    action.sa_sigaction = bhf_fs_handler;
    action.sa_flags = SA_SIGINFO | SA_RESETHAND | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; i++) {
        struct sigaction previous;
        if (sigaction(signals[i], NULL, &previous) != 0) continue;
        if (!(previous.sa_flags & SA_SIGINFO) && previous.sa_handler != SIG_DFL) continue;
        if ((previous.sa_flags & SA_SIGINFO) && previous.sa_sigaction) continue;
        sigaction(signals[i], &action, NULL);
    }
}
#define BHF_FATAL_SIGNAL_INSTALL() bhf_fatal_signal_install()
#else
#define BHF_FATAL_SIGNAL_INSTALL() ((void)0)
#endif

/* The heap blocks an input leaves allocated. A run that freed all it allocated
 * has nothing for LeakSanitizer to find, and the check costs a one-input process
 * as much as the rest of it; one that did not, in a process that goes on, may
 * have lost a block. A sanitizer runtime calls the hooks for every block it
 * hands out and takes back; without one there is no leak check either. The
 * thread that runs the inputs keeps its own count, and any others share one. */
#define BHF_RAN 1          /* the answer to an input of a process that goes on */
#define BHF_RAN_AND_KEPT 2 /* the same: it left more blocks than it found */
#if defined(__linux__) && !defined(_WIN32)
extern int __sanitizer_install_malloc_and_free_hooks(
    void (*malloc_hook)(const volatile void *, size_t),
    void (*free_hook)(const volatile void *)) __attribute__((weak));
extern int __lsan_do_recoverable_leak_check(void) __attribute__((weak));
static __thread int bhf_heap_own_thread;
static uint64_t bhf_heap_own, bhf_heap_others;
/* What a block counts for. In the lower 24 bits one, so that a sum has the
 * number of blocks there. In the others a number as good as unique, so that one
 * block lost and another freed in its place do not add up to nothing. */
BHF_NOCOV static uint64_t bhf_heap_worth(const volatile void *block) {
    uint64_t worth = (uint64_t)(uintptr_t)block * 0x9e3779b97f4a7c15ull;
    worth = (worth ^ (worth >> 29)) * 0xbf58476d1ce4e5b9ull;
    return (worth & ~(uint64_t)0xffffff) | 1u;
}
BHF_NOCOV static void bhf_heap_add(uint64_t worth) {
    if (bhf_heap_own_thread) bhf_heap_own += worth;
    else __atomic_fetch_add(&bhf_heap_others, worth, __ATOMIC_RELAXED);
}
BHF_NOCOV static void bhf_heap_on_malloc(const volatile void *block, size_t size) {
    (void)size;
    bhf_heap_add(bhf_heap_worth(block));
}
BHF_NOCOV static void bhf_heap_on_free(const volatile void *block) {
    bhf_heap_add(0 - bhf_heap_worth(block));
}
/* Count the heap from here on, in the thread that runs the inputs. Whether the
 * build has a runtime to count with. */
BHF_NOCOV static int bhf_heap_count(void) {
    if (!__sanitizer_install_malloc_and_free_hooks) return 0;
    bhf_heap_own_thread = 1;
    return __sanitizer_install_malloc_and_free_hooks(bhf_heap_on_malloc, bhf_heap_on_free) != 0;
}
BHF_NOCOV static void bhf_heap_begin(void) {
    bhf_heap_own = 0;
    __atomic_store_n(&bhf_heap_others, 0, __ATOMIC_RELAXED);
}
BHF_NOCOV static uint64_t bhf_heap_sum(void) {
    return bhf_heap_own + __atomic_load_n(&bhf_heap_others, __ATOMIC_RELAXED);
}
/* Whether the blocks freed since bhf_heap_begin() are the ones allocated. */
BHF_NOCOV static int bhf_heap_balances(void) { return bhf_heap_sum() == 0; }
/* The answer to the input that ran since bhf_heap_begin(). */
BHF_NOCOV static unsigned char bhf_heap_answer(void) {
    /* Below zero when more were freed. */
    const uint32_t blocks = (uint32_t)bhf_heap_sum() & 0xffffffu;
    const int kept = blocks != 0 && blocks < 0x800000u;
    return kept && __lsan_do_recoverable_leak_check ? BHF_RAN_AND_KEPT : BHF_RAN;
}
/* LeakSanitizer asks the program, as the process ends, whether to look for
 * leaks. Weak: a target's own answer stands. */
static int bhf_leaks_ruled_out = 0;
__attribute__((weak)) BHF_NOCOV int __lsan_is_turned_off(void) {
    return bhf_leaks_ruled_out;
}
#else
#define bhf_heap_count() ((void)0)
#define bhf_heap_begin() ((void)0)
#define bhf_heap_answer() ((unsigned char)BHF_RAN)
#endif

/* Overwrite the part of the stack the target's frames were on. LeakSanitizer
 * takes any word on the stack for a reference, and the frames of what runs
 * between the target's return and the check cover, without writing to, slots
 * that still hold the address of a block the target lost: the leak of a single
 * block went unreported. Not checked by AddressSanitizer where this file is
 * compiled with it, which would leave up to 300 bytes between the caller's
 * frame and the array, and the target's first frames are there. */
#if defined(BHF_MSVC)
#define bhf_stack_wipe() ((void)0)
#else
#if defined(__clang__)
#define BHF_PLAIN_FRAME __attribute__((no_sanitize("coverage", "address")))
#else
#define BHF_PLAIN_FRAME BHF_NOCOV __attribute__((no_sanitize_address))
#endif
BHF_PLAIN_FRAME BHF_COLD static void bhf_stack_wipe(void) {
    unsigned char dead[16 * 1024];
    memset(dead, 0, sizeof dead);
    __asm__ __volatile__("" : : "r"(dead) : "memory");
}
#endif

/* The class of a hit count, as one bit: 1, 2, 3, 4 to 7, 8 to 15, 16 to 31, 32 to
 * 127, 128 and more. MUST be the engine's (BUCKET_BITS in crates/cli/src/fuzz.rs). */
#define BHF_BLOCK 64u
#define BHF_BLOCK_EMPTY 0
#define BHF_BLOCK_KNOWN 1
#define BHF_BLOCK_NEWS 2
/* What the counters of BHF_BLOCK edges show beside the classes seen of them. */
#if !defined(BHF_NO_VECTORS) && defined(__aarch64__) && defined(__ARM_NEON) \
    && !defined(__AARCH64EB__)
#include <arm_neon.h>
#define BHF_VECTORS()  1
#define BHF_VECTOR_CODE
BHF_VECTOR_CODE BHF_UNCHECKED static inline int bhf_block_vectors(const unsigned char *counters,
                                                                  const unsigned char *seen) {
    static const uint8_t to_15[16] = {0, 1, 2, 4, 8, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 16};
    static const uint8_t from_16[16] = {0,   32,  64,  64,  64,  64,  64,  64,
                                        128, 128, 128, 128, 128, 128, 128, 128};
    const uint8x16_t low = vld1q_u8(to_15), high = vld1q_u8(from_16);
    const uint8x16x4_t hits = vld1q_u8_x4(counters);
    uint8x16_t any = vorrq_u8(vorrq_u8(hits.val[0], hits.val[1]),
                              vorrq_u8(hits.val[2], hits.val[3]));
    unsigned i;
    if (!vmaxvq_u8(any)) return BHF_BLOCK_EMPTY;
    any = vdupq_n_u8(0);
    for (i = 0; i < 4; i++) {
        /* An index past the table gives 0. */
        uint8x16_t classes = vorrq_u8(vqtbl1q_u8(low, hits.val[i]),
                                      vqtbl1q_u8(high, vshrq_n_u8(hits.val[i], 4)));
        any = vorrq_u8(any, vbicq_u8(classes, vld1q_u8(seen + 16u * i)));
    }
    return vmaxvq_u8(any) ? BHF_BLOCK_NEWS : BHF_BLOCK_KNOWN;
}
#elif !defined(BHF_NO_VECTORS) && (defined(__x86_64__) || defined(__i386__)) && defined(__GNUC__)
#include <cpuid.h>
#include <tmmintrin.h>
BHF_NOCOV static int bhf_vectors(void) {
    static int have = -1;
    if (have < 0) {
        unsigned a, b, c, d;
        have = __get_cpuid(1, &a, &b, &c, &d) && (c & bit_SSSE3) && (d & bit_SSE2);
    }
    return have;
}
#define BHF_VECTORS() bhf_vectors()
#define BHF_VECTOR_CODE __attribute__((target("ssse3")))
BHF_VECTOR_CODE BHF_UNCHECKED static inline int bhf_block_vectors(const unsigned char *counters,
                                                                  const unsigned char *seen) {
    const __m128i low = _mm_setr_epi8(0, 1, 2, 4, 8, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 16);
    const __m128i high = _mm_setr_epi8(0, 32, 64, 64, 64, 64, 64, 64, -128, -128, -128, -128, -128,
                                       -128, -128, -128);
    const __m128i zero = _mm_setzero_si128(), nibble = _mm_set1_epi8(15);
    __m128i hits[4], any;
    unsigned i;
    for (i = 0; i < 4; i++) hits[i] = _mm_loadu_si128((const __m128i *)(counters + 16u * i));
    any = _mm_or_si128(_mm_or_si128(hits[0], hits[1]), _mm_or_si128(hits[2], hits[3]));
    if (_mm_movemask_epi8(_mm_cmpeq_epi8(any, zero)) == 0xffff) return BHF_BLOCK_EMPTY;
    any = zero;
    for (i = 0; i < 4; i++) {
        /* An index with the high bit gives 0, and a count of 16 or more has it
         * once 0x70 is added. */
        __m128i classes = _mm_or_si128(
            _mm_shuffle_epi8(low, _mm_adds_epu8(hits[i], _mm_set1_epi8(0x70))),
            _mm_shuffle_epi8(high, _mm_and_si128(_mm_srli_epi16(hits[i], 4), nibble)));
        any = _mm_or_si128(
            any, _mm_andnot_si128(_mm_loadu_si128((const __m128i *)(seen + 16u * i)), classes));
    }
    return _mm_movemask_epi8(_mm_cmpeq_epi8(any, zero)) == 0xffff ? BHF_BLOCK_KNOWN
                                                                  : BHF_BLOCK_NEWS;
}
#endif
BHF_UNCHECKED static int bhf_block_plain(const unsigned char *counters, const unsigned char *seen) {
    uint64_t words[BHF_BLOCK / 8];
    unsigned i;
    BHF_MEMCPY(words, counters, BHF_BLOCK);
    if (!(words[0] | words[1] | words[2] | words[3] | words[4] | words[5] | words[6] | words[7]))
        return BHF_BLOCK_EMPTY;
    for (i = 0; i < BHF_BLOCK; i++) {
        const unsigned hits = counters[i];
        const unsigned classes = !hits        ? 0
                                 : hits < 4   ? 1u << (hits - 1u)
                                 : hits < 8   ? 8u
                                 : hits < 16  ? 16u
                                 : hits < 32  ? 32u
                                 : hits < 128 ? 64u
                                              : 128u;
        if (classes & ~(unsigned)seen[i]) return BHF_BLOCK_NEWS;
    }
    return BHF_BLOCK_KNOWN;
}
/* The blocks of the input's counters that are not empty. */
#define BHF_HIT_BLOCKS 4096u
static unsigned char *bhf_hit_blocks[BHF_HIT_BLOCKS];
static unsigned bhf_hit_block_count = 0;
#define BHF_MODULE_NEWS(name, block)                                                              \
    BHF_UNCHECKED static int name(const struct bhf_module *module, const unsigned char *seen) {   \
        unsigned char *counters = module->counters;                                               \
        size_t left = module->edges;                                                              \
        for (; left >= BHF_BLOCK;                                                                 \
             left -= BHF_BLOCK, counters += BHF_BLOCK, seen += BHF_BLOCK) {                       \
            const int shows = block(counters, seen);                                              \
            if (shows == BHF_BLOCK_EMPTY) continue;                                               \
            if (shows == BHF_BLOCK_NEWS || bhf_hit_block_count == BHF_HIT_BLOCKS) return 1;       \
            bhf_hit_blocks[bhf_hit_block_count++] = counters;                                     \
        }                                                                                         \
        if (left) {                                                                               \
            unsigned char rest[2][BHF_BLOCK] = {{0}, {0}};                                        \
            memcpy(rest[0], counters, left);                                                      \
            memcpy(rest[1], seen, left);                                                          \
            return block(rest[0], rest[1]) == BHF_BLOCK_NEWS;                                     \
        }                                                                                         \
        return 0;                                                                                 \
    }
BHF_MODULE_NEWS(bhf_module_news_plain, bhf_block_plain)
#if defined(BHF_VECTORS)
BHF_VECTOR_CODE BHF_MODULE_NEWS(bhf_module_news_vectors, bhf_block_vectors)
#define BHF_MODULE_HAS_NEWS(module, seen) \
    (BHF_VECTORS() ? bhf_module_news_vectors(module, seen) : bhf_module_news_plain(module, seen))
#else
#define BHF_MODULE_HAS_NEWS(module, seen) bhf_module_news_plain(module, seen)
#endif
/* Whether the engine need not see the counters of the input that just ran, which
 * are cleared then. It does when there is other news than theirs, to know the edges
 * of the input it keeps for them: a deeper stack, or, where that is measured, a
 * comparison that got further. And it does when the input kept memory: which path
 * that was is what decides whether it is looked into. */
BHF_UNCHECKED static int bhf_c8_nothing_new(void) {
    const unsigned char *seen = (const unsigned char *)bhf_seen + BHF_SEEN_CLASSES;
    unsigned i;
    if (!bhf_seen || !bhf_framed || bhf_seen[0] == BHF_SEEN_WRITTEN || bhf_seen[1]
        || !bhf_counter_modules || bhf_counter_modules != bhf_module_count || bhf_cov_hashed
        || bhf_cov_next > bhf_cov_mask || bhf_cmpp_map
        || (bhf_stack_map && *bhf_stack_map >= BHF_SEEN_DEEPER_FROM())
        || bhf_heap_answer() != BHF_RAN)
        return 0;
    bhf_modules_check();
    bhf_hit_block_count = 0;
    for (i = 0; i < bhf_module_count; i++) {
        const struct bhf_module *module = &bhf_modules[i];
        if (module->counters && BHF_MODULE_HAS_NEWS(module, seen + module->base + 1u)) return 0;
    }
    for (i = 0; i < bhf_hit_block_count; i++) memset(bhf_hit_blocks[i], 0, BHF_BLOCK);
    for (i = 0; i < bhf_module_count; i++) {
        const struct bhf_module *module = &bhf_modules[i];
        const uint32_t rest = module->edges % BHF_BLOCK;
        if (module->counters && rest) memset(module->counters + module->edges - rest, 0, rest);
    }
    bhf_seen[0] = BHF_SEEN_NOTHING_NEW;
    return 1;
}

/* A function of its own, so that a sanitizer's report has the same caller below
 * the target's frames whichever loop the input came from. */
BHF_NOCOV BHF_NOINLINE static void bhf_run_one_bytes(const uint8_t *data, size_t size) {
    int rc;
    BHF_PUBLISH_INPUT(data, size);
    bhf_diff_begin();
    bhf_cmp_refresh();
    bhf_input_running = 1;
    rc = bhf_run_one(data, size);
    bhf_input_running = 0;
    BHF_FILES_END();
    bhf_cmp_on &= BHF_CMP_ON_EVIDENCE;
    bhf_diff_end(rc);
    BHF_STACK_END();
    if (!bhf_c8_nothing_new()) bhf_c8_flush();
}
#ifndef _WIN32
#include <errno.h>
#include <sys/wait.h>
/* #312: under the runtrace shim's desocket mode (BHF_DESOCKET=1) a server's
 * loop ends its process at the accept after its one connection. Each framed
 * input then runs in a forked child, so that exit ends the child and the
 * persistent process takes the next input. The child's coverage and events
 * reach the shared maps and the log as before. A child that dies of a signal or
 * exits non-zero is passed on as this process's own end, so the engine isolates
 * the input in a fresh process as it does any crash, unless it was the target
 * that called exit(). */
#if defined(__APPLE__)
/* No shim on macOS (see BHF_PUBLISH_INPUT), so no desocket mode. */
#define BHF_DESOCKET_ACTIVE() 0
#else
extern int bhf_shim_desocket_active(void) __attribute__((weak));
#define BHF_DESOCKET_ACTIVE() (bhf_shim_desocket_active && bhf_shim_desocket_active())
#endif
#ifndef BHF_WATCH_CHILD
#define BHF_WATCH_CHILD() ((void)0)
#define BHF_WATCH_CHILD_DONE() ((void)0)
#define BHF_END_AS_CHILD(code) _exit(code)
#endif
BHF_NOCOV static void bhf_run_framed(const uint8_t *input, size_t len) {
    pid_t pid;
    int status = 0;
    if (!BHF_DESOCKET_ACTIVE()) {
        BHF_STACK_BEGIN();
        bhf_run_one_bytes(input, len);
        return;
    }
    fflush(NULL);
    pid = fork();
    if (pid == 0) {
        BHF_WATCH_CHILD();
        BHF_STACK_BEGIN();
        bhf_run_one_bytes(input, len);
        fflush(NULL);
        _exit(0);
    }
    if (pid < 0) {
        bhf_run_one_bytes(input, len);
        return;
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        BHF_WATCH_CHILD_DONE();
        return;
    }
    if (WIFSIGNALED(status)) {
        signal(WTERMSIG(status), SIG_DFL);
        raise(WTERMSIG(status));
    }
    BHF_END_AS_CHILD(WIFEXITED(status) ? WEXITSTATUS(status) : 1);
}
#else
#define bhf_run_framed(input, len) do { \
    BHF_STACK_BEGIN(); \
    bhf_run_one_bytes((input), (len)); \
} while (0)
#endif
/* Returns -1, having run nothing, when `path` cannot be opened. */
BHF_NOCOV static int bhf_run_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    if (n < 0) n = 0;
    rewind(f);
    /* Pass the input in a heap allocation of exactly its size, as libFuzzer
     * passes it and as the framed loop does, so a read one past a buffer that
     * views the input is reported on replay too. An empty input gets one byte
     * (ASan's malloc(0) is one addressable byte as well). */
    uint8_t *b = (uint8_t *)malloc((size_t)(n ? n : 1));
    if (!b) { fclose(f); return 0; }
    size_t r = fread(b, 1, (size_t)n, f);
    fclose(f);
    bhf_run_one_bytes(b, r);
    bhf_stack_wipe();
    free(b);
    return 0;
}
#ifdef _WIN32
/* WinAFL's persistent entry (`--engine winafl` runs WinAFL with
 * `-target_method bhf_winafl_fuzz -nargs 1`): one input, by file name. WinAFL
 * wraps this function, rewrites the file between calls and jumps back to its
 * start each time it returns, so it opens, reads and closes the file on every
 * call, returns normally, and is never inlined into main. The WinAFL build
 * (`make winafl`, -DBHF_WINAFL) exports it so WinAFL finds it without symbols;
 * every other Windows build has the same function, unexported, as its argv
 * path. */
#if defined(BHF_WINAFL)
#define BHF_WINAFL_EXPORT __declspec(dllexport)
/* The WinAFL build has no AddressSanitizer, so a heap overflow only corrupts
 * the heap, and WinAFL's persistent loop runs the next inputs on that heap:
 * the fault (or a hang in the allocator) then surfaces on an innocent input,
 * and the one that did it is never saved. Checking the process heap (the CRT's
 * malloc heap) after every input turns the corruption into
 * STATUS_HEAP_CORRUPTION, which WinAFL saves as a crash, on the input that
 * caused it. */
BHF_NOCOV static void bhf_winafl_check_heap(void) {
    if (!HeapValidate(GetProcessHeap(), 0, NULL)) {
        fprintf(stderr, "BHF_CRASH heap corruption after this input\n");
        fflush(stderr);
        RaiseException(0xC0000374u /* STATUS_HEAP_CORRUPTION */, EXCEPTION_NONCONTINUABLE, 0,
                       NULL);
    }
}
#else
#define BHF_WINAFL_EXPORT
#endif
BHF_NOCOV BHF_WINAFL_EXPORT BHF_NOINLINE int bhf_winafl_fuzz(const char *path) {
    (void)bhf_run_file(path);
#if defined(BHF_WINAFL)
    bhf_winafl_check_heap();
#endif
    return 0;
}
#endif
/* Take the engine's pipes, stdin and stdout, to descriptors of the driver's own
 * and put the null device in their place. The target finds an empty stdin, not the
 * next input, and what it prints neither stands for an answer nor fills a pipe
 * that nobody empties; the programs it starts do not get the pipes either. Whether
 * there are such descriptors. */
BHF_NOCOV static int bhf_take_pipes(int *requests, int *answers) {
    const int null_fd = bhf_open_own(BHF_DEVNULL, O_RDWR);
#ifdef _WIN32
    *requests = _dup(0);
    *answers = _dup(1);
#else
    *requests = fcntl(0, F_DUPFD_CLOEXEC, 3);
    *answers = fcntl(1, F_DUPFD_CLOEXEC, 3);
#endif
    if (*requests < 0 || *answers < 0 || null_fd < 0) return 0;
#ifdef _WIN32
    /* Binary: the CRT would translate line ends and take 0x1A for the end. */
    _setmode(*requests, _O_BINARY);
    _setmode(*answers, _O_BINARY);
    SetHandleInformation((HANDLE)_get_osfhandle(*requests), HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation((HANDLE)_get_osfhandle(*answers), HANDLE_FLAG_INHERIT, 0);
#endif
    bhf_dup2(null_fd, 0);
    bhf_dup2(null_fd, 1);
    bhf_close_own(null_fd);
    return 1;
}
BHF_NOCOV static int bhf_is_zygote(void) {
#if defined(__linux__) && !defined(_WIN32)
    const char *zygote = getenv("BHF_ZYGOTE");
    return zygote && zygote[0] == '1' && !zygote[1];
#else
    return 0;
#endif
}
#if defined(__linux__) && defined(__GNUC__)
__attribute__((constructor(101))) BHF_NOCOV static void bhf_take_pipes_first(void) {
    struct stat in, out;
    if (getenv("BHF_PIPES_LATE") || (!getenv("BHF_FRAMED") && !bhf_is_zygote())) return;
    /* Whether there is an input file is not known here. A run by hand with one, in a
     * shell that has BHF_ZYGOTE set, keeps what it prints. */
    if (fstat(0, &in) != 0 || fstat(1, &out) != 0) return;
    if (!S_ISFIFO(in.st_mode) || !S_ISFIFO(out.st_mode)) return;
    if (!bhf_take_pipes(&bhf_requests, &bhf_answers)) _exit(1);
}
#endif
/* Take them, if that is still to do. Whether there are such descriptors. */
BHF_NOCOV static int bhf_have_pipes(void) {
    return bhf_answers >= 0 || bhf_take_pipes(&bhf_requests, &bhf_answers);
}
/* bhf_read() that a signal the target handles, such as its own timer's, does not
 * end. */
BHF_NOCOV static int bhf_read_some(int fd, void *buf, size_t n) {
    for (;;) {
        int r = (int)bhf_read(fd, buf, (unsigned)n);
#ifndef _WIN32
        if (r < 0 && errno == EINTR) continue;
#endif
        return r;
    }
}
BHF_NOCOV static int bhf_read_n(int fd, void *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        int r = bhf_read_some(fd, (unsigned char *)buf + got, n - got);
        if (r <= 0) return 0;
        got += (size_t)r;
    }
    return 1;
}
/* Milliseconds, of a clock that moves a few at a time and never back. */
#if defined(_WIN32)
#define bhf_now_ms() ((uint32_t)GetTickCount())
#else
#include <time.h>
#endif
#if !defined(_WIN32) && !defined(__linux__)
BHF_NOCOV static uint32_t bhf_now_ms(void) {
    struct timespec now = {0, 0};
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint32_t)((uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000);
}
#endif
#if defined(__linux__)
/* /proc/self/task has two links and one for each thread. 0 when unknown. */
BHF_NOCOV static unsigned bhf_threads(void) {
    struct stat tasks;
    if (stat("/proc/self/task", &tasks) != 0 || tasks.st_nlink < 3) return 0;
    return (unsigned)(tasks.st_nlink - 2);
}

/* Memory of its own, or, with MAP_SHARED, that of the processes forked from it
 * too. MAP_FAILED when there is none. */
BHF_NOCOV static void *bhf_map_own(size_t size, int sharing) {
#if defined(SYS_mmap2)
    const long call = SYS_mmap2;
#else
    const long call = SYS_mmap;
#endif
    return (void *)syscall(call, NULL, size, PROT_READ | PROT_WRITE, sharing | MAP_ANONYMOUS, -1,
                           0L);
}
BHF_NOCOV static uint32_t bhf_now_ms(void) {
    /* The kernel's own struct timespec. */
#if defined(SYS_clock_gettime)
    long now[2] = {0, 0};
    syscall(SYS_clock_gettime, CLOCK_MONOTONIC_COARSE, now);
#else
    int64_t now[2] = {0, 0};
    syscall(SYS_clock_gettime64, CLOCK_MONOTONIC_COARSE, now);
#endif
    return (uint32_t)((uint64_t)now[0] * 1000 + (uint64_t)now[1] / 1000000);
}
#endif

/* The calls of the comparison hooks. The instrumented code makes one for every
 * comparison, and for all but a few of a campaign's inputs the hook has nothing to
 * record: the calls alone are up to half of the time of a target that compares
 * much. A process that runs input after input takes them out of the program's code,
 * and puts them back for an input that is recorded. */
#if defined(__linux__) && defined(__GNUC__) && (defined(__x86_64__) || defined(__aarch64__))
#define BHF_CALLS_MAX (1u << 20)
struct bhf_text {
    unsigned char *start;
    size_t size;
};
static struct bhf_text bhf_text;
/* Where the calls are, in bytes from the start of the program's code or, on
 * AArch64, in instructions, with the number of the hook above them. */
static uint32_t *bhf_calls = 0;
static unsigned bhf_call_count = 0;
static int bhf_calls_out = 0;
#define BHF_HOOKS 16u
static uintptr_t bhf_hooks[BHF_HOOKS];
BHF_NOCOV static int bhf_text_has(struct dl_phdr_info *info, size_t size, void *data) {
    struct bhf_text *text = (struct bhf_text *)data;
    const uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    int i;
    (void)size;
    for (i = 0; i < (int)info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t from = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        uintptr_t to = from + (uintptr_t)ph->p_memsz;
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        from &= ~(page - 1u);
        text->start = (unsigned char *)from;
        text->size = (size_t)(((to + page - 1u) & ~(page - 1u)) - from);
        break;
    }
    return 1; /* the program is the first */
}
/* The number of the hook that the instruction at `at` calls, or BHF_HOOKS. An
 * instruction that is not one, or the middle of one, could look like a call to
 * exactly there: once in some ten thousand programs. Where the linker has no
 * segment for the code alone, as on AArch64, the constants are there as well, and
 * what AddressSanitizer keeps free around them. */
BHF_UNCHECKED static unsigned bhf_call_at(const unsigned char *at) {
    uintptr_t to;
    unsigned hook;
#if defined(__x86_64__)
    int32_t by;
    if (*at != 0xe8) return BHF_HOOKS;
    BHF_MEMCPY(&by, at + 1, 4);
    to = (uintptr_t)at + 5u + (uintptr_t)(intptr_t)by;
#else
    uint32_t word;
    BHF_MEMCPY(&word, at, 4);
    if (word >> 26 != 0x25u) return BHF_HOOKS;
    to = (uintptr_t)at + (uintptr_t)((intptr_t)(int32_t)(word << 6) / 16);
#endif
    for (hook = 0; hook < BHF_HOOKS; hook++)
        if (bhf_hooks[hook] == to) return hook;
    return BHF_HOOKS;
}
#if defined(__x86_64__)
#define BHF_CALL_STEP 1u
#define BHF_CALL_SIZE 5u
#define BHF_CALL_PLACE(place, hook) (place)
/* To a move of a number to %eax, which is as long, and back. The code behind a
 * call has no use for what %eax held before it. */
#define BHF_CALL_PUT(call, back) do { \
    bhf_text.start[call] = (back) ? 0xe8 : 0xb8; \
} while (0)
#else
#define BHF_CALL_STEP 4u
#define BHF_CALL_SIZE 4u
#define BHF_CALL_PLACE(place, hook) ((place) / 4u | (hook) << 28)
/* To a NOP and back. */
#define BHF_CALL_PUT(call, back) do { \
    unsigned char *at = bhf_text.start + ((call) & 0x0fffffffu) * (size_t)4; \
    uint32_t word = 0xd503201fu; \
    if (back) \
        word = 0x94000000u | (uint32_t)((bhf_hooks[(call) >> 28] - (uintptr_t)at) >> 2 & 0x3ffffffu); \
    BHF_MEMCPY(at, &word, 4); \
} while (0)
#endif
/* Find the calls, once the target has started. Not in a process with a second
 * thread, which may be running the code that would change. */
BHF_NOCOV static void bhf_calls_find(void) {
    size_t at;
    if (bhf_calls || bhf_ev_map || bhf_cmpp_map || bhf_threads() != 1) return;
    bhf_hooks[0] = (uintptr_t)__sanitizer_cov_trace_cmp1;
    bhf_hooks[1] = (uintptr_t)__sanitizer_cov_trace_cmp2;
    bhf_hooks[2] = (uintptr_t)__sanitizer_cov_trace_cmp4;
    bhf_hooks[3] = (uintptr_t)__sanitizer_cov_trace_cmp8;
    bhf_hooks[4] = (uintptr_t)__sanitizer_cov_trace_const_cmp1;
    bhf_hooks[5] = (uintptr_t)__sanitizer_cov_trace_const_cmp2;
    bhf_hooks[6] = (uintptr_t)__sanitizer_cov_trace_const_cmp4;
    bhf_hooks[7] = (uintptr_t)__sanitizer_cov_trace_const_cmp8;
    bhf_hooks[8] = (uintptr_t)__sanitizer_cov_trace_cmpf;
    bhf_hooks[9] = (uintptr_t)__sanitizer_cov_trace_cmpd;
    bhf_hooks[10] = (uintptr_t)__sanitizer_cov_trace_switch;
    bhf_hooks[11] = (uintptr_t)__sanitizer_cov_trace_div4;
    bhf_hooks[12] = (uintptr_t)__sanitizer_cov_trace_div8;
    dl_iterate_phdr(bhf_text_has, &bhf_text);
    if (!bhf_text.start || bhf_text.size >> 30) return;
    bhf_calls = (uint32_t *)bhf_map_own(BHF_CALLS_MAX * sizeof *bhf_calls, MAP_PRIVATE);
    if (bhf_calls == MAP_FAILED) {
        bhf_calls = 0;
        return;
    }
    for (at = 0; at + BHF_CALL_SIZE <= bhf_text.size && bhf_call_count < BHF_CALLS_MAX;
         at += BHF_CALL_STEP) {
        unsigned hook = bhf_call_at(bhf_text.start + at);
        if (hook < BHF_HOOKS)
            bhf_calls[bhf_call_count++] = BHF_CALL_PLACE((uint32_t)at, (uint32_t)hook);
    }
    bhf_calls_put(0);
}
/* Put the calls back into the code, or take them out. */
BHF_NOCOV static void bhf_calls_put(int back) {
    const int changes = PROT_READ | PROT_WRITE | PROT_EXEC;
    int last;
    unsigned i;
    if (!bhf_call_count || bhf_calls_out == !back) return;
    /* The target has started a thread, which may be running the code: it is as
     * it was compiled from here on. */
    last = bhf_threads() != 1;
    if ((!last || back) && !syscall(SYS_mprotect, bhf_text.start, bhf_text.size, changes)) {
        for (i = 0; i < bhf_call_count; i++) BHF_CALL_PUT(bhf_calls[i], back);
        syscall(SYS_mprotect, bhf_text.start, bhf_text.size, PROT_READ | PROT_EXEC);
#if defined(__aarch64__)
        __builtin___clear_cache((char *)bhf_text.start, (char *)bhf_text.start + bhf_text.size);
#endif
        bhf_calls_out = !back;
    }
    if (last) bhf_call_count = 0;
}
#else
#define bhf_calls_find() ((void)0)
BHF_NOCOV static void bhf_calls_put(int back) { (void)back; }
#endif
#define BHF_FRAME_MAX (1u << 20)
#define BHF_NO_MORE 0xffffffffu /* instead of a size: no more inputs for this process */
#define BHF_AHEAD 0xfffffffeu   /* instead of a size: those of bhf_run_ahead() */
/* The next framed input, {u32 length, bytes}, in a heap allocation of exactly
 * its size, as libFuzzer passes it and as a file replay does: a read one past a
 * buffer that views the input is reported here too. An empty input gets one
 * byte (ASan's malloc(0) is one as well). NULL when there is no more, and when
 * `size` is BHF_AHEAD. The engine sends an input once the one before it was
 * answered, so what is there to read is one frame, and most often all of it. Of a
 * longer one than an input can be the rest is read too, or it were the next frame. */
BHF_NOCOV static uint8_t *bhf_next_input(int fd, uint32_t *size) {
    static unsigned char chunk[4 + 16 * 1024];
    size_t got = 0, first, rest;
    uint8_t *input;
    while (got < 4) {
        int r = bhf_read_some(fd, chunk + got, sizeof chunk - got);
        if (r <= 0) return NULL;
        got += (size_t)r;
    }
    memcpy(size, chunk, 4);
    if (*size == BHF_NO_MORE || *size == BHF_AHEAD) return NULL;
    rest = *size > BHF_FRAME_MAX ? *size - BHF_FRAME_MAX : 0;
    *size -= (uint32_t)rest;
    input = (uint8_t *)malloc(*size ? *size : 1);
    if (!input) return NULL;
    first = got - 4 < *size ? got - 4 : *size;
    if (first) memcpy(input, chunk + 4, first);
    if (first < *size && !bhf_read_n(fd, input + first, *size - first)) {
        free(input);
        return NULL;
    }
    while (rest) {
        int r = bhf_read_some(fd, chunk, rest < sizeof chunk ? rest : sizeof chunk);
        if (r <= 0) break;
        rest -= (size_t)r;
    }
    return input;
}
#ifndef BHF_WATCH_BEGIN
#define BHF_WATCH_BEGIN(now) ((void)(now))
#define BHF_WATCH_END() ((void)0)
#endif

/* The process that runs the framed inputs: a target that forks and returns twice
 * leaves two, and one goes on. */
#if defined(__linux__)
/* A word that a process forked from this one finds cleared. */
static volatile int *bhf_own = 0;
#endif
#ifndef _WIN32
static pid_t bhf_loop_pid = 0;
#endif
BHF_NOCOV static int bhf_is_a_fork(void) {
#if defined(__linux__)
    /* No system call for each input. */
    if (bhf_own) return !*bhf_own;
#endif
#ifdef _WIN32
    return 0;
#else
    return bhf_pid() != bhf_loop_pid;
#endif
}
/* Run `input`, a framed one that is freed after it, from `now` on: what to answer
 * it with. A call for every input, so that a crash in the target's own entry has the
 * same caller each time: that is how the engine tells it from others. */
BHF_NOCOV BHF_NOINLINE static unsigned char bhf_run_answered(uint8_t *input, uint32_t size,
                                                             uint32_t now) {
    unsigned char ran;
    BHF_WATCH_BEGIN(now);
    bhf_heap_begin();
    bhf_run_framed(input, size);
    if (bhf_is_a_fork()) _exit(0);
    ran = bhf_heap_answer();
    /* Of a target that wrote past it, or freed it, this is the crash. */
    free(input);
    BHF_WATCH_END();
    return ran;
}
/* What the runtrace shim wrote to its log so far, counted; NULL without a shim that
 * counts. The engine reads the log after a round and takes what is new there for
 * the doing of the input that ended it. */
static const volatile uint64_t *bhf_events = NULL;
#if defined(__linux__)
extern const volatile uint64_t *bhf_shim_event_count(void) __attribute__((weak));
#define BHF_EVENTS_FIND()                                                                       \
    do {                                                                                        \
        if (bhf_shim_event_count) bhf_events = bhf_shim_event_count();                          \
        bhf_seen_open();                                                                        \
        if (bhf_seen) bhf_seen[7] = bhf_events != NULL;                                         \
    } while (0)
#else
/* There is no shim, and so no event to stop at. */
#define BHF_EVENTS_FIND()                                                                       \
    do {                                                                                        \
        bhf_seen_open();                                                                        \
        if (bhf_seen) bhf_seen[7] = 1;                                                          \
    } while (0)
#endif
/* Run the inputs the engine made ahead (`bhf_seen` has where they are), from the
 * one it names on, until one shows something, and answer for that one. A round
 * trip to the engine takes longer than most targets take for an input, and after
 * nearly all of them all it has to say is what the next one is. An input that
 * crashes, hangs or exits ends this process as any other does: which it was is in
 * the shared memory. */
BHF_NOCOV static unsigned char bhf_run_ahead(void) {
    volatile uint32_t *const words = bhf_seen;
    const unsigned char *const bytes =
        (const unsigned char *)bhf_seen + BHF_SEEN_CLASSES + bhf_cov_bytes();
    const uint64_t events = bhf_events ? *bhf_events : 0;
    const uint32_t began = bhf_now_ms();
    uint32_t now = began, at, count, limit;
    unsigned char ran = BHF_RAN;
    if (!words) return ran;
    count = words[5] < BHF_AHEAD_MOST ? words[5] : BHF_AHEAD_MOST;
    limit = words[6];
    for (at = words[4]; at < count; at++) {
        const uint32_t begin = at ? words[8 + at - 1] : 0, end = words[8 + at];
        uint8_t *input;
        /* The target can write there too. */
        if (begin > end || end > BHF_AHEAD_BYTES) break;
        input = (uint8_t *)malloc(end > begin ? end - begin : 1);
        if (!input) break;
        if (end > begin) memcpy(input, bytes + begin, end - begin);
        /* As the engine clears them before any other input. */
        words[4] = at;
        words[0] = 0;
        BHF_STACK_FORGET();
        ran = bhf_run_answered(input, end - begin, now);
        if (words[0] != BHF_SEEN_NOTHING_NEW || (bhf_events && *bhf_events != events)) break;
        now = bhf_now_ms();
        if (now - began >= limit) break;
    }
    return ran;
}
#if defined(__linux__) && !defined(_WIN32)
#include <limits.h>
#include <sys/resource.h>
/* The zygote (BHF_ZYGOTE=1, no BHF_FRAMED and no input file): a process that has
 * done the target's start-up and runs no input itself. It forks the processes
 * that do, which costs a fraction of a process start, and in a sandbox a small
 * one. There are two kinds:
 *   - A fresh run: one input in a process none ran in before it, which runs it
 *     as a process started on the input's file does: in the directory the engine
 *     names, which is its TMPDIR too, with an empty stdin, no descriptor of the
 *     engine's and a process group of its own, and out through exit(), where
 *     LeakSanitizer looks for leaks.
 *   - A persistent process: framed inputs one after another, as a harness
 *     started with BHF_FRAMED=1 takes them, from the engine's requests, until
 *     it ends.
 * The zygote does not allocate, so each of them gets the heap the first one got.
 * It ends, and what it forked with it, when the engine closes its end of the
 * requests.
 *
 * It says 'Z' when it is ready, or 'N' and ends when the target's start-up left
 * a second thread running, which a forked process would not have. Then, in host
 * byte order, each request is five u32 and two runs of bytes:
 *   [input size][time limit, ms][memory limit, MiB, 0 for none][flags]
 *   [size of the directory's path, 0 for the one the zygote started in]
 *   [the path][the input]
 * and is answered with two u32, how it went and a value. For a persistent
 * process the first is the time limit of its first input, and no path or input
 * follows but the frames. It answers each input with a byte, BHF_RAN or
 * BHF_RAN_AND_KEPT, and a frame of size BHF_AHEAD with one for the last input
 * that bhf_run_ahead() ran; when it has ended, which a frame of size BHF_NO_MORE
 * has it do, the zygote sends a byte, 0, and the answer. The stderr of a fresh
 * run is the zygote's, and all of it is written before the answer; of what a
 * persistent process writes there, only a sanitizer's report is. Kept in step with
 * crates/cli/src/fuzz/zygote.rs. */
#define BHF_ZYGOTE_READY 'Z'
#define BHF_ZYGOTE_REFUSED 'N'
#define BHF_ZYGOTE_LOWERED 1u    /* flag: run at a lower priority (nice +10) */
#define BHF_ZYGOTE_LEAK_GATE 2u  /* flag: no leak check when the heap balances */
#define BHF_ZYGOTE_PERSISTENT 4u /* flag: a persistent process */
#define BHF_ZYGOTE_KEPT 8u       /* flag: one that is not renewed when it has grown */
#define BHF_ZYGOTE_ENDED 0u      /* value: the wait status */
#define BHF_ZYGOTE_EXITED 1u     /* persistent: the target exited; value: the wait status */
#define BHF_ZYGOTE_TIMED_OUT 2u  /* value: its resident size, MiB, if that has a limit */
#define BHF_ZYGOTE_TOO_BIG 3u    /* value: its resident size, MiB */
#define BHF_ZYGOTE_NOT_RUN 4u    /* no directory, or no process, to run it in */
#define BHF_ZYGOTE_DISMISSED 5u  /* persistent: the engine sent BHF_NO_MORE */
#define BHF_ZYGOTE_IDLE_END 6u   /* persistent: ended between two inputs, and the zygote with it */
#define BHF_ZYGOTE_EXITED_KEPT 7u /* BHF_ZYGOTE_EXITED, by exit(), with BHF_RAN_AND_KEPT */
/* How often a process with a memory limit is held to it. */
#define BHF_ZYGOTE_RSS_MS 20

extern int __sanitizer_get_module_and_offset_for_pc(void *pc, char *path, size_t room,
                                                    void **offset) __attribute__((weak));
extern pid_t _Fork(void) __attribute__((weak));

struct bhf_zygote {
    pid_t pid;
    int requests, answers, start;
    /* The target's own, for the processes it runs in. */
    struct sigaction on_child;
    sigset_t mask;
    /* The mask to wait with: SIGCHLD is let in only then, so one that comes
     * before the wait is not lost. */
    sigset_t waiting;
};

/* /proc/<pid>/statm, open; negative when it cannot be. */
BHF_NOCOV static int bhf_open_statm(pid_t pid) {
    char path[40] = "/proc/", digits[24];
    unsigned long number = (unsigned long)pid;
    size_t at = 6, count = 0;
    do digits[count++] = (char)('0' + number % 10);
    while ((number /= 10) != 0);
    while (count) path[at++] = digits[--count];
    memcpy(path + at, "/statm", sizeof "/statm");
    return bhf_open_own(path, O_RDONLY);
}
/* The resident size, in MiB, of the process whose statm is open as `statm`: the
 * second number there, in pages. 0 when unknown. */
BHF_NOCOV static uint32_t bhf_resident_mb(int statm) {
    char text[128];
    uint64_t pages = 0;
    ssize_t got = pread(statm, text, sizeof text, 0), at = 0;
    while (at < got && text[at] != ' ') at++;
    for (at++; at < got && text[at] >= '0' && text[at] <= '9'; at++)
        pages = pages * 10 + (uint64_t)(text[at] - '0');
    return (uint32_t)((pages * (uint64_t)sysconf(_SC_PAGESIZE)) >> 20);
}

/* Only there for SIGCHLD to end a wait: one that is ignored does not. */
BHF_NOCOV static void bhf_zygote_on_child(int sig) { (void)sig; }

/* What is left, in ms, of the time limit of the input under way: `persistent`
 * has one that started when it says, any other run at `begun`. */
BHF_NOCOV static int64_t bhf_time_left(const uint32_t *request, uint32_t begun, int persistent) {
    uint32_t limit = request[1];
    if (persistent) {
        begun = bhf_watched->started;
        /* Between two inputs. One that starts now has all of it. */
        if (!begun) return limit;
        if (!bhf_watched->done) limit = request[0];
    }
    return (int64_t)limit - (int64_t)(uint32_t)(bhf_now_ms() - begun);
}

/* Wait for the process `pid` of `request` to end, or end it at its limits, and
 * with it whatever it started and left in its process group. Whether the engine
 * is still there to be answered. The limit of a persistent process's memory is one of
 * the input under way. Once it has taken three quarters of what there was for it, the
 * process is told, to be renewed before an input has to answer for those before it. */
BHF_NOCOV static int bhf_zygote_wait(const struct bhf_zygote *zygote, pid_t pid,
                                     const uint32_t *request, uint32_t *answer) {
    const int persistent = (request[3] & BHF_ZYGOTE_PERSISTENT) != 0;
    const uint32_t begun = bhf_now_ms(), rss_mb = request[2];
    int status = 0, engine = 1, statm = rss_mb ? bhf_open_statm(pid) : -1;
    uint32_t much = 0;
    answer[0] = BHF_ZYGOTE_ENDED;
    for (;;) {
        /* No event asked for: that the other end is closed is always told. */
        struct pollfd hangup = {zygote->requests, 0, 0};
        siginfo_t info;
        struct timespec wait;
        int64_t left;
        memset(&info, 0, sizeof info);
        if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT) != 0 && errno != EINTR)
            break;
        if (info.si_pid == pid) break;
        left = bhf_time_left(request, begun, persistent);
        if (left <= 0) {
            answer[0] = BHF_ZYGOTE_TIMED_OUT;
            if (statm >= 0) answer[1] = bhf_resident_mb(statm);
            break;
        }
        if (statm >= 0) {
            uint32_t resident = bhf_resident_mb(statm);
            if (!much) much = 1 + resident + (rss_mb > resident ? (rss_mb - resident) / 4 * 3 : 0);
            if (persistent && resident > much) bhf_watched->held = much;
            if (resident > rss_mb && (!persistent || bhf_watched->started)) {
                answer[0] = BHF_ZYGOTE_TOO_BIG;
                answer[1] = resident;
                break;
            }
            if (left > BHF_ZYGOTE_RSS_MS) left = BHF_ZYGOTE_RSS_MS;
        }
        wait.tv_sec = (time_t)(left / 1000);
        wait.tv_nsec = (long)(left % 1000) * 1000000;
        bhf_stored(&hangup, sizeof hangup);
        bhf_stored(&wait, sizeof wait);
        if (ppoll(&hangup, 1, &wait, &zygote->waiting) > 0) {
            engine = 0;
            break;
        }
    }
    if (statm >= 0) bhf_close_own(statm);
    /* Until it is reaped, no other process can have its number. */
    kill(-pid, SIGKILL);
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (answer[0] == BHF_ZYGOTE_ENDED) answer[1] = (uint32_t)status;
    return engine;
}

/* Fork a process to run inputs in: with a process group of its own, the signal
 * state the target's start-up left, and an end no later than the zygote's.
 * Nothing is run that was registered to run at a fork: the target has made
 * none, and what AddressSanitizer does there for other threads, which there are
 * none of, takes as long as the fork. */
BHF_NOCOV static pid_t bhf_zygote_fork(const struct bhf_zygote *zygote) {
    pid_t pid = _Fork ? _Fork() : fork();
    if (pid > 0) setpgid(pid, pid);
    if (pid != 0) return pid;
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if ((pid_t)syscall(SYS_getppid) != zygote->pid) _exit(1);
    setpgid(0, 0);
    sigaction(SIGCHLD, &zygote->on_child, NULL);
    sigprocmask(SIG_SETMASK, &zygote->mask, NULL);
    bhf_close_own(zygote->start);
    return 0;
}

/* Whether this process holds so much more than it did at first that it had
 * better be renewed: a target that keeps memory or descriptors of every input
 * runs out of them, and threads it leaves behind take turns with every other. */
BHF_NOCOV static int bhf_has_grown(void) {
    static long first_kib = 0;
    static unsigned long first_tasks = 0;
    struct rusage used;
    struct rlimit files;
    struct stat tasks;
    int lowest;
    /* A link for each thread, beside the directory's own two. */
    if (stat("/proc/self/task", &tasks) == 0) {
        if (!first_tasks) first_tasks = (unsigned long)tasks.st_nlink;
        if ((unsigned long)tasks.st_nlink > 2 * first_tasks + 64) return 1;
    }
    if (getrusage(RUSAGE_SELF, &used) == 0) {
        if (!first_kib) first_kib = used.ru_maxrss;
        if (used.ru_maxrss > 2 * first_kib + (512L << 10)) return 1;
    }
    lowest = fcntl(0, F_DUPFD_CLOEXEC, 0);
    if (lowest < 0) return 1;
    bhf_close_own(lowest);
    return getrlimit(RLIMIT_NOFILE, &files) == 0 && (rlim_t)lowest >= files.rlim_cur / 2;
}
/* How often it is asked, in inputs. */
#define BHF_GROWN_EVERY 64
/* Whether this process still holds what it was seen to (bhf_watch.held), and not only
 * an input that is done with it. */
BHF_NOCOV static int bhf_holds_much(void) {
    const uint32_t much = bhf_watched->held;
    uint32_t resident;
    int statm;
    bhf_watched->held = 0;
    statm = bhf_open_statm(bhf_watched_pid);
    if (statm < 0) return 0;
    resident = bhf_resident_mb(statm);
    bhf_close_own(statm);
    return resident > much;
}

/* A persistent process: runs the framed inputs, and does not return. */
__attribute__((noreturn)) BHF_NOCOV static void bhf_zygote_framed(const struct bhf_zygote *zygote,
                                                                  uint32_t flags) {
    uint32_t looked = 0;
    int report;
    bhf_watched_pid = bhf_loop_pid = bhf_pid();
#if defined(MADV_WIPEONFORK)
    {
        volatile int *own = (volatile int *)bhf_map_own(4096, MAP_PRIVATE);
        if (own != MAP_FAILED && madvise((void *)own, 4096, MADV_WIPEONFORK) == 0) {
            *own = 1;
            bhf_own = own;
        }
    }
#endif
    setenv("BHF_FRAMED", "1", 1);
    report = fcntl(2, F_DUPFD_CLOEXEC, 3);
    dup2(0, 2);
    bhf_report_fd = report;
    if (report >= 0 && __sanitizer_set_report_fd)
        __sanitizer_set_report_fd((void *)(uintptr_t)report);
    /* What all its inputs left behind is no one input's leak. */
    bhf_leaks_ruled_out = 1;
    for (;;) {
        uint32_t size = 0;
        unsigned char ran;
        uint8_t *input = bhf_next_input(zygote->requests, &size);
        if (input) ran = bhf_run_answered(input, size, bhf_now_ms());
        else if (size == BHF_AHEAD) ran = bhf_run_ahead();
        else _exit(size == BHF_NO_MORE ? BHF_ZYGOTE_DISMISSED : 0);
        bhf_stored(&ran, 1);
        if (write(zygote->answers, &ran, 1) != 1) _exit(0);
        if (flags & BHF_ZYGOTE_KEPT) continue;
        if (!bhf_watched->held || !bhf_holds_much()) {
            if (bhf_watched->done - looked < BHF_GROWN_EVERY) continue;
            looked = bhf_watched->done;
            if (!bhf_has_grown()) continue;
        }
        bhf_watched->renewed = 1;
        _exit(0);
    }
}

/* Have a persistent process run what the engine sends, and another one go on for
 * it when it has grown. Whether the zygote is still of use. */
BHF_NOCOV static int bhf_zygote_persist(const struct bhf_zygote *zygote, const uint32_t *request) {
    unsigned char end[1 + 2 * sizeof(uint32_t)] = {0};
    uint32_t answer[2] = {BHF_ZYGOTE_NOT_RUN, 0};
    do {
        pid_t pid;
        memset((void *)bhf_watched, 0, sizeof *bhf_watched);
        pid = bhf_zygote_fork(zygote);
        if (pid == 0) bhf_zygote_framed(zygote, request[3]);
        if (pid < 0) break;
        if (!bhf_zygote_wait(zygote, pid, request, answer)) return 0;
    } while (bhf_watched->renewed);
    if (answer[0] != BHF_ZYGOTE_NOT_RUN) {
        const int exited = answer[0] == BHF_ZYGOTE_ENDED && WIFEXITED((int)answer[1]);
        /* No input was under way, whatever ended it. */
        if (!bhf_watched->started)
            answer[0] = exited && WEXITSTATUS((int)answer[1]) == BHF_ZYGOTE_DISMISSED
                ? BHF_ZYGOTE_DISMISSED : BHF_ZYGOTE_IDLE_END;
        else if (bhf_watched->exited && exited)
            answer[0] = bhf_watched->kept ? BHF_ZYGOTE_EXITED_KEPT : BHF_ZYGOTE_EXITED;
    }
    memcpy(end + 1, answer, sizeof answer);
    bhf_stored(end, sizeof end);
    if (write(zygote->answers, end, sizeof end) != (ssize_t)sizeof end) return 0;
    /* The next frame may be in the pipe already, where the next request was to
     * be. */
    return answer[0] != BHF_ZYGOTE_IDLE_END && answer[0] != BHF_ZYGOTE_NOT_RUN;
}

/* Returns, in a fresh run, once the input ran. */
BHF_NOCOV static int bhf_zygote_main(void) {
    static char dir[PATH_MAX];
    struct bhf_zygote zygote;
    struct sigaction action;
    sigset_t child;
    unsigned char *given = NULL;
    size_t room = 0;
    char ready = BHF_ZYGOTE_READY;
    int counts_heap;
    if (!bhf_have_pipes()) return 1;
    zygote.requests = bhf_requests;
    zygote.answers = bhf_answers;
    zygote.pid = bhf_pid();
    zygote.start = bhf_open_own(".", O_RDONLY | O_DIRECTORY);
    bhf_watched = (struct bhf_watch *)bhf_map_own(4096, MAP_SHARED);
    if (bhf_watched == MAP_FAILED) return 1;
    memset(&action, 0, sizeof action);
    action.sa_handler = bhf_zygote_on_child;
    sigemptyset(&action.sa_mask);
    bhf_stored(&action, sizeof action);
    sigemptyset(&child);
    sigaddset(&child, SIGCHLD);
    sigaction(SIGCHLD, &action, &zygote.on_child);
    sigprocmask(SIG_BLOCK, &child, &zygote.mask);
    zygote.waiting = zygote.mask;
    sigdelset(&zygote.waiting, SIGCHLD);
    bhf_stored(&zygote, sizeof zygote);
    counts_heap = bhf_heap_count();
    /* What start-up reached is no input's, as in the framed loop. */
    bhf_framed = 1;
    bhf_c8_flush();
    bhf_input_running = 0;
    /* What the start-up left in a stream's buffer is written once, not by
     * every process. */
    fflush(NULL);
    if (bhf_threads() != 1) ready = BHF_ZYGOTE_REFUSED;
    bhf_calls_find();
    BHF_EVENTS_FIND();
    /* A sanitizer reads the list of the loaded modules for its first report, and
     * so once for all that are forked from here. */
    if (__sanitizer_get_module_and_offset_for_pc) {
        void *offset;
        __sanitizer_get_module_and_offset_for_pc((void *)(uintptr_t)bhf_run_one_bytes, dir,
                                                 sizeof dir, &offset);
    }
    bhf_stored(&ready, 1);
    if (write(zygote.answers, &ready, 1) != 1 || ready != BHF_ZYGOTE_READY) _exit(0);
    for (;;) {
        uint32_t request[5], answer[2] = {BHF_ZYGOTE_NOT_RUN, 0};
        pid_t pid;
        if (!bhf_read_n(zygote.requests, request, sizeof request)) break;
        if (request[3] & BHF_ZYGOTE_PERSISTENT) {
            if (fchdir(zygote.start) != 0 || !bhf_zygote_persist(&zygote, request)) break;
            continue;
        }
        if (request[4] >= sizeof dir || !bhf_read_n(zygote.requests, dir, request[4])) break;
        dir[request[4]] = 0;
        if (request[0] > room) {
            if (given) munmap(given, room);
            room = ((size_t)request[0] + 0xffff) & ~(size_t)0xffff;
            given = (unsigned char *)bhf_map_own(room, MAP_PRIVATE);
            if (given == MAP_FAILED) break;
        }
        if (!bhf_read_n(zygote.requests, given, request[0])) break;
        pid = (dir[0] ? chdir(dir) : fchdir(zygote.start)) == 0 ? bhf_zygote_fork(&zygote) : -1;
        if (pid == 0) {
            uint8_t *input;
            bhf_watched = NULL;
            if ((request[3] & BHF_ZYGOTE_LOWERED) && nice(10) == -1) {
                /* As it is, then. */
            }
            bhf_close_own(zygote.requests);
            bhf_close_own(zygote.answers);
            if (dir[0]) setenv("TMPDIR", dir, 1);
            input = (uint8_t *)malloc(request[0] ? request[0] : 1);
            if (!input) _exit(1);
            if (request[0]) memcpy(input, given, request[0]);
            if (given) munmap(given, room);
            bhf_heap_begin();
            BHF_STACK_BEGIN();
            bhf_run_one_bytes(input, request[0]);
            bhf_leaks_ruled_out =
                counts_heap && (request[3] & BHF_ZYGOTE_LEAK_GATE) && bhf_heap_balances();
            bhf_stack_wipe();
            free(input);
            return 0;
        }
        if (pid > 0 && !bhf_zygote_wait(&zygote, pid, request, answer)) break;
        bhf_stored(answer, sizeof answer);
        if (write(zygote.answers, answer, sizeof answer) != (ssize_t)sizeof answer) break;
    }
    _exit(0);
}
#endif
/* Not instrumented either: the driver's functions that are inlined here would
 * be, whatever they are marked. */
BHF_NOCOV int main(int argc, char **argv) {
#if defined(__linux__) && !defined(_WIN32)
    /* As bhf runs a harness: it reads the report, never the dump. */
    const char *dumps = getenv("BHF_CORE_DUMPS");
    bhf_dumps_core = !dumps || dumps[0] != '0' || dumps[1];
#endif
    BHF_FATAL_SIGNAL_INSTALL();
    if (!getenv("BHF_PIPES_LATE") && (getenv("BHF_FRAMED") || (argc < 2 && bhf_is_zygote()))
        && !bhf_have_pipes())
        return 1;
    BHF_FUZZER_INITIALIZE(&argc, &argv);
#ifdef _WIN32
    /* Install the crash handler that makes a fault a detectable exit under wine. */
    bhf_win_install_crash_handler();
#endif
    /* GCC-family builds (and Windows) instrument with `-fsanitize-coverage=trace-pc`,
     * which — unlike clang's `trace-pc-guard` — has NO guard-init callback to open
     * the coverage/cmplog SHM maps. Open them here for every platform. The opens are
     * idempotent (`if (bhf_cov_map) return;`), so this is a no-op on the clang
     * path where `__sanitizer_cov_trace_pc_guard_init` already opened them before
     * main(). Without this, a GCC-built harness leaves the maps NULL and every
     * `__sanitizer_cov_trace_pc` edge callback early-returns — the whole run
     * silently degrades to black-box (zero-coverage) fuzzing. */
    bhf_maps_open();
    bhf_vp_open();
    bhf_cmplog_open();
    bhf_diff_open();
    BHF_ENDS_INSTALL();
    /* Persistent fork-server framed protocol (BHF_FRAMED=1): write a ready
     * byte, then loop reading {u32 LE length, bytes} and replying one sync byte
     * per input (#427), BHF_RAN or BHF_RAN_AND_KEPT. */
    if (getenv("BHF_FRAMED")) {
        const unsigned char ready = BHF_RAN;
#ifndef _WIN32
        bhf_loop_pid = bhf_pid();
#endif
        if (!bhf_have_pipes()) return 1;
        /* What start-up reached is no input's. */
        bhf_framed = 1;
        bhf_c8_flush();
        bhf_input_running = 0;
        bhf_heap_count();
        bhf_calls_find();
        BHF_EVENTS_FIND();
        bhf_stored(&ready, 1);
        if (bhf_write(bhf_answers, &ready, 1) != 1) return 1;
        for (;;) {
            uint32_t len = 0;
            unsigned char ran;
            uint8_t *input = bhf_next_input(bhf_requests, &len);
            if (input) ran = bhf_run_answered(input, len, 0);
            else if (len == BHF_AHEAD) ran = bhf_run_ahead();
            else break;
            bhf_stored(&ran, 1);
            if (bhf_write(bhf_answers, &ran, 1) != 1) break;
        }
        return 0;
    }
    if (argc < 2) {
#if defined(__linux__) && !defined(_WIN32)
        if (bhf_is_zygote()) return bhf_zygote_main();
#endif
        return 0;
    }
    /* Of several inputs, each runs in what the ones before it left. */
    for (int i = 1; i < argc; i++) {
        /* A replay of an input that is not there ran nothing: say so, and fail,
         * instead of exiting 0 as if the input ran clean. */
        FILE *probe = fopen(argv[i], "rb");
        if (!probe) {
            fprintf(stderr, "bhf: cannot open input '%s'\n", argv[i]);
            return 2;
        }
        fclose(probe);
#ifdef _WIN32
        bhf_winafl_fuzz(argv[i]);
#else
        (void)bhf_run_file(argv[i]);
#endif
    }
    return 0;
}
