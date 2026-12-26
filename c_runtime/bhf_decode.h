/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BHF_DECODE_H
#define BHF_DECODE_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

/* BHF_WINDOWS_CRT: the harness is built for Windows, against its C runtime
 * (MSVC's UCRT or MinGW-w64's): by cl, clang-cl, clang for *-windows-msvc, or
 * MinGW's gcc or clang, each of which defines _WIN32 with _MSC_VER or
 * __MINGW32__ and none of which builds an ELF or Mach-O object. `_WIN32` alone
 * does not say so: bhf's Windows platform stub defines it, with a stand-in
 * _MSC_VER, over the host's own C library, so a target's Windows branch
 * builds on Linux, and that build has POSIX's calls and not Windows'. The
 * harness templates select their Windows code by it too. */
#if !defined(BHF_WINDOWS_CRT) && defined(_WIN32) && \
    (defined(_MSC_VER) || defined(__MINGW32__)) && \
    !defined(__unix__) && !defined(__ELF__) && !defined(__APPLE__)
#define BHF_WINDOWS_CRT 1
#endif
#if defined(BHF_WINDOWS_CRT)
#include <stdio.h>
#endif

#if !defined(__cplusplus) && (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 199901L)
#ifndef inline
#if defined(_MSC_VER)
#define inline __inline
#else
#define inline __inline__
#endif
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bhf_cursor {
    const uint8_t *data;
    size_t size;
    size_t pos;
} bhf_cursor;

static inline bhf_cursor bhf_open(const uint8_t *data, size_t size) {
    /* Field assignment, not a compound initializer with runtime values: the
     * latter is a C99 extension that a strict C89 compiler (-std=c89 -ansi
     * -pedantic) rejects. M22: legacy C targets are recompiled with a modern
     * clang in -std=c89 mode, so the runtime must be genuinely C89-clean. */
    bhf_cursor c;
    c.data = data;
    c.size = size;
    c.pos = 0;
    return c;
}

static inline size_t bhf_remaining(const bhf_cursor *c) {
    return c->size > c->pos ? c->size - c->pos : 0;
}

/* ---- op-program control channel -------------------------------------------
 *
 * A sequence harness needs two things from one input: an ordered program of
 * OPERATIONS, and the ARGUMENT bytes each operation consumes. Drawing both from
 * the same forward cursor makes the program byte-fragile — `bhf_c_string`
 * consumes a 2-byte length prefix plus a payload, so a single length-changing
 * edit anywhere re-frames every downstream operation selector, and the engine's
 * structure-aware sequence mutator cannot describe the input at all.
 *
 * So the control channel is a CONTIGUOUS block reserved at the END of the
 * input, at a FIXED stride of one byte per slot — the same separation
 * libFuzzer's own FuzzedDataProvider makes, for the same reason:
 *
 *     [ argument data, forward ...... | count | slot_0 | slot_1 | ... ]
 *                                       ^ size - ctrl_len        ^ size - 1
 *
 * Each slot is BHF_CTRL_SLOT bytes wide.
 *
 * A mutation in the argument region no longer re-frames a selector, so the op
 * program survives havoc, splice and cmplog edits that change length. Slot i
 * lives at `size - ctrl_len + 1 + i`: one byte per step, ASCENDING with step
 * order, which is what lets the engine describe the program as ordered,
 * non-overlapping byte spans.
 *
 * Reads past the front of the control region return 0, so a short input is a
 * short program rather than an out-of-bounds read. */
/* One selector byte plus a 4-byte value per operation slot — the encoding the
 * engine's bounded-value decoder understands. */
#define BHF_CTRL_SLOT 5
/* One count byte, then one slot per possible step. */
#define BHF_CTRL_LEN(max_steps) ((size_t)1 + (size_t)(max_steps) * BHF_CTRL_SLOT)

/* Open a cursor over the ARGUMENT region only, so argument decoding can never
 * consume a control byte (which would make one byte mean two things and couple
 * an argument edit to a program edit). `ctrl_len` includes an optional
 * portfolio byte, one count byte, and one slot per possible step. A too-short
 * input has no encoded control tail, so all of it remains argument data; tiny
 * bootstrap/project seeds therefore reach the target immediately. */
static inline bhf_cursor bhf_open_data(const uint8_t *data, size_t size, size_t ctrl_len) {
    bhf_cursor c;
    c.data = data;
    c.size = size > ctrl_len ? size - ctrl_len : size;
    c.pos = 0;
    return c;
}

static inline size_t bhf_ctrl_step_count(const uint8_t *data, size_t size, size_t max_steps) {
    size_t ctrl_len = BHF_CTRL_LEN(max_steps);
    if (max_steps == 0 || size < ctrl_len) return 0;
    return (size_t)data[size - ctrl_len] % (max_steps + 1);
}

/* Decode one bounded control value, byte-for-byte the way the engine's
 * `decode_bounded_range` does. The two MUST agree: the engine describes these
 * slots to its structure-aware sequence mutator, and if the harness read them
 * by a different rule the mutator would be retargeting operations the harness
 * never selects.
 *
 * Slot layout is a selector byte plus a 4-byte little-endian value. A selector
 * divisible by 4 means "take a boundary value" (min, min+1, max-1, max, ...);
 * anything else means "take the 32-bit value, modulo the range". */
static inline uint32_t bhf_ctrl_bounded(const uint8_t *data, size_t at, uint32_t min,
                                       uint32_t max) {
    uint8_t selector;
    uint32_t raw;
    if (max <= min) return min;
    selector = data[at];
    if (selector % 4 == 0) {
        switch (selector % 6) {
        case 0: raw = min; break;
        case 1: raw = min + 1; break;
        case 2: raw = max - 1; break;
        case 3: raw = max; break;
        case 4: raw = 0; break;
        default: raw = 0xffffffffu; break;
        }
        if (raw < min) raw = min;
        if (raw > max) raw = max;
        return raw;
    }
    raw = (uint32_t)data[at + 1]
        | ((uint32_t)data[at + 2] << 8)
        | ((uint32_t)data[at + 3] << 16)
        | ((uint32_t)data[at + 4] << 24);
    return min + raw % (max - min + 1);
}

static inline uint32_t bhf_ctrl_op(const uint8_t *data, size_t size, size_t step,
                                  size_t max_steps, uint32_t op_count) {
    size_t ctrl_len = BHF_CTRL_LEN(max_steps);
    size_t at;
    if (op_count == 0 || step >= max_steps || size < ctrl_len) return 0;
    at = size - ctrl_len + 1 + step * BHF_CTRL_SLOT;
    return bhf_ctrl_bounded(data, at, 0, op_count - 1);
}

static inline uint8_t bhf_u8(bhf_cursor *c) {
    if (bhf_remaining(c) == 0) return 0;
    return c->data[c->pos++];
}

static inline int32_t bhf_i32(bhf_cursor *c) {
    uint32_t v = 0;
    int i;
    for (i = 0; i < 4 && bhf_remaining(c) > 0; ++i) {
        v |= ((uint32_t)c->data[c->pos++]) << (i * 8);
    }
    return (int32_t)v;
}

static inline int64_t bhf_i64(bhf_cursor *c) {
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8 && bhf_remaining(c) > 0; ++i) {
        v |= ((uint64_t)c->data[c->pos++]) << (i * 8);
    }
    return (int64_t)v;
}

static inline int32_t bhf_bounded_i32(bhf_cursor *c, int32_t lo, int32_t hi) {
    uint32_t range = (uint32_t)(hi - lo) + 1u;
    uint32_t raw = (uint32_t)bhf_i32(c);
    if (hi <= lo) return lo;
    return lo + (int32_t)(raw % range);
}

static inline size_t bhf_bounded_length(bhf_cursor *c, size_t lo, size_t hi) {
    size_t range = (hi - lo) + 1;
    size_t raw = (size_t)bhf_i64(c);
    if (hi <= lo) return lo;
    return lo + (raw % range);
}

/* Allocate a NUL-terminated heap buffer of up to `max` bytes. A 16-bit
 * little-endian length prefix is read first (clamped to [0, max] and to
 * remaining bytes) so that subsequent parameters still see fresh input. The
 * target always receives a valid (possibly empty) pointer. Caller frees with
 * free(). */
static inline char *bhf_c_string(bhf_cursor *c, size_t max) {
    uint16_t prefix = 0;
    size_t avail;
    size_t want;
    char *out;
    prefix |= (uint16_t)bhf_u8(c);
    prefix |= ((uint16_t)bhf_u8(c)) << 8;
    avail = bhf_remaining(c);
    want = (size_t)prefix;
    if (want > max) want = max;
    if (want > avail) want = avail;
    out = (char *)malloc(want + 1);
    if (!out) return NULL;
    if (want > 0) memcpy(out, c->data + c->pos, want);
    out[want] = '\0';
    c->pos += want;
    return out;
}

/* Like bhf_c_string, but the ALLOCATION is a fixed `cap` rather than a
 * fuzzer-chosen length.
 *
 * A WRITABLE `char *` parameter is an output (or in-out) buffer: the callee may
 * write into it, and the capacity it requires is stated only at the call site,
 * never in the signature. Sizing the allocation from the input therefore makes
 * any write into it a guaranteed heap overflow reported against the target.
 * Measured on libexpat's `getXMLCharset(const char *buf, char *charset)`, which
 * does `strcpy(charset, "us-ascii")` and whose only real caller declares
 * `char buf[CHARSET_MAX]`: a 1-byte fuzzer-chosen allocation made ASan fire on
 * correct library code.
 *
 * The CONTENT is still fuzz-driven — up to `cap` input bytes are copied — so an
 * in-out or plain input use loses nothing. Caller frees with free(). */
static inline char *bhf_c_string_out(bhf_cursor *c, size_t cap) {
    size_t avail;
    size_t want;
    char *out;
    out = (char *)malloc(cap + 1);
    if (!out) return NULL;
    memset(out, 0, cap + 1);
    avail = bhf_remaining(c);
    want = avail < cap ? avail : cap;
    if (want > 0) memcpy(out, c->data + c->pos, want);
    c->pos += want;
    return out;
}

/* Like bhf_c_string, but NEUTRALISES printf-style format specifiers by replacing
 * every '%' with a space. A variadic format function (log.c's
 * `log_log(..., const char *fmt, ...)`) takes a format string, but the harness
 * passes NO matching variadic arguments — so a '%s'/'%n' in a fuzzed format makes
 * vfprintf read a garbage vararg and crash. That is a harness format/argument
 * MISMATCH (the function is fine when called with matching args), not a target
 * bug; a %-free format calls it correctly. Used for parameters named fmt/format. */
static inline char *bhf_c_format_string(bhf_cursor *c, size_t max) {
    char *out = bhf_c_string(c, max);
    if (out) {
        char *p;
        for (p = out; *p; ++p) {
            if (*p == '%') {
                *p = ' ';
            }
        }
    }
    return out;
}

/* Wide-char (wchar_t) analog of bhf_c_string: a NUL-terminated heap wchar_t
 * buffer of up to `max` characters, decoded from the fuzz bytes (a 16-bit LE
 * length prefix, clamped to [0, max] and to the remaining whole wchar_t units).
 * For wide-string parameters (`const wchar_t *path`). Without this a wchar_t*
 * param decays to a pointer at a single non-NUL stack unit and the callee's
 * wcslen walks off the end (a harness false OOB). Caller frees with free(). */
static inline wchar_t *bhf_wc_string(bhf_cursor *c, size_t max) {
    uint16_t prefix = 0;
    size_t avail_chars;
    size_t want;
    size_t nbytes;
    wchar_t *out;
    prefix |= (uint16_t)bhf_u8(c);
    prefix |= ((uint16_t)bhf_u8(c)) << 8;
    want = (size_t)prefix;
    if (want > max) want = max;
    avail_chars = bhf_remaining(c) / sizeof(wchar_t);
    if (want > avail_chars) want = avail_chars;
    out = (wchar_t *)malloc((want + 1) * sizeof(wchar_t));
    if (!out) return NULL;
    nbytes = want * sizeof(wchar_t);
    if (nbytes > 0) memcpy(out, c->data + c->pos, nbytes);
    out[want] = 0;
    c->pos += nbytes;
    return out;
}

/* A readable FILE* over the `size` bytes at `buf` (a FILE* parameter's
 * stream), or a fresh empty stream when `size` is 0; NULL on failure. POSIX
 * has fmemopen. The Windows C runtime does not, so there the bytes go to a
 * temporary file that is deleted when the stream is closed, rewound to its
 * start. A macro, so a translation unit that never opens a stream does not
 * need fmemopen declared (a -std=c89 build does not declare it). */
#if defined(BHF_WINDOWS_CRT)
static inline FILE *bhf_win_fmemopen(const unsigned char *buf, size_t size) {
    FILE *stream = NULL;
    char *name = _tempnam(NULL, "bhf_in");
    if (name && fopen_s(&stream, name, "w+bTD") != 0) stream = NULL;
    free(name);
    if (stream && size && fwrite(buf, 1, size, stream) != size) {
        fclose(stream);
        return NULL;
    }
    if (stream) rewind(stream);
    return stream;
}
#define bhf_fmemopen(buf, size) bhf_win_fmemopen((buf), (size))
#else
#define bhf_fmemopen(buf, size) ((size) ? fmemopen((buf), (size), "r+") : tmpfile())
#endif

/* Write `size` bytes of `data` to a fresh temp file and return its path (stored
 * in caller-owned `path_buf`, which MUST be at least `bhf_tempfile_path_len`
 * bytes), or NULL on failure. For APIs that take a FILE PATH (not a FILE* or a
 * buffer) — the file's CONTENT is the fuzz input, mirroring `fmemopen` for FILE*.
 * The caller unlinks `path_buf` after the call. POSIX only; on platforms without
 * mkstemp the path-param falls back to an empty-string decoder upstream. */
#define bhf_tempfile_path_len 48
#if defined(__unix__) || defined(__APPLE__) || defined(__linux__)
#include <unistd.h>
#if defined(__linux__) && defined(__GNUC__)
/* The driver's own way, in memory. Only a build without the driver is without it. */
extern const char *bhf_driver_tempfile(const uint8_t *data, size_t size, char *path_buf,
                                       size_t room) __attribute__((weak));
#endif
static inline const char *bhf_make_tempfile(const uint8_t *data, size_t size, char *path_buf) {
    static const char tmpl[] = "/tmp/bhf_inXXXXXX";
    int fd;
#if defined(__linux__) && defined(__GNUC__)
    if (bhf_driver_tempfile &&
        bhf_driver_tempfile(data, size, path_buf, bhf_tempfile_path_len)) {
        return path_buf;
    }
#endif
    memcpy(path_buf, tmpl, sizeof(tmpl));
    fd = mkstemp(path_buf);
    if (fd < 0) return NULL;
    if (size) {
        ssize_t w = write(fd, data, size);
        (void)w;
    }
    close(fd);
    return path_buf;
}
#else
static inline const char *bhf_make_tempfile(const uint8_t *data, size_t size, char *path_buf) {
    (void)data;
    (void)size;
    if (path_buf) path_buf[0] = '\0';
    return NULL;
}
#endif

/* Opt-in explicit length for the bytes a call's whole-input parameters take
 * (BHF_BUFFER_LEN_DIMENSION=1 at generation): a 32-bit little-endian length L,
 * then the next min(L, remaining) bytes, which the cursor moves past. Returns
 * a pointer to them and stores their count in *size. */
static inline const uint8_t *bhf_take_sized(bhf_cursor *c, size_t *size) {
    size_t want = (size_t)(uint32_t)bhf_i32(c);
    size_t avail = bhf_remaining(c);
    const uint8_t *at = c->data + c->pos;
    if (want > avail) want = avail;
    *size = want;
    c->pos += want;
    return at;
}

/* The bytes of one buffer of a call that takes several: as bhf_take_sized,
 * a 32-bit little-endian length L, then the next min(L, remaining) bytes,
 * which the cursor moves past, but returned as a heap copy of its own, so a
 * read past it is a heap overflow the sanitizer reports instead of a read of
 * the next buffer's bytes. The copy holds max(those bytes, capacity, 1)
 * bytes, zero past those bytes: capacity 0 gives exactly them, and a buffer
 * with no length of its own passes the input size, so it stays as large as
 * the input. Stores their count in *size and their offset in the input in
 * *at. Caller frees the copy with free(). */
static inline uint8_t *bhf_take_sized_copy(bhf_cursor *c, size_t *size, size_t *at,
                                           size_t capacity) {
    const uint8_t *from = bhf_take_sized(c, size);
    size_t n = *size > capacity ? *size : capacity;
    uint8_t *copy = (uint8_t *)calloc(n ? n : 1, 1);
    *at = (size_t)(from - c->data);
    if (!copy) {
        *size = 0;
        return NULL;
    }
    if (*size) memcpy(copy, from, *size);
    return copy;
}

/* Lend the rest of the input as a (ptr, size) span. Lifetime matches the
 * cursor's backing buffer (the libFuzzer input). No allocation. */
static inline void bhf_data_slice(bhf_cursor *c, const uint8_t **ptr, size_t *size) {
    *ptr = c->data + c->pos;
    *size = bhf_remaining(c);
    c->pos = c->size;
}

#ifdef __cplusplus
}
#endif

#endif /* BHF_DECODE_H */
