// SPDX-License-Identifier: Apache-2.0

/* ThreadSanitizer's side of tsan.rs. Its runtime has these two functions,
 * which stand for reads as well as writes, and in any other program they are
 * NULL. */
__attribute__((weak)) void AnnotateIgnoreWritesBegin(const char *file, int line);
__attribute__((weak)) void AnnotateIgnoreWritesEnd(const char *file, int line);

void bhf_tsan_look_away(void) {
    if (AnnotateIgnoreWritesBegin) AnnotateIgnoreWritesBegin(__FILE__, __LINE__);
}

void bhf_tsan_look_back(void) {
    if (AnnotateIgnoreWritesEnd) AnnotateIgnoreWritesEnd(__FILE__, __LINE__);
}
