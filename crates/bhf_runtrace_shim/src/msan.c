// SPDX-License-Identifier: Apache-2.0

#include <stddef.h>

/* MemorySanitizer's side of msan.rs. In any program without its runtime these
 * are NULL. */
__attribute__((weak)) void __msan_scoped_disable_interceptor_checks(void);
__attribute__((weak)) void __msan_scoped_enable_interceptor_checks(void);
__attribute__((weak)) void __msan_unpoison(const volatile void *at, size_t size);

void bhf_msan_checks_off(void) {
    if (__msan_scoped_disable_interceptor_checks) __msan_scoped_disable_interceptor_checks();
}

void bhf_msan_checks_on(void) {
    if (__msan_scoped_enable_interceptor_checks) __msan_scoped_enable_interceptor_checks();
}

int bhf_msan_is_present(void) {
    return __msan_unpoison != NULL;
}

void bhf_msan_is_set(const void *at, size_t size) {
    if (__msan_unpoison) __msan_unpoison(at, size);
}
