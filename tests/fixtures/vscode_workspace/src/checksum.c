// SPDX-License-Identifier: Apache-2.0
#include "frame.h"

int frame_checksum(const unsigned char *body, size_t length) {
    int sum = FRAME_PROFILE;
    size_t i;
    for (i = 0; i < length; i++) {
        sum += body[i];
    }
    return sum;
}
