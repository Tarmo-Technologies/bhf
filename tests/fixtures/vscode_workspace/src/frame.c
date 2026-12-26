// SPDX-License-Identifier: Apache-2.0
#include <stdlib.h>
#include "frame.h"

/* A frame is FRAME_MAGIC, the length of the body, then the body. The length is
 * checked against FRAME_LIMIT instead of FRAME_BODY, the size of the buffer,
 * so a longer body is written past the end of it. */
int read_frame(const unsigned char *data, size_t size) {
    unsigned char *body;
    size_t length;
    size_t i;
    int sum;
    if (size < 2 || data[0] != FRAME_MAGIC) {
        return -1;
    }
    length = data[1];
    if (length > FRAME_LIMIT) {
        return -2;
    }
    body = (unsigned char *)calloc(FRAME_BODY, 1);
    if (!body) {
        return -3;
    }
    for (i = 0; i < length && 2 + i < size; i++) {
        body[i] = data[2 + i];
    }
    sum = frame_checksum(body, length < FRAME_BODY ? length : FRAME_BODY);
    free(body);
    return sum;
}
