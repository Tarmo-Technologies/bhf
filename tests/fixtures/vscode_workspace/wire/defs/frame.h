// SPDX-License-Identifier: Apache-2.0
#ifndef FRAME_H
#define FRAME_H
#include <stddef.h>
#include "limits_v3.h"

#if FRAME_PROFILE != 3 && FRAME_PROFILE != 7
#error "FRAME_PROFILE is 3 or 7: the settings of the workspace define it"
#endif

#define FRAME_MAGIC 0x46

int read_frame(const unsigned char *data, size_t size);
int frame_checksum(const unsigned char *body, size_t length);

#endif
