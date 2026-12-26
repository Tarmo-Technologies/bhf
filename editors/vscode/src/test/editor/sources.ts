// SPDX-License-Identifier: Apache-2.0

/** The files of the first folder of the workspace that the editor test opens. */
export const SOURCES = {
  "src/codec.js": `class Codec {
  decode(data) {
    return data[0];
  }
}

const scan = (data) => data.length;

module.exports = { Codec, scan };
`,
  "src/parse.c": `int parse(const unsigned char *data, unsigned long size) {
  return size ? data[0] : 0;
}
`,
};
