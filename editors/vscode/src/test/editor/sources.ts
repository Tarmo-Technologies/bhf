// SPDX-License-Identifier: Apache-2.0

/** The files of the first folder of the workspace that the suite opens. */
export const SOURCES = {
  "src/codec.js": `class Codec {
  decode(data) {
    return data[0];
  }
}

const scan = (data) => data.length;

module.exports = { Codec, scan };
`,
  "src/frame.js": `const SIZE = 4;

module.exports = function readFrame(data) {
  return data.length > SIZE;
};
`,
  "src/parse.c": `int parse(const unsigned char *data, unsigned long size) {
  return size ? data[0] : 0;
}
`,
};

/** The file of the second folder. */
export const OTHER_SOURCES = { "other.c": "int other(int n) {\n  return n;\n}\n" };

/** A finding in the first line of `a.c`. */
export const FINDING = {
  id: "F-0000-aa",
  exception: { handler: { file: "a.c", line: 1 } },
};
