// SPDX-License-Identifier: Apache-2.0

/** Compares paths as their system does: on Windows without regard to case and slashes. */

import path from "node:path";

/** `path.posix` or `path.win32`. */
export type Paths = typeof path.posix;

/** The way from a directory to something in it, empty for itself; undefined for what is outside. */
export function pathWithin(directory: string, file: string, paths: Paths = path): string | undefined {
  const way = paths.relative(directory, file);
  return way.split(paths.sep)[0] === ".." || paths.isAbsolute(way) ? undefined : way;
}

export function isSamePath(one: string, other: string, paths: Paths = path): boolean {
  return paths.relative(one, other) === "";
}
