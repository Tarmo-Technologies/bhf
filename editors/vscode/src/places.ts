// SPDX-License-Identifier: Apache-2.0

/** Finds the line of a source file that a finding is about. */

import path from "node:path";

import type { BhfFinding } from "./findings";
import { pathWithin, type Paths } from "./paths";

/** The open folder that a finding belongs to. */
export interface FindingFolder {
  /** Its path as the editor has it. */
  root: string;
  /** Its path without symbolic links, as bhf writes it. */
  realRoot: string;
  exists(file: string): boolean;
}

/** A place in a file with an absolute path; line and column count from 1. */
export interface Place {
  file: string;
  line: number;
  /** Missing when bhf knows only the line. */
  column?: number;
}

interface Location {
  file: string;
  line?: number;
  column?: number;
}

/**
 * Where the editor shows a finding: at the first of its locations whose file
 * is known. A relative path may be a mere file name, as in the stack traces of
 * Java, so it counts when that file is in the folder or next to the source that
 * was fuzzed.
 */
export function placeOf(
  finding: BhfFinding,
  folder: FindingFolder,
  paths: Paths = path,
): Place | undefined {
  const locations = locationsOf(finding);
  if (locations.length === 0) {
    return undefined;
  }
  const directories = [
    folder.root,
    ...readLocation(finding.target).map(({ file }) =>
      paths.dirname(editorPath(file, folder, paths)),
    ),
  ];
  const fileOf = ({ file }: Location) =>
    paths.isAbsolute(file)
      ? editorPath(file, folder, paths)
      : directories
          .map((directory) => paths.resolve(directory, file))
          .filter((candidate) => pathWithin(folder.root, candidate, paths) !== undefined)
          .find((candidate) => folder.exists(candidate));

  const location = locations.find((candidate) => fileOf(candidate)) ?? locations[0];
  return {
    file: fileOf(location) ?? editorPath(location.file, folder, paths),
    line: location.line ?? 1,
    column: location.column ?? columnFor(location, locations),
  };
}

/** Every location in a finding, the best one to show first. */
function locationsOf({ actionability, exception, target }: BhfFinding): Location[] {
  const fix = actionability?.fix_location;
  // With these reasons the path is the name of a function, or the finding itself.
  const isSource = !["sink_frame_no_source", "finding_json_path"].includes(fix?.reason ?? "");
  return [
    isSource ? fix : undefined,
    exception?.handler,
    exception?.last_breadcrumb,
    exception?.explicit_raise,
    exception?.location,
    actionability?.sink,
    target,
  ].flatMap(readLocation);
}

/** Reads a location, whose fields have different names in the parts of a finding. */
function readLocation(record: unknown): Location[] {
  const { file, path: name, source_path, line, col, column } = Object(record);
  const found = [file, name, source_path].find((text) => typeof text === "string" && text.trim());
  return found ? [{ file: found, line: count(line), column: count(col) ?? count(column) }] : [];
}

function count(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) && value > 0 ? value : undefined;
}

function columnFor({ file, line }: Location, locations: Location[]): number | undefined {
  return locations.find((other) => other.column && other.file === file && other.line === line)
    ?.column;
}

/**
 * The path by which the editor knows a file. bhf writes paths without symbolic
 * links, and on Windows some with `\\?\` in front.
 */
function editorPath(file: string, { root, realRoot }: FindingFolder, paths: Paths): string {
  const plain = file.replace(/^\\\\\?\\UNC\\/i, "\\\\").replace(/^\\\\\?\\(?=[a-z]:)/i, "");
  const absolute = paths.resolve(root, plain);
  const inside = pathWithin(root, absolute, paths) ?? pathWithin(realRoot, absolute, paths);
  return inside === undefined ? absolute : paths.join(root, inside);
}
