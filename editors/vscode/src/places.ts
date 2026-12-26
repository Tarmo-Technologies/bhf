// SPDX-License-Identifier: Apache-2.0

/** Finds the line of a source file that a finding is about. */

import path from "node:path";

import type { BhfFinding } from "./findings";
import { pathWithin, type Paths } from "./paths";

/** The function that a run fuzzed, as bhf records it. */
export interface FuzzedFunction {
  name?: string;
  source_path?: string;
  line?: number;
}

/** The open folder that a finding belongs to. */
export interface FindingFolder {
  /** Its path as the editor has it. */
  root: string;
  /** Its path without symbolic links, as bhf writes it. */
  realRoot: string;
  /** Whether a file in the folder is there. */
  exists(file: string): boolean;
  /** The function that the harness of this ID fuzzes, if the run kept a record of it. */
  fuzzedBy(harness: string): FuzzedFunction | undefined;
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
 * Where the editor shows a finding: at the first of its locations whose file is
 * there, else at the function that its harness fuzzes. When neither is there, as
 * for a run on another system, it is the first location with an absolute path.
 */
export function placeOf(
  finding: BhfFinding,
  folder: FindingFolder,
  paths: Paths = path,
): Place | undefined {
  const locations = locationsOf(finding);
  const toPlace = (location: Location, file: string): Place => ({
    file,
    line: location.line ?? 1,
    column: location.column ?? columnFor(location, locations),
  });
  const firstThere = (candidates: Location[]): Place | undefined => {
    for (const location of candidates) {
      const file = findSource(location, finding, folder, paths);
      if (file) {
        return toPlace(location, file);
      }
    }
    return undefined;
  };
  const elsewhere = locations.find(({ file }) => paths.isAbsolute(file));
  return (
    firstThere(locations) ??
    firstThere(readLocation(folder.fuzzedBy(harnessOf(finding)))) ??
    (elsewhere && toPlace(elsewhere, editorPath(elsewhere.file, folder, paths)))
  );
}

/** The ID of a finding's harness, or no ID. bhf-daemon has it in the target, the record beside that. */
export function harnessOf({ harness_id, target }: BhfFinding): string {
  return String(harness_id ?? target?.harness_id ?? "");
}

/** The source file of a location, unless it is one in the folder that is not there. */
function findSource(
  { file }: Location,
  finding: BhfFinding,
  folder: FindingFolder,
  paths: Paths,
): string | undefined {
  const isInside = (candidate: string) =>
    pathWithin(folder.root, candidate, paths) !== undefined;
  if (paths.isAbsolute(file)) {
    const source = editorPath(file, folder, paths);
    // Looking for a file elsewhere could reach out to the network for a path in the record.
    return !isInside(source) || folder.exists(source) ? source : undefined;
  }
  return directoriesFor(file, finding, folder, paths)
    .map((directory) => paths.resolve(directory, file))
    .find((candidate) => isInside(candidate) && folder.exists(candidate));
}

/**
 * The directories that a relative path can start at: the folder and that of the
 * source that was fuzzed. A Java stack frame has the mere name of the file, and
 * its function says which package the file is in.
 */
function directoriesFor(
  file: string,
  { actionability, target }: BhfFinding,
  folder: FindingFolder,
  paths: Paths,
): string[] {
  const [fuzzed] = readLocation(target);
  const near = fuzzed ? paths.dirname(editorPath(fuzzed.file, folder, paths)) : folder.root;
  const sink = actionability?.sink;
  const packages =
    /\.java$/i.test(file) && sink?.file === file ? packagesOf(String(sink.function ?? "")) : [];
  return packages.length > 0
    ? directoriesUp(near, folder.root, paths).map((directory) => paths.join(directory, ...packages))
    : [folder.root, near];
}

/** The names of the packages in `com.acme.wire.Codec.decode`. */
function packagesOf(method: string): string[] {
  return method.split(".").slice(0, -2);
}

/** A directory in the folder and those above it, up to the folder. */
function directoriesUp(directory: string, root: string, paths: Paths): string[] {
  const way = pathWithin(root, directory, paths);
  return way ? [directory, ...directoriesUp(paths.dirname(directory), root, paths)] : [root];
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
    target?.location,
    { file: exception?.source_file, line: exception?.source_line },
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
export function editorPath(
  file: string,
  { root, realRoot }: Pick<FindingFolder, "root" | "realRoot">,
  paths: Paths = path,
): string {
  const plain = file.replace(/^\\\\\?\\UNC\\/i, "\\\\").replace(/^\\\\\?\\(?=[a-z]:)/i, "");
  const absolute = paths.resolve(root, plain);
  const inside = pathWithin(root, absolute, paths) ?? pathWithin(realRoot, absolute, paths);
  return inside === undefined ? absolute : paths.join(root, inside);
}
