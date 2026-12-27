// SPDX-License-Identifier: Apache-2.0

/** Reads findings from the files of a run, for when no daemon does it. */

import { constants, existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { access, lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";

import type { BhfFinding } from "./findings";
import { harnessOf, type FuzzedFunction } from "./places";

/** What an answer of the daemon can hold, too. */
const MAX_BYTES = 64 * 1024 * 1024;

/** What a run writes about a harness, and leaves there when a later run removes the rest. */
const HARNESS_RECORD = "result.json";

/** What the program of a harness is called; the last two are those on Windows. */
const PROGRAMS = ["main", "main_afl", "main.exe", "main_afl.exe"];

const MAX_RECORD_BYTES = 1024 * 1024;

/**
 * The findings in a directory such as `results/findings`. It follows no
 * symbolic links, and leaves out a record that is not JSON.
 */
export async function readFindings(directory: string, maxBytes = MAX_BYTES): Promise<BhfFinding[]> {
  const findings: BhfFinding[] = [];
  let bytes = 0;
  const entries = await readdir(directory, { withFileTypes: true });
  for (const { name } of entries.filter((entry) => entry.isDirectory())) {
    const file = path.join(directory, name, "finding.json");
    const status = await lstat(file).catch(() => undefined);
    if (!status?.isFile()) {
      continue;
    }
    bytes += status.size;
    if (bytes > maxBytes) {
      throw new Error(`the findings in ${directory} are larger than ${maxBytes} bytes together`);
    }
    const record = parseObject(await readFile(file, "utf8"));
    if (record) {
      const id = typeof record.id === "string" ? record.id : name;
      findings.push({ ...record, id, ...(await reproducerOf(directory, name)) });
    }
  }
  return findings.sort((one, other) => (one.id < other.id ? -1 : 1));
}

/**
 * The function that a harness fuzzes, from the record that a run keeps in its
 * work directory; undefined when there is none.
 */
export function readFuzzedFunction(
  findingsDir: string,
  harness: string,
): FuzzedFunction | undefined {
  const directory = harnessDirectory(findingsDir, harness);
  if (!directory) {
    return undefined;
  }
  const file = path.join(directory, HARNESS_RECORD);
  try {
    const status = lstatSync(file);
    return status.isFile() && status.size <= MAX_RECORD_BYTES
      ? parseObject(readFileSync(file, "utf8"))
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The function of a finding whose program a later run has removed; undefined
 * when the program is there. `bhf auto` starts with new harness directories and
 * leaves only the records of the ones before.
 */
export function functionWithoutProgram(
  findingsDir: string,
  finding: BhfFinding,
): FuzzedFunction | undefined {
  const harness = harnessOf(finding);
  const directory = harnessDirectory(findingsDir, harness);
  const left = directory && existsSync(directory) ? readdirSync(directory) : [];
  return left.join() === HARNESS_RECORD ? readFuzzedFunction(findingsDir, harness) : undefined;
}

/**
 * The program that a later run has built for a function. The ID of a harness
 * changes with the line that its function is at. Undefined when there is none,
 * or when several functions of the file have the name.
 */
export function programOf(
  findingsDir: string,
  { name, source_path }: FuzzedFunction,
): string | undefined {
  const harnesses = path.resolve(findingsDir, "..", "..", "harnesses");
  const programs = readdirSync(harnesses).flatMap((id) => {
    const files = PROGRAMS.map((file) => path.join(harnesses, id, file));
    const program = files.find((file) => existsSync(file));
    const other = program && readFuzzedFunction(findingsDir, id);
    return other && other.name === name && other.source_path === source_path ? [program] : [];
  });
  return programs.length === 1 ? programs[0] : undefined;
}

/** The directory of a harness; undefined for an ID that is more than a name and could lead elsewhere. */
function harnessDirectory(findingsDir: string, harness: string): string | undefined {
  return /^\w[\w.-]*$/.test(harness)
    ? path.resolve(findingsDir, "..", "..", "harnesses", harness)
    : undefined;
}

function parseObject(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "object" && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

/** The program that repeats an Ada finding, by its path in the findings directory. */
async function reproducerOf(
  directory: string,
  name: string,
): Promise<Pick<BhfFinding, "generated_repro_ada">> {
  const reproducer = path.join(name, "repro.adb");
  try {
    await access(path.join(directory, reproducer), constants.R_OK);
    return { generated_repro_ada: reproducer };
  } catch {
    return {};
  }
}
