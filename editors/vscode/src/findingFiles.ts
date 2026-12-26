// SPDX-License-Identifier: Apache-2.0

/** Reads findings from the files of a run, for when no daemon does it. */

import { constants } from "node:fs";
import { access, lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";

import type { BhfFinding } from "./findings";

/** What an answer of the daemon can hold, too. */
const MAX_BYTES = 64 * 1024 * 1024;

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
