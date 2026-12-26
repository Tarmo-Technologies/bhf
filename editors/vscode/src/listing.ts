// SPDX-License-Identifier: Apache-2.0

/** The functions that bhf finds in a source file, and which of them the cursor is in. */

import { fileOperand, type ProcessCommand } from "./commands";
import type { FunctionAtCursor, LineRange } from "./targets";

export interface ListedFunction {
  /** In C++ with the types of its parameters when there are several of the name. */
  name: string;
  /** Counted from 0, as the editor does. */
  line: number;
}

/** Lists every function in a file of the folder. */
export function buildListProcess(cliPath: string, file: string): ProcessCommand {
  return {
    executable: cliPath,
    args: ["list", "targets", fileOperand(file), "--format", "json", "--top", "1000000"],
  };
}

export function parseListing(text: string): ListedFunction[] {
  const entries: { target: ListedFunction }[] = JSON.parse(text);
  return entries.map(({ target: { name, line } }) => ({ name, line: line - 1 }));
}

/**
 * The function at the cursor as bhf lists it. In its lines that is the one of
 * its name, or one of another name at its start: bhf calls the default export
 * of a JavaScript module `default`. With no lines but that of a word, the word
 * may be a call, so the only function of the name counts too.
 */
export function findListed(
  fn: FunctionAtCursor,
  listed: readonly ListedFunction[],
): ListedFunction | undefined {
  const inOrder = [...listed].sort((a, b) => a.line - b.line);
  const named = inOrder.filter(({ name }) => endsWithName(name, fn.name));
  const only = named.length === 1 ? named[0] : undefined;
  return (
    named.find(isIn(fn.lines)) ?? (fn.head ? inOrder.find(isIn(fn.head)) : only)
  );
}

/** The `--target` value that selects this function and none of the others in the file. */
export function exactTarget({ name }: ListedFunction, listed: readonly ListedFunction[]): string {
  const isShared = listed.some((other) => other.name !== name && endsWithName(other.name, name));
  return isShared ? `::${name}` : name;
}

/** How messages call the function: `default` alone would not say which one it is. */
export function displayName({ name }: ListedFunction, otherwise: string): string {
  return /^(default)?([#.]|$)/.test(name) ? otherwise : name;
}

function isIn({ first, last }: LineRange): (fn: ListedFunction) => boolean {
  return ({ line }) => first <= line && line <= last;
}

/** Whether `net::Codec::decode(int)` is called `name`, which can be `decode` or `Codec::decode`. */
function endsWithName(listed: string, name: string): boolean {
  const plain = listed.replace(/(?<!operator)\(.*$/s, "");
  return plain === name || (plain.endsWith(name) && /[.:#\\]$/.test(plain.slice(0, -name.length)));
}
