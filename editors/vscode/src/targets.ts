// SPDX-License-Identifier: Apache-2.0

import type { SymbolKind } from "vscode";

import type { TextPosition, TextRange } from "./findings";
import { targetNames, type NamedFunction } from "./languages";

/** The part of the editor's `DocumentSymbol` that the search for a function needs. */
export interface SourceSymbol {
  name: string;
  kind: number;
  range: TextRange;
  children: readonly SourceSymbol[];
}

export interface CursorContext {
  file: string;
  position: TextPosition;
  /** What the language extension knows about the file; undefined when there is none. */
  symbols: readonly SourceSymbol[] | undefined;
  /** The text at the cursor that looks like a function name. */
  word: string | undefined;
  textBefore(): string;
}

/** Values of the editor's `SymbolKind`, which tests outside the editor cannot load. */
const Kind = {
  File: 0,
  Module: 1,
  Namespace: 2,
  Package: 3,
  Class: 4,
  Method: 5,
  Constructor: 8,
  Enum: 9,
  Interface: 10,
  Function: 11,
  Object: 18,
  Struct: 22,
  Operator: 24,
} satisfies Partial<typeof SymbolKind>;

const FUNCTIONS = new Set<number>([Kind.Method, Kind.Constructor, Kind.Function, Kind.Operator]);
const TYPES = new Set<number>([Kind.Class, Kind.Enum, Kind.Interface, Kind.Object, Kind.Struct]);
const GROUPS = new Set<number>([Kind.File, Kind.Module, Kind.Namespace, Kind.Package]);

/**
 * The `--target` values for the function at the cursor: the one around it, else
 * the one whose name the cursor is on. Empty when there is neither.
 */
export function targetsAtCursor(context: CursorContext): string[] {
  const { file, position, symbols, word } = context;
  const fn = functionAround(file, symbols ?? [], position) ?? (word ? { name: word } : undefined);
  if (!fn) {
    return [];
  }
  return targetNames(file, { ...fn, namespace: phpNamespace(file, context.textBefore) });
}

/**
 * The files that `bhf auto` may list the targets of `file` under: it lists the
 * subprograms of an Ada body at their specification.
 */
export function targetFiles(file: string, exists: (file: string) => boolean): string[] {
  const specification = file.replace(/\.adb$/, ".ads").replace(/\.ADB$/, ".ADS");
  return specification !== file && exists(specification) ? [file, specification] : [file];
}

/**
 * The files to look for a function of `file` in. A header may only declare it,
 * and `bhf auto` lists it where it is defined, so no file is named for one.
 */
export function functionFiles(file: string, exists: (file: string) => boolean): string[] {
  return /\.(h|hh|hpp|hxx)$/i.test(file) ? [] : targetFiles(file, exists);
}

function functionAround(
  file: string,
  symbols: readonly SourceSymbol[],
  position: TextPosition,
): NamedFunction | undefined {
  const around = symbolsAround(symbols, position)
    .map(({ name, kind }) => ({ name: plainName(name), kind }))
    .filter(({ name }) => name);
  // Only the outer one of nested functions can be called from a harness.
  const fn =
    around.find(({ kind }) => FUNCTIONS.has(kind)) ??
    around.find(({ kind }) => !TYPES.has(kind) && !GROUPS.has(kind));
  if (!fn) {
    return undefined;
  }
  const owners = around
    .slice(0, around.indexOf(fn))
    .filter(({ kind }) => TYPES.has(kind) || (kind === Kind.Module && /\.rb$/i.test(file)));
  return { name: fn.name, owner: owners.at(-1)?.name };
}

/** The symbols that contain the position, from the outside in. */
function symbolsAround(
  symbols: readonly SourceSymbol[],
  position: TextPosition,
): SourceSymbol[] {
  return symbols
    .filter(({ range }) => !isBefore(position, range.start) && !isBefore(range.end, position))
    .flatMap((symbol) => [symbol, ...symbolsAround(symbol.children, position)]);
}

function isBefore(a: TextPosition, b: TextPosition): boolean {
  return a.line < b.line || (a.line === b.line && a.character < b.character);
}

/** The name without the receiver, type parameters, parameters and result that may be shown with it. */
function plainName(shown: string): string {
  const name = shown.replace(/^\(\*?\w+(\[[^\]]*\])?\)\./, "").replace(/^self\./, "");
  const operator = /^.*\boperator\s*(\(\)|[^\s(]+|[^(]+)/.exec(name);
  return (operator ? operator[0] : name.replace(/[<(].*$/s, "")).trim();
}

function phpNamespace(file: string, textBefore: () => string): string | undefined {
  if (!/\.php$/i.test(file)) {
    return undefined;
  }
  return [...textBefore().matchAll(/^\s*namespace\s+([\w\\]+)\s*[;{]/gm)].at(-1)?.[1];
}
