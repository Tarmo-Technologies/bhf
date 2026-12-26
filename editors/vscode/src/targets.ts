// SPDX-License-Identifier: Apache-2.0

import type { SymbolKind } from "vscode";

import type { TextPosition, TextRange } from "./findings";
import type { NamedFunction } from "./languages";

/** The part of the editor's `DocumentSymbol` that the search for a function needs. */
export interface SourceSymbol {
  name: string;
  kind: number;
  range: TextRange;
  /** Where its name is. */
  selectionRange: TextRange;
  children: readonly SourceSymbol[];
}

/** Lines of a file, counted from 0, with the last one. */
export interface LineRange {
  first: number;
  last: number;
}

/** The function at the cursor, as far as the editor and the text tell. */
export interface FunctionAtCursor extends NamedFunction {
  /** The lines of the function, or that of the word at the cursor. */
  lines: LineRange;
  /** The lines from its start to its name; missing when only a word at the cursor is known. */
  head?: LineRange;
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

/** The function around the cursor, else the one whose name the cursor may be on. */
export function functionAtCursor(context: CursorContext): FunctionAtCursor | undefined {
  const { position, word } = context;
  const lines = { first: position.line, last: position.line };
  const fn = functionAround(context) ?? (word ? { name: word, lines } : undefined);
  return fn && { ...fn, namespace: fn.namespace ?? phpNamespace(context) };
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
 * and `bhf auto` lists it where it is defined, so a header is named only for a
 * function that is listed there.
 */
export function functionFiles(
  file: string,
  isListed: boolean,
  exists: (file: string) => boolean,
): string[] {
  const mayOnlyDeclare = /\.(h|hh|hpp|hxx)$/i.test(file) && !isListed;
  return mayOnlyDeclare ? [] : targetFiles(file, exists);
}

function functionAround(context: CursorContext): FunctionAtCursor | undefined {
  const { file, symbols, position } = context;
  const around = symbolsAround(symbols ?? [], position)
    .map(({ name, kind, range, selectionRange }) => ({
      name: plainName(name),
      kind,
      range,
      selectionRange,
    }))
    .filter(({ name }) => name);
  // Only the outer one of nested functions can be called from a harness.
  const fn =
    around.find(({ kind }) => FUNCTIONS.has(kind)) ??
    around.find(({ kind }) => !TYPES.has(kind) && !GROUPS.has(kind));
  if (!fn) {
    return undefined;
  }
  const outside = around.slice(0, around.indexOf(fn));
  const owners = outside.filter(
    ({ kind }) => TYPES.has(kind) || (kind === Kind.Module && /\.rb$/i.test(file)),
  );
  const first = fn.range.start.line;
  return {
    name: fn.name,
    owner: owners.at(-1)?.name,
    namespace: cppNamespace(context, outside.filter(({ kind }) => kind === Kind.Namespace)),
    lines: { first, last: fn.range.end.line },
    head: { first, last: fn.selectionRange.end.line },
  };
}

/**
 * The C++ namespaces around a function as bhf has them: it does not see those
 * that a macro opens, and leaves out those without a name.
 */
function cppNamespace(
  { file, textBefore }: CursorContext,
  namespaces: readonly Pick<SourceSymbol, "name" | "range">[],
): string | undefined {
  if (!/\.(h|hh|hpp|hxx|cc|cpp|cxx)$/i.test(file) || namespaces.length === 0) {
    return undefined;
  }
  const text = textBefore().split("\n");
  const isWritten = ({ line, character }: TextPosition) =>
    /^(inline\s+)?namespace\b/.test(text[line].slice(character));
  return namespaces
    .filter(({ name, range }) => /^\w+(::\w+)*$/.test(name) && isWritten(range.start))
    .map(({ name }) => name)
    .join("::");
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

function phpNamespace({ file, textBefore }: CursorContext): string | undefined {
  if (!/\.php$/i.test(file)) {
    return undefined;
  }
  return [...textBefore().matchAll(/^\s*namespace\s+([\w\\]+)\s*[;{]/gm)].at(-1)?.[1];
}
