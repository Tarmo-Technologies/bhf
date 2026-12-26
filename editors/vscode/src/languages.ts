// SPDX-License-Identifier: Apache-2.0

import path from "node:path";

/** A function as the editor or the source text names it. */
export interface NamedFunction {
  name: string;
  /** The class, struct or module that the function is a member of. */
  owner?: string;
  /** The namespace that the function is declared in, for PHP and C++. */
  namespace?: string;
}

interface Language {
  extensions: string[];
  /** The text at the cursor that names a function, where a plain word is not enough. */
  word?: RegExp;
  /** The names `bhf auto` may list the function under; at most one of them exists. */
  targets(fn: NamedFunction): string[];
}

const LANGUAGES: Language[] = [
  {
    // Ada, Rust, Java, Go, Perl and Fortran functions are listed, or found, by their own name.
    extensions: [
      ".adb", ".ads", ".rs", ".java", ".go", ".pl", ".pm",
      ".f", ".for", ".f77", ".f90", ".f95", ".f03", ".f08",
    ],
    targets: ({ name }) => [lastPart(name)],
  },
  {
    extensions: [".cob", ".cbl", ".cobol", ".cble"],
    word: /[A-Za-z0-9][\w-]*/,
    targets: ({ name }) => [name],
  },
  {
    extensions: [".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"],
    word: /~?[A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)*/,
    targets: ({ name, owner, namespace }) => [
      [namespace, member(name, "::", owner)].filter(Boolean).join("::"),
    ],
  },
  {
    extensions: [".cs", ".py"],
    targets: ({ name, owner }) => [member(name, ".", owner)],
  },
  {
    // An instance method is `Class#name`, a static one `Class.name`.
    extensions: [".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".rb"],
    targets: ({ name, owner }) => (owner ? [`${owner}#${name}`, `${owner}.${name}`] : [name]),
  },
  {
    extensions: [".php"],
    targets: ({ name, owner, namespace }) => {
      const prefix = namespace ? `${namespace}\\` : "";
      return owner
        ? [`${prefix}${owner}#${name}`, `${prefix}${owner}::${name}`]
        : [`${prefix}${name}`];
    },
  },
  {
    // The table is part of the name: `M.parse`, `M:decode`.
    extensions: [".lua"],
    word: /[A-Za-z_]\w*(?:[.:][A-Za-z_]\w*)*/,
    targets: ({ name }) => [name],
  },
];

/** The file extensions that `bhf auto` reads, in lower case. */
export const SOURCE_EXTENSIONS: string[] = LANGUAGES.flatMap((language) => language.extensions);

export function isFuzzable(file: string): boolean {
  return languageOf(file) !== undefined;
}

/** What the text at the cursor looks like when it names a function of this file's language. */
export function functionWord(file: string): RegExp | undefined {
  return languageOf(file)?.word;
}

/** The `--target` values that select the function in a run of `bhf auto`. */
export function targetNames(file: string, fn: NamedFunction): string[] {
  return languageOf(file)?.targets(fn) ?? [];
}

function languageOf(file: string): Language | undefined {
  const extension = path.extname(file).toLowerCase();
  return LANGUAGES.find((language) => language.extensions.includes(extension));
}

function member(name: string, separator: string, owner: string | undefined): string {
  return owner && !name.includes(separator) ? `${owner}${separator}${name}` : name;
}

function lastPart(name: string): string {
  return name.slice(Math.max(name.lastIndexOf("."), name.lastIndexOf(":")) + 1);
}
