// SPDX-License-Identifier: Apache-2.0

/** Finds the programs that the settings name. */

import path from "node:path";

import type { UserMessage } from "./messages";

export const INSTALLATION_GUIDE =
  "https://github.com/Tarmo-Technologies/bhf/blob/main/docs/site/install.md";

/** What the search looks at. */
export interface System {
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  home: string;
  isProgram(file: string): boolean;
}

/**
 * The absolute path of a program, or undefined when there is none. A path is
 * relative to the folder. A mere name is looked up in the absolute directories
 * of the PATH and where the installers of bhf put it, which an editor that was
 * open at the time does not have on its PATH. It is not looked up in the
 * folder, whose project may have a program of that name.
 */
export function findProgram(name: string, folder: string, system: System): string | undefined {
  const paths = pathsOf(system.platform);
  const directories = isPath(name, system.platform)
    ? [folder]
    : [
        ...(system.env.PATH ?? "").split(paths.delimiter),
        paths.join(system.env.CARGO_HOME || paths.join(system.home, ".cargo"), "bin"),
      ].filter((directory) => paths.isAbsolute(directory));
  const file = system.platform === "win32" && !/\.exe$/i.test(name) ? `${name}.exe` : name;
  return directories.map((directory) => paths.resolve(directory, file)).find(system.isProgram);
}

/** Whether a setting says where the program is, not only what it is called. */
export function isPath(name: string, platform: NodeJS.Platform): boolean {
  return pathsOf(platform).basename(name) !== name;
}

/** What to tell the user when the program that a setting names is not there. */
export function missingProgram(
  setting: string,
  name: string,
  platform: NodeJS.Platform,
): UserMessage {
  if (isPath(name, platform)) {
    return {
      level: "error",
      text: `${setting} is set to "${name}", which is not a program. Correct the path, or reset the setting to use the one on the PATH.`,
      actions: ["Open Settings"],
    };
  }
  return {
    level: "error",
    text: `The program "${name}" is not on the PATH. Install BHF, or set ${setting} to where the program is. If you have just installed it, restart VS Code.`,
    actions: ["Installation Guide", "Open Settings"],
  };
}

function pathsOf(platform: NodeJS.Platform): typeof path.posix {
  return platform === "win32" ? path.win32 : path.posix;
}
