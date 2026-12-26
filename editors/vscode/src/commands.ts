// SPDX-License-Identifier: Apache-2.0

import path from "node:path";

import type { BhfFinding } from "./findings";

export interface CommandConfig {
  cliPath: string;
  /** Absolute path of the directory that the findings are in. */
  findingsDir: string;
  harnessPath: string;
  minimizeStrategy: "bytes" | "typed";
}

export interface ProcessCommand {
  executable: string;
  args: string[];
}

/**
 * The value as an argument that reaches the program unchanged. The editor
 * replaces variables in the arguments of a task, and `${command:...}` runs a
 * command, so a name from the project with one in it is refused.
 */
export function literal(value: string): string {
  if (/\$\{.*\}/s.test(value)) {
    throw new Error(`VS Code would replace the variable in "${value}"`);
  }
  return value;
}

/** The name of a file as an argument that bhf does not take for an option. */
export function fileOperand(file: string): string {
  return file.startsWith("-") ? `./${file}` : file;
}

export function buildReplayProcess(
  finding: BhfFinding,
  config: CommandConfig,
): ProcessCommand {
  const args = [
    "replay",
    "--finding",
    findingPath(finding, config),
  ];
  if (config.harnessPath.trim()) {
    args.push("--harness", config.harnessPath);
  }
  return { executable: config.cliPath, args };
}

export function buildMinimizeProcess(
  finding: BhfFinding,
  config: CommandConfig,
): ProcessCommand {
  const args = [
    "minimize",
    "--finding",
    findingPath(finding, config),
  ];
  if (config.harnessPath.trim()) {
    args.push("--harness", config.harnessPath);
  }
  args.push("--strategy", config.minimizeStrategy);
  return { executable: config.cliPath, args };
}

export function resolveReproducerPath(
  finding: BhfFinding,
  config: CommandConfig,
): string | undefined {
  const artifact = finding.generated_repro_ada;
  if (!artifact) {
    return undefined;
  }
  if (path.isAbsolute(artifact)) {
    return path.normalize(artifact);
  }
  return path.resolve(config.findingsDir, artifact);
}

/** The directory of a finding, whose ID comes from a file and has to be a mere name. */
export function findingPath(
  finding: BhfFinding,
  config: Pick<CommandConfig, "findingsDir">,
): string {
  if (
    !finding.id ||
    finding.id === "." ||
    finding.id === ".." ||
    finding.id.includes("\\") ||
    finding.id.includes(":") ||
    path.basename(finding.id) !== finding.id
  ) {
    throw new Error("BHF finding has an invalid ID");
  }
  return literal(path.resolve(config.findingsDir, finding.id));
}
