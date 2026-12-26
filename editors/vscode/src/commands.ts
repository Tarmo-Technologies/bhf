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

function findingPath(finding: BhfFinding, config: CommandConfig): string {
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
  return path.resolve(config.findingsDir, finding.id);
}
