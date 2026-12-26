// SPDX-License-Identifier: Apache-2.0

/**
 * Runs the suites of this directory in a real editor, with settings and
 * extensions of its own: `npm run test:editor -- /path/to/code`.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { FakeBhf, FakeDaemon, project } from "../fakeBhf";
import { FINDING, OTHER_SOURCES, SOURCES } from "./sources";

const [editor, ...options] = process.argv.slice(2);
if (!editor) {
  throw new Error("usage: npm run test:editor -- <path of the VS Code program> [options for it]");
}

/** Opens the workspace in an editor that runs the suite and closes; returns whether it passed. */
function runSuite(suite: string, workspace: string, trustOptions: string[]): boolean {
  const profile = mkdtempSync(path.join(os.tmpdir(), "bhf-editor-"));
  process.on("exit", () => rmSync(profile, { recursive: true, force: true }));
  // Without the question at the start, a folder is not trusted.
  const settings = { "security.workspace.trust.startupPrompt": "never" };
  mkdirSync(path.join(profile, "user", "User"), { recursive: true });
  writeFileSync(path.join(profile, "user", "User", "settings.json"), JSON.stringify(settings));

  const { status, error } = spawnSync(
    editor,
    [
      ...options,
      `--user-data-dir=${path.join(profile, "user")}`,
      `--extensions-dir=${path.join(profile, "extensions")}`,
      `--extensionDevelopmentPath=${path.join(__dirname, "..", "..", "..")}`,
      `--extensionTestsPath=${path.join(__dirname, suite)}`,
      "--disable-extensions",
      "--skip-welcome",
      "--skip-release-notes",
      ...trustOptions,
      workspace,
    ],
    // The files that the suite writes go away with the profile.
    { stdio: "inherit", env: { ...process.env, TMPDIR: profile } },
  );
  if (error) {
    throw error;
  }
  return status === 0;
}

const folders = [project(SOURCES), project(OTHER_SOURCES)].map((folder) => ({ path: folder }));
const workspace = path.join(
  project({ "test.code-workspace": JSON.stringify({ folders }) }),
  "test.code-workspace",
);

/** A folder whose settings name programs of its own. */
const untrusted = project({
  "a.c": "int parse(void);\n",
  "bhf_work/results/findings/F-0000-aa/finding.json": JSON.stringify(FINDING),
  ".vscode/settings.json": JSON.stringify({
    "bhf.cliPath": new FakeBhf({ exit: 0 }).program,
    "bhf.daemonPath": new FakeDaemon().program,
    "bhf.extraArgs": ["--force"],
    "bhf.workDir": "elsewhere",
    "bhf.perTargetTime": 5,
  }),
});

const passed = [
  runSuite("suite.js", workspace, ["--disable-workspace-trust"]),
  runSuite("restricted.js", untrusted, []),
];
process.exitCode = passed.every(Boolean) ? 0 : 1;
