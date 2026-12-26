// SPDX-License-Identifier: Apache-2.0

/**
 * Runs `suite.ts` in a real editor, with settings and extensions of its own:
 * `npm run test:editor -- /path/to/code`.
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { SOURCES } from "./sources";
import { project } from "../fakeBhf";

const [editor, ...options] = process.argv.slice(2);
if (!editor) {
  throw new Error("usage: npm run test:editor -- <path of the VS Code program> [options for it]");
}

const extension = path.join(__dirname, "..", "..", "..");
const profile = mkdtempSync(path.join(os.tmpdir(), "bhf-editor-"));
const workspace = path.join(profile, "test.code-workspace");
const folders = [project(SOURCES), project()].map((folder) => ({ path: folder }));
writeFileSync(workspace, JSON.stringify({ folders }));
process.on("exit", () => rmSync(profile, { recursive: true, force: true }));

const { status, error } = spawnSync(
  editor,
  [
    ...options,
    `--user-data-dir=${path.join(profile, "user")}`,
    `--extensions-dir=${path.join(profile, "extensions")}`,
    `--extensionDevelopmentPath=${extension}`,
    `--extensionTestsPath=${path.join(__dirname, "suite.js")}`,
    "--disable-extensions",
    "--disable-workspace-trust",
    "--skip-welcome",
    "--skip-release-notes",
    workspace,
  ],
  // The files that the suite writes go away with the profile.
  { stdio: "inherit", env: { ...process.env, TMPDIR: profile } },
);
if (error) {
  throw error;
}
process.exitCode = status ?? 1;
