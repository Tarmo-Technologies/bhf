// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";

const extensionRoot = path.join(__dirname, "..", "..");
const read = (file: string) => readFileSync(path.join(extensionRoot, file), "utf8");
const manifest = JSON.parse(read("package.json"));

test("the lock file has the version of the manifest", () => {
  const lock = JSON.parse(read("package-lock.json"));
  assert.equal(lock.version, manifest.version);
  assert.equal(lock.packages[""].version, manifest.version);
});

test("the package holds the compiled extension without its tests", () => {
  assert.deepEqual(manifest.files, ["out/*.js"]);
  const sources = readdirSync(path.join(extensionRoot, "src")).filter((name) => /\.ts$/.test(name));
  for (const source of sources) {
    assert.ok(existsSync(path.join(extensionRoot, "out", source.replace(/\.ts$/, ".js"))), source);
  }
  assert.equal(manifest.scripts["vscode:prepublish"], "npm run compile");
});

test("the documentation names the commands as the palette does", () => {
  const titles: string[] = manifest.contributes.commands.map(
    ({ title }: { title: string }) => title,
  );
  const guide = read("../../docs/vscode-thin-client.md");
  const windows = read("../../docs/site/windows.md");
  for (const text of [guide, windows]) {
    const named = [...text.matchAll(/`(BHF: [^`]+)`/g)].map(([, title]) => title);
    assert.ok(named.length > 3);
    assert.deepEqual(named.filter((title) => !titles.includes(title)), []);
  }
  const hidden: string[] = manifest.contributes.menus.commandPalette.map(
    ({ command }: { command: string }) => command,
  );
  for (const { command, title } of manifest.contributes.commands) {
    assert.ok(hidden.includes(command) || guide.includes(`\`${title}\``), title);
  }
});
