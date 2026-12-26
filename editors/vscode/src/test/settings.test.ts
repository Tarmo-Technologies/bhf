// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test, { beforeEach } from "node:test";

import { editor } from "./fakeVscode";
import * as vscode from "vscode";
import { readConfig } from "../configuration";
import { DEFAULT_WORK_DIR } from "../fuzz";

const extensionRoot = path.join(__dirname, "..", "..");
const folder = { uri: vscode.Uri.file("/work/demo"), name: "demo", index: 0 };

function settings(): Record<string, any> {
  const manifest = JSON.parse(readFileSync(path.join(extensionRoot, "package.json"), "utf8"));
  return manifest.contributes.configuration.properties;
}

beforeEach(() => {
  editor.reset();
  // What the editor gives for a setting that nobody has changed.
  for (const [name, { default: value }] of Object.entries(settings())) {
    editor.settings[name.replace("bhf.", "")] = value;
  }
});

test("unchanged settings leave everything but the work directory to bhf", () => {
  const { workDir, perTargetTime, campaignTime, engine, sanitizers, jobs, vscodeConfig, extraArgs } =
    readConfig(folder);
  assert.equal(workDir, DEFAULT_WORK_DIR);
  assert.deepEqual(
    { perTargetTime, campaignTime, engine, sanitizers, jobs, vscodeConfig, extraArgs },
    {
      perTargetTime: null,
      campaignTime: null,
      engine: "",
      sanitizers: [],
      jobs: null,
      vscodeConfig: "",
      extraArgs: [],
    },
  );
});

test("the findings directory follows the work directory unless it is set", () => {
  const findingsDir = (changed: Record<string, string>) => {
    Object.assign(editor.settings, { workDir: "bhf_work", findingsDir: "" }, changed);
    return readConfig(folder).findingsDir;
  };
  assert.equal(findingsDir({}), "/work/demo/bhf_work/results/findings");
  assert.equal(findingsDir({ workDir: "out/fuzz" }), "/work/demo/out/fuzz/results/findings");
  assert.equal(findingsDir({ workDir: "/var/fuzz" }), "/var/fuzz/results/findings");
  assert.equal(findingsDir({ workDir: "" }), "/work/demo/bhf_work/results/findings");
  assert.equal(findingsDir({ findingsDir: "results/findings" }), "/work/demo/results/findings");
  assert.equal(findingsDir({ workDir: "out", findingsDir: "/var/f" }), "/var/f");
});

test("the settings of a run can be set for one folder of a workspace", () => {
  for (const [name, { scope }] of Object.entries(settings())) {
    if (!["bhf.cliPath", "bhf.daemonPath"].includes(name)) {
      assert.equal(scope, "resource", name);
    }
  }
});

test("every setting is described in the manifest and in the documentation", () => {
  const page = readFileSync(
    path.join(extensionRoot, "..", "..", "docs", "vscode-thin-client.md"),
    "utf8",
  );
  for (const [name, { description }] of Object.entries(settings())) {
    assert.ok(description, name);
    assert.ok(page.includes(`| \`${name}\` |`), `${name} is not in the table of settings`);
  }
});

test("the choices for engine and sanitizers are those of bhf auto", () => {
  const page = readFileSync(
    path.join(extensionRoot, "..", "..", "docs", "site", "auto.md"),
    "utf8",
  );
  const documented = (flag: string) =>
    page.split("\n").find((line) => line.startsWith(`| \`${flag} `)) ?? "";
  const { "bhf.engine": engine, "bhf.sanitizers": sanitizers } = settings();

  assert.deepEqual(engine.enum, ["", "builtin", "afl++", "builtin,afl++", "winafl"]);
  assert.equal(engine.enumItemLabels.length, engine.enum.length);
  assert.equal(engine.enumDescriptions.length, engine.enum.length);
  for (const name of engine.enum.flatMap((value: string) => value.split(",")).filter(Boolean)) {
    assert.ok(documented("--engine").includes(`\`${name}\``), name);
  }

  const [, list] = /comma-separated: ([^.]*)\./.exec(documented("--sanitizers")) ?? [];
  assert.deepEqual(
    [...sanitizers.items.enum].sort(),
    [...list.matchAll(/`(\w+)`/g)].map(([, name]) => name).sort(),
  );
});
