// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import path from "node:path";
import test from "node:test";

import { findProgram, INSTALLATION_GUIDE, missingProgram, type System } from "../programs";

const LINUX: Omit<System, "isProgram"> = {
  platform: "linux",
  env: { PATH: "/usr/local/bin:/usr/bin" },
  home: "/home/me",
};
const WINDOWS: Omit<System, "isProgram"> = {
  platform: "win32",
  env: { PATH: "C:\\Windows;C:\\Program Files\\bhf" },
  home: "C:\\Users\\me",
};

type Case = [name: string, programs: string[], expected: string | undefined, env?: object];

function check(system: Omit<System, "isProgram">, folder: string, cases: Case[]): void {
  for (const [name, programs, expected, env] of cases) {
    const isProgram = (file: string) => programs.includes(file);
    const found = findProgram(name, folder, {
      ...system,
      env: { ...system.env, ...env },
      isProgram,
    });
    assert.equal(found, expected, `${name} among ${programs}`);
  }
}

test("a program is found by its path or on the PATH", () => {
  check(LINUX, "/work/demo", [
    ["bhf", ["/usr/bin/bhf"], "/usr/bin/bhf"],
    ["bhf", ["/usr/bin/bhf", "/usr/local/bin/bhf"], "/usr/local/bin/bhf"],
    ["/opt/bhf/bin/bhf", ["/opt/bhf/bin/bhf"], "/opt/bhf/bin/bhf"],
    ["/opt/bhf/bin/bhf", ["/usr/bin/bhf"], undefined],
    ["tools/bhf", ["/work/demo/tools/bhf"], "/work/demo/tools/bhf"],
    ["../bhf", ["/work/bhf"], "/work/bhf"],
    ["bhf", [], undefined],
  ]);
  check(WINDOWS, "c:\\work\\demo", [
    ["bhf", ["C:\\Program Files\\bhf\\bhf.exe"], "C:\\Program Files\\bhf\\bhf.exe"],
    ["bhf.exe", ["C:\\Program Files\\bhf\\bhf.exe"], "C:\\Program Files\\bhf\\bhf.exe"],
    ["C:\\tools\\bhf-0.6.1", ["C:\\tools\\bhf-0.6.1.exe"], "C:\\tools\\bhf-0.6.1.exe"],
    ["C:/tools/bhf.exe", ["C:\\tools\\bhf.exe"], "C:\\tools\\bhf.exe"],
    ["tools/bhf", ["c:\\work\\demo\\tools\\bhf.exe"], "c:\\work\\demo\\tools\\bhf.exe"],
    ["bhf", [], undefined],
  ]);
});

test("a program that was installed while the editor was open is found too", () => {
  check(LINUX, "/work/demo", [
    ["bhf", ["/home/me/.cargo/bin/bhf"], "/home/me/.cargo/bin/bhf"],
    ["bhf", ["/data/cargo/bin/bhf"], "/data/cargo/bin/bhf", { CARGO_HOME: "/data/cargo" }],
  ]);
  check(WINDOWS, "c:\\work\\demo", [
    ["bhf", ["C:\\Users\\me\\.cargo\\bin\\bhf.exe"], "C:\\Users\\me\\.cargo\\bin\\bhf.exe"],
  ]);
});

test("a program of the same name in the project is not taken", () => {
  check(LINUX, "/work/demo", [
    ["bhf", ["/work/demo/bhf", "/work/demo/bin/bhf", "bhf"], undefined, { PATH: ".:bin::" }],
  ]);
  check(WINDOWS, "c:\\work\\demo", [
    ["bhf", ["c:\\work\\demo\\bhf.exe", "bhf.exe", ".\\bhf.exe"], undefined, { PATH: ".;;" }],
    // A batch file would run in a command shell, which reads its arguments again.
    ["bhf", ["C:\\Windows\\bhf.cmd", "C:\\Windows\\bhf.bat"], undefined],
  ]);
});

test("the message about a missing program says what to do", () => {
  const notInstalled = missingProgram("bhf.cliPath", "bhf", "linux");
  assert.match(notInstalled.text, /"bhf".*PATH.*Install.*bhf\.cliPath/);
  assert.deepEqual(notInstalled.actions, ["Installation Guide", "Open Settings"]);

  for (const [name, platform] of [
    ["/opt/bhf", "linux"],
    ["C:\\tools\\bhf.exe", "win32"],
  ] as const) {
    const wrongPath = missingProgram("bhf.cliPath", name, platform);
    assert.ok(wrongPath.text.includes(`bhf.cliPath is set to "${name}"`), wrongPath.text);
    assert.deepEqual(wrongPath.actions, ["Open Settings"]);
  }
});

test("the installation guide is a page of the repository", () => {
  const page = /\/blob\/main\/(.+)$/.exec(INSTALLATION_GUIDE)?.[1] ?? "";
  assert.ok(existsSync(path.join(__dirname, "../../../..", page)), INSTALLATION_GUIDE);
});
