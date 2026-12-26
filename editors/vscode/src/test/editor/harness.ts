// SPDX-License-Identifier: Apache-2.0

/** What the suites share: the messages that the extension shows, and a runner for the tests. */

import assert from "node:assert/strict";

import * as vscode from "vscode";

export interface Message {
  text: string;
  actions: string[];
}

const messages: Message[] = [];
let answer: string | undefined;

/** Sets the button that is pressed on the messages that have it. */
export function press(action: string | undefined): void {
  answer = action;
}

/** Records the messages of the extension, which has the same API object as this module. */
function recordMessages(): void {
  const window = vscode.window as unknown as Record<string, unknown>;
  for (const name of ["showInformationMessage", "showWarningMessage", "showErrorMessage"]) {
    window[name] = async (text: string, ...actions: string[]) => {
      messages.push({ text, actions });
      return actions.find((action) => action === answer);
    };
  }
}

export async function until<T>(what: string, look: () => T | undefined | false): Promise<T> {
  for (let waited = 0; waited < 15_000; waited += 50) {
    const found = look();
    if (found) {
      return found;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`waited too long for ${what}; messages: ${JSON.stringify(messages)}`);
}

/** Waits for a message that matches, and takes it out of the list. */
export function message(pattern: RegExp): Promise<Message> {
  return until(`the message ${pattern}`, () => {
    const index = messages.findIndex(({ text }) => pattern.test(text));
    return index >= 0 && messages.splice(index, 1)[0];
  });
}

export async function runTests(tests: Record<string, () => Promise<void>>): Promise<void> {
  recordMessages();
  const failed: string[] = [];
  for (const [name, test] of Object.entries(tests)) {
    try {
      await test();
      console.log(`ok - ${name}`);
    } catch (error) {
      failed.push(name);
      console.error(`not ok - ${name}`, error);
    }
  }
  assert.deepEqual(failed, [], `failed in VS Code ${vscode.version}`);
  console.log(`${Object.keys(tests).length} tests passed in VS Code ${vscode.version}`);
}
