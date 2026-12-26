// SPDX-License-Identifier: Apache-2.0

/** Shows messages with buttons, and follows the buttons that lead to a page. */

import * as vscode from "vscode";

import { INSTALLATION_GUIDE } from "./programs";

export type MessageAction =
  | "Fuzz Again"
  | "Installation Guide"
  | "Manage Workspace Trust"
  | "Open Report"
  | "Open Settings"
  | "Show Problems"
  | "Show Terminal"
  | "Stop Fuzzing"
  | "Stop Now";

export interface UserMessage {
  level: "information" | "warning" | "error";
  text: string;
  actions: MessageAction[];
}

/** Shows a message and returns the button that was pressed. */
export async function show({
  level,
  text,
  actions,
}: UserMessage): Promise<MessageAction | undefined> {
  const showMessage = {
    information: vscode.window.showInformationMessage,
    warning: vscode.window.showWarningMessage,
    error: vscode.window.showErrorMessage,
  }[level];
  const action = await showMessage(text, ...actions);
  switch (action) {
    case "Installation Guide":
      await vscode.commands.executeCommand("vscode.open", vscode.Uri.parse(INSTALLATION_GUIDE));
      break;
    case "Manage Workspace Trust":
      await vscode.commands.executeCommand("workbench.trust.manage");
      break;
    case "Open Settings":
      await vscode.commands.executeCommand(
        "workbench.action.openSettings",
        "@ext:tarmo-technologies.bhf-vscode",
      );
      break;
    case "Show Problems":
      await vscode.commands.executeCommand("workbench.actions.view.problems");
      break;
  }
  return action;
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
