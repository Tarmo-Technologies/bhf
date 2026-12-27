// SPDX-License-Identifier: Apache-2.0

/**
 * A stand-in for the editor's API, for tests of the modules that use it: import
 * it before them. Tasks run as real processes, whose input is the terminal's.
 */

import { spawn, type ChildProcess } from "node:child_process";
import { rmSync, writeFileSync } from "node:fs";
import Module from "node:module";
import path from "node:path";

type Listener<T> = (event: T) => unknown;

class EventEmitter<T> {
  private readonly listeners = new Set<Listener<T>>();

  readonly event = (listener: Listener<T>) => {
    this.listeners.add(listener);
    return { dispose: () => this.listeners.delete(listener) };
  };

  fire(event: T): void {
    for (const listener of [...this.listeners]) {
      listener(event);
    }
  }

  dispose(): void {
    this.listeners.clear();
  }
}

class Position {
  constructor(
    readonly line: number,
    readonly character: number,
  ) {}
}

class Range {
  readonly start: Position;
  readonly end: Position;

  constructor(startLine: number, startCharacter: number, endLine: number, endCharacter: number) {
    this.start = new Position(startLine, startCharacter);
    this.end = new Position(endLine, endCharacter);
  }
}

class Uri {
  constructor(
    readonly fsPath: string,
    readonly scheme = "file",
  ) {}

  static file(file: string): Uri {
    return new Uri(file);
  }

  static parse(address: string): Uri {
    const [scheme, rest] = address.split("://");
    return new Uri(rest, scheme);
  }

  toString(): string {
    return `${this.scheme}://${this.fsPath}`;
  }
}

/** The state of a file in the editor, for tests on saving it. */
interface Editing {
  isDirty?: boolean;
  /** The user closes the question of whether to overwrite the file. */
  refusesToSave?: boolean;
}

class TextDocument {
  isDirty: boolean;

  constructor(
    readonly uri: Uri,
    private readonly text: string,
    private readonly editing: Editing,
  ) {
    this.isDirty = editing.isDirty ?? false;
  }

  async save(): Promise<boolean> {
    if (this.editing.refusesToSave) {
      return false;
    }
    writeFileSync(this.uri.fsPath, this.text);
    this.isDirty = false;
    return true;
  }

  getText({ start, end }: Range): string {
    return this.text.slice(this.offsetAt(start), this.offsetAt(end));
  }

  offsetAt({ line, character }: Position): number {
    const before = this.text.split("\n").slice(0, line);
    return before.reduce((sum, { length }) => sum + length + 1, character);
  }

  getWordRangeAtPosition({ line, character }: Position, word = /[\w$]+/): Range | undefined {
    const words = this.text.split("\n")[line].matchAll(new RegExp(word, "g"));
    const range = [...words]
      .map((match) => ({ start: match.index, end: match.index + match[0].length }))
      .find(({ start, end }) => start <= character && character <= end);
    return range && new Range(line, range.start, line, range.end);
  }
}

class Diagnostic {
  source?: string;
  code?: string;

  constructor(
    readonly range: Range,
    readonly message: string,
    readonly severity: number,
  ) {}
}

class CodeLens {
  constructor(
    readonly range: Range,
    readonly command: { title: string; command: string; arguments: unknown[] },
  ) {}
}

class ProcessExecution {
  constructor(
    readonly process: string,
    readonly args: string[],
    readonly options: { cwd: string },
  ) {}
}

class Task {
  presentationOptions = {};

  constructor(
    readonly definition: { type: string; [key: string]: unknown },
    readonly scope: unknown,
    readonly name: string,
    readonly source: string,
    readonly execution: ProcessExecution,
  ) {}
}

class Terminal {
  readonly typed: string[] = [];
  shown = false;
  readonly processId: Promise<number | undefined>;

  constructor(private readonly child: ChildProcess) {
    this.processId = Promise.resolve(child.pid);
  }

  sendText(text: string, addNewLine = true): void {
    this.typed.push(text);
    this.child.stdin?.write(addNewLine ? `${text}\n` : text);
  }

  show(): void {
    this.shown = true;
  }
}

class Execution {
  child?: ChildProcess;
  isClosed = false;

  constructor(readonly task: Task) {}

  /** Closes the terminal. */
  terminate(): void {
    this.isClosed = true;
    this.child?.kill("SIGHUP");
  }
}

export interface Message {
  level: string;
  text: string;
  actions: string[];
  /** Whether the editor waits for the answer. */
  isModal?: true;
}

const startProcess = new EventEmitter<{ execution: Execution; processId: number }>();
const endProcess = new EventEmitter<{ execution: Execution; exitCode: number | undefined }>();
const endTask = new EventEmitter<{ execution: Execution }>();
const grantTrust = new EventEmitter<void>();
const changeSettings = new EventEmitter<{ affectsConfiguration(section: string): boolean }>();
const changeFolders = new EventEmitter<void>();
const waiting: ((message: Message) => void)[] = [];

/**
 * The tasks that have not ended, by their definition. The editor tells tasks
 * apart by it alone, so it hands out one that never started for the next one.
 */
const executions = new Map<string, Execution>();

/** What a test sets up and looks at. */
export const editor = {
  settings: {} as Record<string, unknown>,
  isTrusted: true,
  folders: [] as { uri: Uri; name: string; index: number }[],
  pickedFolder: undefined as { uri: Uri; name: string; index: number } | undefined,
  activeTextEditor: undefined as unknown,
  symbols: undefined as unknown,
  /** The button that a test presses on a message that has it; any other closes the message. */
  answer: (_message: Message): string | undefined => undefined,
  unread: [] as Message[],
  /** Tells of the start of a task only when its process has ended, as a busy editor may. */
  tellsLate: false,
  /** What the editor waits for before it starts the process of a task. */
  readiness: Promise.resolve() as Promise<unknown>,
  get executions(): Execution[] {
    return [...executions.values()];
  },
  started: [] as Task[],
  terminals: [] as Terminal[],
  commands: new Map<string, (...args: any[]) => unknown>(),
  executedCommands: [] as unknown[][],
  diagnostics: new Map<string, Diagnostic[]>(),

  /** Opens a workspace on the given directories. */
  open(...directories: string[]): void {
    editor.folders = directories.map((directory, index) => ({
      uri: Uri.file(directory),
      name: path.basename(directory),
      index,
    }));
  },

  /** Closes the folders that are open and opens others, while the extension runs. */
  reopen(...directories: string[]): void {
    editor.open(...directories);
    changeFolders.fire();
  },

  /** Changes settings of the section while the extension runs. */
  configure(settings: Record<string, unknown>, section = "bhf"): void {
    Object.assign(editor.settings, settings);
    changeSettings.fire({ affectsConfiguration: (name) => name === section });
  },

  trust(): void {
    editor.isTrusted = true;
    grantTrust.fire();
  },

  /** Puts the cursor at the first place in the text that says `at`. */
  edit(file: string, text: string, at: string, editing: Editing = {}): void {
    const before = text.slice(0, text.indexOf(at)).split("\n");
    const active = new Position(before.length - 1, before[before.length - 1].length);
    const document = new TextDocument(Uri.file(file), text, editing);
    editor.activeTextEditor = { document, selection: { active } };
  },

  /** The next message that the extension shows, or the oldest unread one. */
  message(): Promise<Message> {
    const message = editor.unread.shift();
    return message
      ? Promise.resolve(message)
      : new Promise((resolve) => waiting.push(resolve));
  },

  reset(): void {
    Object.assign(editor, {
      settings: {},
      isTrusted: true,
      folders: [],
      pickedFolder: undefined,
      activeTextEditor: undefined,
      symbols: undefined,
      answer: () => undefined,
      tellsLate: false,
      readiness: Promise.resolve(),
      unread: [],
      started: [],
      terminals: [],
      executedCommands: [],
    });
    editor.diagnostics.clear();
    executions.clear();
  },
};

/** Waits for something that the extension does after a test has answered it. */
export async function until(condition: () => boolean): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (!condition()) {
    if (Date.now() > deadline) {
      throw new Error(`still not true: ${condition}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function show(level: string) {
  return async (
    text: string,
    ...rest: (string | { modal: boolean })[]
  ): Promise<string | undefined> => {
    const actions = rest.filter((item) => typeof item === "string");
    const isModal = rest.some((item) => typeof item !== "string" && item.modal);
    const message: Message = { level, text, actions, ...(isModal && { isModal }) };
    const reader = waiting.shift();
    if (reader) {
      reader(message);
    } else {
      editor.unread.push(message);
    }
    return actions.find((action) => action === editor.answer(message));
  };
}

async function executeTask(task: Task): Promise<Execution> {
  const key = JSON.stringify(task.definition);
  const execution = executions.get(key) ?? new Execution(task);
  executions.set(key, execution);
  editor.started.push(task);
  const args = task.execution.args.join();
  if (args.includes("${config:")) {
    // The editor tells the user that it cannot replace the variable, and the extension nothing.
    return execution;
  }
  void editor.readiness.then(() => {
    if (args.includes("${input:")) {
      // The user has closed the question for the value.
      executions.delete(key);
      endTask.fire({ execution });
    } else {
      launch(task, execution, key);
    }
  });
  return execution;
}

function launch(task: Task, execution: Execution, key: string): void {
  const { process: program, args, options } = task.execution;
  const child = spawn(program, args, { cwd: options.cwd, stdio: ["pipe", "ignore", "ignore"] });
  execution.child = child;
  const begin = () => {
    editor.terminals.push(new Terminal(child));
    startProcess.fire({ execution, processId: child.pid ?? 0 });
  };
  const { tellsLate } = editor;
  if (!tellsLate) {
    child.on("spawn", begin);
  }
  child.on("exit", (code) => {
    if (tellsLate) {
      begin();
    }
    executions.delete(key);
    // The editor reports a process that a signal ended with exit code 0.
    endProcess.fire({ execution, exitCode: execution.isClosed ? undefined : (code ?? 0) });
    endTask.fire({ execution });
  });
  child.on("error", () => undefined);
}

const vscode = {
  EventEmitter,
  Position,
  Range,
  Uri,
  Diagnostic,
  CodeLens,
  ProcessExecution,
  Task,
  TaskScope: { Global: 1, Workspace: 2 },
  TaskRevealKind: { Always: 1, Silent: 2, Never: 3 },
  TaskPanelKind: { Shared: 1, Dedicated: 2, New: 3 },
  DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
  commands: {
    registerCommand(name: string, handler: (...args: any[]) => unknown) {
      editor.commands.set(name, handler);
      return { dispose: () => editor.commands.delete(name) };
    },
    async executeCommand(...command: unknown[]) {
      editor.executedCommands.push(command);
      return command[0] === "vscode.executeDocumentSymbolProvider" ? editor.symbols : undefined;
    },
  },
  languages: {
    createDiagnosticCollection: () => ({
      clear: () => editor.diagnostics.clear(),
      set: (uri: Uri, diagnostics: Diagnostic[]) =>
        editor.diagnostics.set(uri.fsPath, diagnostics),
      dispose: () => undefined,
    }),
    registerCodeLensProvider: () => ({ dispose: () => undefined }),
  },
  tasks: {
    executeTask,
    get taskExecutions() {
      return editor.executions;
    },
    onDidStartTaskProcess: startProcess.event,
    onDidEndTaskProcess: endProcess.event,
    onDidEndTask: endTask.event,
  },
  window: {
    get activeTextEditor() {
      return editor.activeTextEditor;
    },
    get terminals() {
      return editor.terminals;
    },
    showInformationMessage: show("information"),
    showWarningMessage: show("warning"),
    showErrorMessage: show("error"),
    showWorkspaceFolderPick: async () => editor.pickedFolder,
  },
  workspace: {
    get workspaceFolders() {
      return editor.folders.length > 0 ? editor.folders : undefined;
    },
    getWorkspaceFolder: (uri: Uri) =>
      editor.folders.find((folder) => uri.fsPath.startsWith(folder.uri.fsPath + path.sep)),
    getConfiguration: () => ({
      get: (key: string, otherwise: unknown) => editor.settings[key] ?? otherwise,
    }),
    get isTrusted() {
      return editor.isTrusted;
    },
    fs: {
      delete: async (uri: Uri, { recursive }: { recursive: boolean }) =>
        rmSync(uri.fsPath, { recursive }),
    },
    onDidGrantWorkspaceTrust: grantTrust.event,
    onDidChangeConfiguration: changeSettings.event,
    onDidChangeWorkspaceFolders: changeFolders.event,
  },
};

const loader = Module as unknown as { _load(request: string, ...rest: unknown[]): unknown };
const load = loader._load;
loader._load = function (request, ...rest) {
  return request === "vscode" ? vscode : load.call(this, request, ...rest);
};
