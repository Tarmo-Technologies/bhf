// SPDX-License-Identifier: Apache-2.0

import path from "node:path";

import { isSamePath, type Paths } from "./paths";
import { placeOf, type FindingFolder, type Place } from "./places";

export interface BhfFinding {
  id: string;
  severity?: string;
  classification?: string;
  signature?: string;
  exception?: FindingException;
  actionability?: FindingActionability;
  /** The function that was fuzzed. */
  target?: { source_path?: string; line?: number };
  generated_repro_ada?: string;
  replay?: {
    command?: string;
  };
  [key: string]: unknown;
}

export interface FindingException {
  name?: string;
  message?: string;
  handler?: FindingLocation;
  last_breadcrumb?: FindingLocation;
  explicit_raise?: FindingLocation;
  /** Where the report of a sanitizer says that it happened. */
  location?: { file?: string; line?: number; column?: number };
}

export interface FindingLocation {
  file?: string;
  line?: number;
  col?: number;
}

export interface FindingActionability {
  verdict?: string;
  impact?: string;
  confidence?: string;
  fix_location?: FindingLocation & { path?: string; reason?: string };
  sink?: FindingLocation;
}

export interface TextPosition {
  line: number;
  character: number;
}

export interface TextRange {
  start: TextPosition;
  end: TextPosition;
}

export type DiagnosticSeverityName = "error" | "warning" | "information" | "hint";

export interface DiagnosticDescriptor {
  file: string;
  range: TextRange;
  severity: DiagnosticSeverityName;
  message: string;
  source: "bhf";
  code: string;
  finding: BhfFinding;
}

export interface CodeLensDescriptor {
  title: string;
  command: string;
  findingId: string;
  range: TextRange;
}

/** The findings that have a place in a source file, as the editor shows them. */
export function diagnosticDescriptors(
  findings: BhfFinding[],
  folder: FindingFolder,
  paths: Paths = path,
): DiagnosticDescriptor[] {
  return findings.flatMap((finding) => {
    const place = placeOf(finding, folder, paths);
    return place
      ? [
          {
            file: place.file,
            range: rangeAt(place),
            severity: severityOf(finding),
            message: messageForFinding(finding),
            source: "bhf" as const,
            code: finding.id,
            finding,
          },
        ]
      : [];
  });
}

/** The actions on the findings that are shown in a document. */
export function codeLensDescriptors(
  diagnostics: DiagnosticDescriptor[],
  documentPath: string,
  paths: Paths = path,
): CodeLensDescriptor[] {
  return diagnostics
    .filter(({ file }) => isSamePath(file, documentPath, paths))
    .flatMap(({ finding, range }) => {
      const actions = [
        { title: "Replay this finding", command: "bhf.replayFinding" },
        { title: "Minimize", command: "bhf.minimizeFinding" },
      ];
      if (finding.generated_repro_ada) {
        actions.push({ title: "Open repro.adb", command: "bhf.openReproducer" });
      }
      return actions.map((action) => ({ ...action, findingId: finding.id, range }));
    });
}

export function findingById(
  findings: BhfFinding[],
  findingId: string,
): BhfFinding | undefined {
  return findings.find((finding) => finding.id === findingId);
}

function rangeAt({ line, column }: Place): TextRange {
  return {
    start: { line: line - 1, character: column - 1 },
    end: { line: line - 1, character: column },
  };
}

const SEVERITIES: Record<string, DiagnosticSeverityName | undefined> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "information",
  info: "information",
  informational: "information",
};

/** The severity that the reports of bhf give: the impact when it is known, else the record's own. */
function severityOf({ actionability, severity }: BhfFinding): DiagnosticSeverityName {
  const [known] = [actionability?.impact, severity].flatMap(
    (name) => SEVERITIES[String(name).toLowerCase()] ?? [],
  );
  return known ?? "warning";
}

function messageForFinding(finding: BhfFinding): string {
  const parts = [
    `BHF ${finding.classification ?? "finding"}`,
    finding.id,
  ];
  if (finding.actionability?.verdict) {
    parts.push(finding.actionability.verdict);
  }
  if (finding.actionability?.confidence) {
    parts.push(finding.actionability.confidence);
  }
  if (finding.signature) {
    parts.push(finding.signature);
  }
  if (finding.exception?.name) {
    parts.push(finding.exception.name);
  }
  return parts.join(" ");
}
