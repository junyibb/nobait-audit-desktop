export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface DataflowStep {
  role: "SOURCE" | "PROPAGATOR" | "SINK" | string;
  label: string;
  filePath: string;
  lineNumber: number;
  expression: string;
}

export interface LocalFinding {
  id: string;
  ruleId: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  standard: string;
  filePath: string;
  lineNumber: number;
  language: string;
  sourcePoint: string;
  sinkPoint: string;
  matchedLine: string;
  codeSnippet: string;
  remediation: string;
  suggestedDiff: string;
  status: "OPEN" | "CONFIRMED" | "FALSE_POSITIVE";
  dataflow: DataflowStep[];
}

export interface ScannedFileItem {
  path: string;
  language: string;
  lines: number;
  findingsCount: number;
}

export interface AuditSummary {
  score: number;
  grade: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface LocalScanResult {
  id: string;
  taskName: string;
  rootPath: string;
  sourceKind: "directory" | "archive" | string;
  scannedAt: string;
  durationMs: number;
  filesScanned: number;
  linesScanned: number;
  languages: Record<string, number>;
  files: ScannedFileItem[];
  summary: AuditSummary;
  findings: LocalFinding[];
}

export interface LicenseStatus {
  authenticated: boolean;
  tier: string;
  userEmail?: string | null;
  offlineMode: boolean;
}
