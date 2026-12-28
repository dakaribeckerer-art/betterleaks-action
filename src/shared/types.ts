export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type OutputFormat = "text" | "json" | "sarif";

export type ExitCode = 0 | 1 | 2;

export interface Finding {
  readonly id: string;
  readonly severity: Severity;
  readonly title: string;
  readonly message: string;
  readonly file?: string;
  readonly line?: number;
  readonly remediation?: string;
  readonly cwe?: string;
  readonly cve?: string;
}

export interface ScanReport {
  readonly tool: string;
  readonly version: string;
  readonly target: string;
  readonly timestamp: string;
  readonly findings: readonly Finding[];
  readonly passed: boolean;
}
