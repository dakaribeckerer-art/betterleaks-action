import { toSarif } from "./sarif.js";
import type { ExitCode, OutputFormat, ScanReport } from "./types.js";

export function computeExitCode(report: ScanReport): ExitCode {
  const hasBlocking = report.findings.some(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH",
  );
  return hasBlocking ? 1 : 0;
}

export function formatReport(report: ScanReport, format: OutputFormat): string {
  if (format === "json") {
    return JSON.stringify(report, null, 2);
  }
  if (format === "sarif") {
    return JSON.stringify(toSarif(report.tool, report.version, report.findings), null, 2);
  }
  if (report.findings.length === 0) {
    return `[PASS] ${report.tool} (${report.target}): 0 findings`;
  }
  const lines = report.findings.map((f) => {
    const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ""}` : "-";
    return `[${f.severity}] ${f.id} (${loc}): ${f.title} — ${f.message}`;
  });
  const critical = report.findings.filter((f) => f.severity === "CRITICAL").length;
  const high = report.findings.filter((f) => f.severity === "HIGH").length;
  const status = critical + high > 0 ? "FAIL" : "PASS";
  lines.push("");
  lines.push(
    `[${status}] ${report.tool}: ${report.findings.length} finding(s) (CRITICAL=${critical}, HIGH=${high})`,
  );
  return lines.join("\n");
}
