import type { Finding, Severity } from "./types.js";

function toSarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

export function toSarif(
  toolName: string,
  toolVersion: string,
  findings: readonly Finding[],
): Record<string, unknown> {
  const rulesMap = new Map<string, Record<string, unknown>>();
  for (const f of findings) {
    if (!rulesMap.has(f.id)) {
      rulesMap.set(f.id, {
        id: f.id,
        name: f.id,
        shortDescription: { text: f.title },
        help: f.remediation ? { text: f.remediation } : undefined,
        properties: {
          severity: f.severity,
          ...(f.cwe ? { cwe: f.cwe } : {}),
          ...(f.cve ? { cve: f.cve } : {}),
        },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: toolVersion,
            rules: Array.from(rulesMap.values()),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.id,
          level: toSarifLevel(f.severity),
          message: { text: f.message },
          locations: f.file
            ? [
                {
                  physicalLocation: {
                    artifactLocation: { uri: f.file },
                    ...(f.line ? { region: { startLine: f.line } } : {}),
                  },
                },
              ]
            : [],
        })),
      },
    ],
  };
}
