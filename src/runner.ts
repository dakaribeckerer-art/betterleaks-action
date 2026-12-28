import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { PINNED_BETTERLEAKS_VERSION } from "./binary.js";
import { discoverScanConfig } from "./config_compat.js";
import type { Finding, ScanReport, Severity } from "./shared/types.js";

const runFile = promisify(execFile);
const DEFAULT_TIMEOUT_MS = 120_000;

export interface BetterleaksScanOptions {
  readonly binaryPath: string;
  readonly repoDir: string;
  readonly scanMode?: "git" | "dir";
  readonly configPath?: string;
  readonly timeoutMs?: number;
  readonly version?: string;
}

export interface BetterleaksScanReport extends ScanReport {
  readonly exitCode: 0 | 1;
}

export class ScanExecutionError extends Error {
  constructor(message: string, readonly exitCode?: number) {
    super(redactSensitiveText(message));
    this.name = "ScanExecutionError";
  }
}

export function redactSensitiveText(text: string): string {
  return text.replace(/(?<![A-Za-z0-9])(?:github_pat_|ghp_|sk-|AKIA|sb_secret_)[A-Za-z0-9_-]+/g, "[REDACTED]");
}

export async function runBetterleaksScan(options: BetterleaksScanOptions): Promise<BetterleaksScanReport> {
  const timeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 2_147_483_647) {
    throw new ScanExecutionError("Betterleaks timeout must be a positive number of milliseconds within the Node.js timer range");
  }

  const repoDir = resolve(options.repoDir);
  let config: ReturnType<typeof discoverScanConfig>;
  try {
    config = discoverScanConfig(repoDir, options.configPath);
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unknown configuration error";
    throw new ScanExecutionError(`Could not discover Betterleaks configuration: ${message}`);
  }

  const tempDir = await mkdtemp(join(tmpdir(), "betterleaks-scan-")).catch(() => {
    throw new ScanExecutionError("Could not create a temporary directory for the Betterleaks SARIF report");
  });
  try {
    const sarifPath = join(tempDir, "report.sarif");
    const args = [options.scanMode ?? "git", "--report-format", "sarif", "--report-path", sarifPath, "--redact"];
    if (config.configPath) args.push("--config", config.configPath);
    if (config.ignorePath) args.push("--gitleaks-ignore-path", config.ignorePath);
    args.push("--", repoDir);

    let exitCode: 0 | 1 = 0;
    try {
      await runFile(resolve(options.binaryPath), args, { cwd: repoDir, timeout, killSignal: "SIGKILL" });
    } catch (error) {
      const { code, killed } = error as { code?: string | number; killed?: boolean };
      if (code === 1) {
        exitCode = 1;
      } else if (typeof code === "number") {
        throw new ScanExecutionError(`Betterleaks exited with code ${code}`, code);
      } else if (killed && !code) {
        throw new ScanExecutionError(`Betterleaks did not finish within ${timeout} ms`);
      } else {
        // execFile errors can include the full command, stdout, and stderr.
        throw new ScanExecutionError("Could not execute Betterleaks or collect its output");
      }
    }

    const findings = await readSarifFindings(sarifPath, exitCode);
    if ((exitCode === 1) !== (findings.length > 0)) {
      throw new ScanExecutionError("Betterleaks exit code disagrees with the SARIF findings", exitCode);
    }
    return {
      tool: "Betterleaks",
      version: redactSensitiveText(options.version ?? PINNED_BETTERLEAKS_VERSION),
      target: redactSensitiveText(repoDir),
      timestamp: new Date().toISOString(),
      findings,
      passed: exitCode === 0,
      exitCode,
    };
  } finally {
    await rm(tempDir, { recursive: true, force: true }).catch(() => {
      throw new ScanExecutionError("Could not remove the temporary Betterleaks SARIF directory");
    });
  }
}

async function readSarifFindings(sarifPath: string, exitCode: 0 | 1): Promise<Finding[]> {
  let content: string;
  try {
    content = await readFile(sarifPath, "utf8");
  } catch (error) {
    if (exitCode === 0 && (error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw new ScanExecutionError("Could not read the Betterleaks SARIF report", exitCode);
  }

  try {
    return parseSarifFindings(JSON.parse(content));
  } catch {
    throw new ScanExecutionError("Betterleaks produced an invalid SARIF 2.1.0 report", exitCode);
  }
}

function parseSarifFindings(value: unknown): Finding[] {
  const log = asObject(value);
  if (log?.version !== "2.1.0" || !Array.isArray(log.runs)) throw new Error("Invalid SARIF log");

  return (log.runs as unknown[]).flatMap((runValue) => {
    const run = asObject(runValue);
    if (!run || (run.results !== undefined && !Array.isArray(run.results))) throw new Error("Invalid SARIF run");
    const driver = asObject(asObject(run.tool)?.driver);
    const rules = asArray(driver?.rules).map(asObject);
    const rulesById = new Map(rules.map((rule) => [rule?.id, rule]));
    const artifacts = asArray(run.artifacts);

    return asArray(run.results).map((resultValue) => {
      const result = asObject(resultValue);
      if (!result) throw new Error("Invalid SARIF result");
      const ruleId = asString(result.ruleId);
      const ruleIndex = result.ruleIndex;
      const rule = (ruleId ? rulesById.get(ruleId) : undefined)
        ?? (typeof ruleIndex === "number" ? rules[ruleIndex] : undefined);
      const id = ruleId ?? asString(rule?.id) ?? "unknown-rule";
      const title = messageText(rule?.shortDescription) ?? asString(rule?.name) ?? id;
      const message = messageText(result.message) ?? title;
      const location = asObject(asObject(asArray(result.locations)[0])?.physicalLocation);
      const artifact = asObject(location?.artifactLocation);
      const artifactIndex = artifact?.index;
      const indexedArtifact = typeof artifactIndex === "number" ? asObject(artifacts[artifactIndex]) : undefined;
      const uri = asString(artifact?.uri) ?? asString(asObject(indexedArtifact?.location)?.uri);
      const line = asObject(location?.region)?.startLine;

      return {
        id: redactSensitiveText(id),
        severity: resolveSeverity(result, rule),
        title: redactSensitiveText(title),
        message: redactSensitiveText(message),
        ...(uri ? { file: redactSensitiveText(decodeArtifactUri(uri)) } : {}),
        ...(typeof line === "number" && Number.isSafeInteger(line) && line > 0 ? { line } : {}),
      };
    });
  });
}

function resolveSeverity(result: Record<string, unknown>, rule: Record<string, unknown> | undefined): Severity {
  const severity = asObject(result.properties)?.severity ?? asObject(rule?.properties)?.severity;
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
    case "MEDIUM":
    case "LOW":
    case "INFO":
      return severity;
  }

  switch (result.level ?? asObject(rule?.defaultConfiguration)?.level) {
    case "error": return "HIGH";
    case "note": return "LOW";
    case "none": return "INFO";
    default: return "MEDIUM";
  }
}

function asObject(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function messageText(value: unknown): string | undefined {
  const message = asObject(value);
  return asString(message?.text) ?? asString(message?.markdown);
}

function decodeArtifactUri(uri: string): string {
  try {
    return decodeURI(uri);
  } catch {
    return uri;
  }
}
