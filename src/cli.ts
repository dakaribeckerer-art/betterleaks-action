#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import { existsSync, realpathSync, statSync } from "node:fs";
import { appendFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Command, CommanderError, Option } from "commander";
import { ensureBetterleaksBinary } from "./binary.js";
import { checkShallowClone, discoverScanConfig } from "./config_compat.js";
import { publishGitHubReports } from "./github_report.js";
import { redactSensitiveText, runBetterleaksScan } from "./runner.js";
import type { BetterleaksScanOptions, BetterleaksScanReport } from "./runner.js";
import { formatReport } from "./shared/format.js";
import { verifyOfflineLicense } from "./shared/license.js";
import type { ExitCode, OutputFormat } from "./shared/types.js";

const scanModes = ["git", "dir"] as const;
const rulesPacks = ["none", "modern-2026"] as const;
const modernRules = new URL("../rules/modern-2026.toml", import.meta.url);

interface ScanInputs {
  path: string;
  mode: (typeof scanModes)[number];
  config?: string;
  binary?: string;
  format: OutputFormat;
  sarifOut?: string;
  rulesPack: (typeof rulesPacks)[number];
  failOnFindings: boolean;
  redact?: boolean;
  commentPr?: boolean;
  licenseKey?: string;
}

export function buildCli(): Command {
  const program = new Command();
  program
    .name("betterleaks-action")
    .description("Drop-in Node 24 GitHub Action for Betterleaks v1.9.0 with SARIF, PR comments, and .gitleaks.toml compatibility")
    .version("0.1.0")
    .exitOverride();

  program.command("scan [dir]")
    .description("Scan a Git checkout or directory for secrets")
    .addOption(new Option("--mode <mode>", "scan Git history or directory contents").choices(scanModes).default("git"))
    .option("--config <path>", "scanner config relative to the scan directory")
    .option("--binary <path>", "path to a local Betterleaks executable")
    .addOption(new Option("--format <format>", "stdout report format").choices(["text", "json", "sarif"]).default("text"))
    .option("--sarif-out <path>", "also write SARIF to this file")
    .addOption(new Option("--rules-pack <pack>", "additional detection rules").choices(rulesPacks).default("none"))
    .option("--no-fail-on-findings", "report findings with exit code zero")
    .action(async (dir: string | undefined, options: Omit<ScanInputs, "path">) => {
      process.exitCode = await scan({ ...options, path: dir ?? "." });
    });
  return program;
}

function readActionInputs(env: NodeJS.ProcessEnv): ScanInputs {
  function input(name: string): string | undefined {
    const key = `INPUT_${name.toUpperCase()}`;
    return (env[key] ?? env[key.replaceAll("-", "_")])?.trim() || undefined;
  }

  function choice<T extends string>(name: string, choices: readonly T[], fallback: T): T {
    const value = input(name) ?? fallback;
    if (choices.includes(value as T)) return value as T;
    throw new Error(`Input ${name} must be ${choices.join(" or ")}`);
  }

  function boolean(name: string, fallback: boolean): boolean {
    const value = input(name)?.toLowerCase();
    if (value === undefined) return fallback;
    if (value === "true" || value === "false") return value === "true";
    throw new Error(`Input ${name} must be true or false`);
  }

  return {
    path: input("path") ?? ".",
    mode: choice("scan-mode", scanModes, "git"),
    config: input("config-path"),
    binary: input("binary-path"),
    format: "text",
    sarifOut: input("sarif-output"),
    rulesPack: choice("rules-pack", rulesPacks, "none"),
    failOnFindings: boolean("fail-on-findings", true),
    redact: boolean("redact", true),
    commentPr: boolean("comment-pr", false),
    licenseKey: input("license-key"),
  };
}

async function scan(inputs: ScanInputs, actionEnv?: NodeJS.ProcessEnv): Promise<ExitCode> {
  const env = actionEnv ?? process.env;
  const publicKey = env.BETTERLEAKS_LICENSE_PUBLIC_KEY?.trim();
  if (inputs.rulesPack === "modern-2026" && publicKey) {
    const license = inputs.licenseKey ?? env.BETTERLEAKS_LICENSE_KEY ?? "";
    if (!verifyOfflineLicense(license, publicKey).valid) {
      throw new Error("A valid offline Pro or Team license is required for modern-2026 with the configured public key");
    }
  }

  const workspace = actionEnv?.GITHUB_WORKSPACE || process.cwd();
  const repoDir = resolve(workspace, inputs.path);
  if (!statSync(repoDir, { throwIfNoEntry: false })?.isDirectory()) {
    throw new Error(`Scan path is missing or is not a directory: ${repoDir}`);
  }
  const { configPath } = discoverScanConfig(repoDir, inputs.config);
  const shallowWarning = inputs.mode === "git"
    ? (await checkShallowClone(repoDir).catch(() => {
      throw new Error("Git scan mode requires a readable Git checkout. Use dir mode for a directory without Git history.");
    })).warning
    : undefined;
  if (shallowWarning) console.warn(shallowWarning);
  if (inputs.redact === false) console.warn("The Betterleaks runner redacts all reports. Ignoring redact=false.");

  const binaryPath = await ensureBetterleaksBinary({
    binaryPath: inputs.binary === undefined ? undefined : resolve(workspace, inputs.binary),
  });
  const scanOptions = { binaryPath, repoDir, scanMode: inputs.mode, configPath };
  const report = inputs.rulesPack === "modern-2026"
    ? await scanWithModernRules(scanOptions)
    : await runBetterleaksScan(scanOptions);
  const sarifPath = inputs.sarifOut === undefined ? undefined : resolve(workspace, inputs.sarifOut);
  if (sarifPath) {
    await mkdir(dirname(sarifPath), { recursive: true });
    await writeFile(sarifPath, `${formatReport(report, "sarif")}\n`, "utf8");
  }

  if (actionEnv) {
    if (actionEnv.GITHUB_OUTPUT) {
      await appendFile(actionEnv.GITHUB_OUTPUT,
        `findings-count=${report.findings.length}\n${actionOutput("sarif-path", sarifPath ?? "")}`, "utf8");
    }
    const { prComment } = await publishGitHubReports(report, { commentPr: inputs.commentPr, shallowWarning, env: actionEnv });
    if (prComment && !prComment.ok) console.warn(`GitHub rejected the Betterleaks pull request comment (HTTP ${prComment.status})`);
  }
  console.log(inputs.format === "text" ? formatScanText(report) : formatReport(report, inputs.format));
  return inputs.failOnFindings ? report.exitCode : 0;
}

async function scanWithModernRules(options: BetterleaksScanOptions): Promise<BetterleaksScanReport> {
  if (options.configPath === undefined) {
    return runBetterleaksScan({ ...options, configPath: fileURLToPath(modernRules) });
  }

  const rules = await readFile(modernRules, "utf8");
  const tempDir = await mkdtemp(join(tmpdir(), "betterleaks-rules-"));
  try {
    const configPath = join(tempDir, "modern-2026.toml");
    const extension = `path = ${JSON.stringify(options.configPath)}`;
    await writeFile(configPath, rules.replace(/^useDefault = true$/m, () => extension), "utf8");
    return await runBetterleaksScan({ ...options, configPath });
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
}

function actionOutput(name: string, value: string): string {
  if (!/[\r\n]/.test(value)) return `${name}=${value}\n`;
  const delimiter = randomUUID();
  return `${name}<<${delimiter}\n${value}\n${delimiter}\n`;
}

function formatScanText(report: BetterleaksScanReport): string {
  const lines = report.findings.map(({ severity, id, file, line, title, message }) => {
    const location = file ? `${file}${line === undefined ? "" : `:${line}`}` : "-";
    return `[${severity}] ${id} (${location}): ${title} — ${message}`;
  });
  const status = report.passed ? "PASS" : "FAIL";
  lines.push(`[${status}] ${report.tool} (${report.target}): ${report.findings.length} finding(s)`);
  return lines.join("\n");
}

async function main(): Promise<void> {
  try {
    if (process.env.GITHUB_ACTIONS === "true" && process.argv.length <= 2) {
      process.exitCode = await scan(readActionInputs(process.env), process.env);
    } else {
      await buildCli().parseAsync(process.argv);
    }
  } catch (error) {
    if (error instanceof CommanderError) {
      process.exitCode = error.exitCode === 0 ? 0 : 2;
      return;
    }
    const message = error instanceof Error ? error.message : "Unexpected scan error";
    console.error(`Betterleaks: ${redactSensitiveText(message)}`);
    process.exitCode = 2;
  }
}

if (process.argv[1] && existsSync(process.argv[1]) && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  await main();
}
