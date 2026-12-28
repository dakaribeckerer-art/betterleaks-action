import { access, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { publishGitHubReports } from "../src/github_report.js";
import { redactSensitiveText, runBetterleaksScan, ScanExecutionError } from "../src/runner.js";
import type { ScanReport } from "../src/shared/types.js";

const credentials = [
  "ghp_exampleToken123",
  "github_pat_example_123",
  "sk-proj-example_123",
  "AKIAEXAMPLEKEY123456",
  "sb_secret_example-123",
];

const stub = `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.writeFileSync('arguments.json', JSON.stringify(args));
const fixture = JSON.parse(fs.readFileSync('fixture.json', 'utf8'));
if (fixture.hang) {
  process.on('SIGTERM', () => {});
  setInterval(() => {}, 1000);
} else {
  if (fixture.sarif !== undefined) {
    const reportPath = args[args.indexOf('--report-path') + 1];
    fs.writeFileSync(reportPath, JSON.stringify(fixture.sarif));
  }
  if (fixture.output) {
    console.log(fixture.output);
    console.error(fixture.output);
  }
  process.exitCode = fixture.code;
}
`;

function sarif(...runs: unknown[]): object {
  return { version: "2.1.0", runs };
}

let temporaryDir: string;
let repoDir: string;
let binaryPath: string;

beforeEach(async () => {
  temporaryDir = await mkdtemp(join(tmpdir(), "betterleaks-runner-report-"));
  repoDir = join(temporaryDir, "checkout; touch injected; #");
  binaryPath = join(temporaryDir, "betterleaks stub.cjs");
  await mkdir(repoDir);
  await writeFile(binaryPath, stub, { mode: 0o755 });
});

afterEach(async () => {
  await rm(temporaryDir, { recursive: true, force: true });
});

function writeFixture(fixture: { code?: number; sarif?: object; output?: string; hang?: boolean }): Promise<void> {
  return writeFile(join(repoDir, "fixture.json"), JSON.stringify(fixture));
}

async function readArguments(): Promise<string[]> {
  return JSON.parse(await readFile(join(repoDir, "arguments.json"), "utf8"));
}

describe("Betterleaks scan runner", () => {
  it("passes discovered paths literally in git mode and returns a clean scan", async () => {
    const configPath = join(repoDir, ".betterleaks.toml");
    const ignorePath = join(repoDir, ".gitleaksignore");
    await Promise.all([
      writeFile(configPath, ""),
      writeFile(ignorePath, ""),
      writeFixture({ code: 0, sarif: sarif({ tool: { driver: { name: "Betterleaks" } }, results: [] }) }),
    ]);

    const result = await runBetterleaksScan({ binaryPath, repoDir });
    const args = await readArguments();
    const sarifPath = args[4]!;
    expect(result).toMatchObject({ exitCode: 0, findings: [], passed: true });
    expect(args).toEqual([
      "git", "--report-format", "sarif", "--report-path", sarifPath, "--redact",
      "--config", configPath, "--gitleaks-ignore-path", ignorePath, "--", repoDir,
    ]);
    await expect(access(join(repoDir, "injected"))).rejects.toMatchObject({ code: "ENOENT" });
    await expect(access(sarifPath)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("uses dir mode and normalizes redacted findings across SARIF runs", async () => {
    const configPath = join(repoDir, "custom; touch injected; #.toml");
    await writeFile(configPath, "");
    await writeFixture({
      code: 1,
      sarif: sarif({
        tool: { driver: { name: "Betterleaks", rules: [{ id: credentials[0], shortDescription: { text: `Token ${credentials[1]}` } }] } },
        results: [{
          ruleIndex: 0,
          level: "error",
          message: { text: `Found ${credentials[2]}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: `some%20file/${credentials[3]}` }, region: { startLine: 7 } } }],
        }],
      }, {
        tool: { driver: { name: "Betterleaks" } },
        artifacts: [{ location: { uri: "secrets.env" } }],
        results: [{
          ruleId: "secret-rule",
          level: "warning",
          message: { markdown: `Found ${credentials[4]}` },
          locations: [{ physicalLocation: { artifactLocation: { index: 0 } } }],
        }],
      }),
    });

    const result = await runBetterleaksScan({ binaryPath, repoDir, scanMode: "dir", configPath });
    const args = await readArguments();
    expect(args).toEqual([
      "dir", "--report-format", "sarif", "--report-path", args[4], "--redact", "--config", configPath, "--", repoDir,
    ]);
    expect(result).toMatchObject({ exitCode: 1, passed: false });
    expect(result.findings).toEqual([
      { id: "[REDACTED]", title: "Token [REDACTED]", severity: "HIGH", message: "Found [REDACTED]", file: "some file/[REDACTED]", line: 7 },
      { id: "secret-rule", title: "secret-rule", severity: "MEDIUM", message: "Found [REDACTED]", file: "secrets.env" },
    ]);
    await expect(access(join(repoDir, "injected"))).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("accepts exit zero when Betterleaks emits no report", async () => {
    await writeFixture({ code: 0 });
    await expect(runBetterleaksScan({ binaryPath, repoDir })).resolves.toMatchObject({ exitCode: 0, findings: [] });
  });

  it("throws a typed error for exit two without exposing command or process output", async () => {
    await writeFixture({ code: 2, output: credentials.join(" ") });
    const scan = runBetterleaksScan({ binaryPath, repoDir });
    await expect(scan).rejects.toBeInstanceOf(ScanExecutionError);
    await expect(scan).rejects.toMatchObject({ exitCode: 2, message: "Betterleaks exited with code 2" });
    const diagnostic = await scan.catch((error: unknown) => inspect(error));
    for (const credential of credentials) expect(diagnostic).not.toContain(credential);
  });

  it("rejects a findings exit code when SARIF is missing or uses another version", async () => {
    await writeFixture({ code: 1 });
    await expect(runBetterleaksScan({ binaryPath, repoDir })).rejects.toBeInstanceOf(ScanExecutionError);
    await writeFixture({ code: 1, sarif: { version: "2.0.0", runs: [], error: credentials[0] } });
    await expect(runBetterleaksScan({ binaryPath, repoDir })).rejects.toMatchObject({
      exitCode: 1,
      message: "Betterleaks produced an invalid SARIF 2.1.0 report",
    });
  });

  it("times out a hung scan", async () => {
    await writeFixture({ hang: true });
    await expect(runBetterleaksScan({ binaryPath, repoDir, timeoutMs: 200 })).rejects.toThrow(
      "Betterleaks did not finish within 200 ms",
    );
  });

  it("masks credential patterns next to punctuation and on repeated occurrences", () => {
    const text = credentials.map((value) => `match=${value}, url=/${value}?`).join("\n");
    expect(redactSensitiveText(text)).toBe(credentials.map(() => "match=[REDACTED], url=/[REDACTED]?").join("\n"));
  });

  it("preserves ordinary paths, identifiers, and case variants of credential prefixes", () => {
    const text = "src/task-runner.ts disk-usage flask-app risk-level SK-123 GHP_example akiaExample";
    expect(redactSensitiveText(`${text} ${credentials[2]}`)).toBe(`${text} [REDACTED]`);
  });
});

describe("GitHub reporting", () => {
  const report: ScanReport = {
    tool: "Betterleaks",
    version: "1.9.0",
    target: ".",
    timestamp: "2026-01-01T00:00:00.000Z",
    findings: [{
      id: credentials[0]!,
      severity: "HIGH",
      title: credentials[1]!,
      message: `Exposed ${credentials[1]} | ${credentials[2]} in src/task-runner.ts (disk-usage)`,
      file: `src/a|b/${credentials[3]}.txt`,
      line: 12,
    }],
    passed: false,
  };

  it("appends and posts the same redacted Markdown with a shallow-clone warning", async () => {
    const summaryPath = join(temporaryDir, "step-summary.md");
    const eventPath = join(temporaryDir, "event.json");
    await writeFile(summaryPath, "Existing summary\n");
    await writeFile(eventPath, JSON.stringify({ number: 42, pull_request: {} }));
    const requests: { method?: string; url?: string; authorization?: string; body: string }[] = [];
    const server = createServer(async (req, res) => {
      req.setEncoding("utf8");
      let body = "";
      for await (const chunk of req) body += chunk;
      requests.push({ method: req.method, url: req.url, authorization: req.headers.authorization, body });
      res.writeHead(201).end();
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    try {
      const { port } = server.address() as AddressInfo;
      const result = await publishGitHubReports(report, {
        commentPr: true,
        shallowWarning: `Shallow clone. Set fetch-depth: 0. ${credentials[4]}`,
        env: {
          GITHUB_STEP_SUMMARY: summaryPath,
          GITHUB_EVENT_PATH: eventPath,
          GITHUB_REPOSITORY: "example/project",
          GITHUB_TOKEN: "fixture-token",
          GITHUB_API_URL: `http://127.0.0.1:${port}`,
        },
      });

      const summary = await readFile(summaryPath, "utf8");
      expect(result).toMatchObject({ summaryWritten: true, prComment: { ok: true, status: 201 } });
      expect(result.markdown).toContain("> [!WARNING]\n> Shallow clone. Set fetch-depth: 0. [REDACTED]");
      expect(result.markdown).toContain("| Severity | Rule | Location | Detail |");
      expect(result.markdown).toContain("| HIGH | `[REDACTED]` | `src/a\\|b/[REDACTED].txt:12` | Exposed [REDACTED] \\| [REDACTED] in src/task-runner.ts \\(disk-usage\\) |");
      expect(summary).toBe(`Existing summary\n${result.markdown}`);
      expect(requests).toEqual([{
        method: "POST",
        url: "/repos/example/project/issues/42/comments",
        authorization: "Bearer fixture-token",
        body: JSON.stringify({ body: result.markdown }),
      }]);
      for (const credential of credentials) {
        expect(summary).not.toContain(credential);
        expect(requests[0]?.body).not.toContain(credential);
      }
    } finally {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
    }
  });

  it("skips a PR comment when the token or PR metadata is missing", async () => {
    const GITHUB_REPOSITORY = "example/project";
    const GITHUB_API_URL = "invalid-api-url";
    await expect(publishGitHubReports(report, {
      commentPr: true,
      pullNumber: 42,
      env: { GITHUB_REPOSITORY, GITHUB_API_URL },
    })).resolves.not.toHaveProperty("prComment");
    await expect(publishGitHubReports(report, {
      commentPr: true,
      env: { GITHUB_REPOSITORY, GITHUB_API_URL, GITHUB_TOKEN: "fixture-token", GITHUB_REF: "refs/heads/main" },
    })).resolves.not.toHaveProperty("prComment");
  });
});
