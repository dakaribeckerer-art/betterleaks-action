import { execFile } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { build } from "esbuild";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { parse } from "yaml";

const runFile = promisify(execFile);
const project = new URL("../", import.meta.url);
const rulesFile = "rules/modern-2026.toml";

const scanner = `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
const config = args.includes('--config') ? args[args.indexOf('--config') + 1] : undefined;
fs.writeFileSync('scan-invocation.json', JSON.stringify({
  args,
  config: config && fs.readFileSync(config, 'utf8'),
}));
const fixture = JSON.parse(fs.readFileSync('scan-fixture.json', 'utf8'));
fs.writeFileSync(args[args.indexOf('--report-path') + 1], JSON.stringify({
  version: '2.1.0',
  runs: [{ results: fixture.results }],
}));
process.exitCode = fixture.code;
`;

const finding = {
  ruleId: "test-rule",
  message: { text: "Detected sk-proj-Synthetic_Example" },
  locations: [{ physicalLocation: { artifactLocation: { uri: "secrets.env" }, region: { startLine: 3 } } }],
};

let actionRoot: string;
let entrypoint: string;
let workspace: string;
let checkout: string;
let binary: string;

beforeAll(async () => {
  const metadata = parse(await readFile(new URL("action.yml", project), "utf8"));
  expect(metadata.runs).toEqual({ using: "node24", main: "dist/cli.js" });
  expect(Object.keys(metadata.inputs)).toEqual([
    "path", "scan-mode", "config-path", "redact", "fail-on-findings", "sarif-output",
    "comment-pr", "rules-pack", "license-key", "binary-path",
  ]);
  expect(Object.keys(metadata.outputs)).toEqual(["findings-count", "sarif-path"]);

  actionRoot = await mkdtemp(join(tmpdir(), "betterleaks-action-bundle-"));
  entrypoint = join(actionRoot, metadata.runs.main);
  await Promise.all([
    build({
      entryPoints: [fileURLToPath(new URL("src/cli.ts", project))],
      outfile: entrypoint,
      bundle: true,
      platform: "node",
      target: "node24",
      format: "esm",
      banner: { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" },
    }),
    writeFile(join(actionRoot, "package.json"), '{"type":"module"}'),
    mkdir(join(actionRoot, "rules")).then(() => copyFile(new URL(rulesFile, project), join(actionRoot, rulesFile))),
  ]);
});

afterAll(async () => {
  if (actionRoot) await rm(actionRoot, { recursive: true, force: true });
});

beforeEach(async () => {
  workspace = await mkdtemp(join(tmpdir(), "betterleaks-entrypoint-"));
  checkout = join(workspace, "repo with spaces");
  binary = join(workspace, "fixture-scanner.cjs");
  await Promise.all([mkdir(checkout), writeFile(binary, scanner, { mode: 0o755 })]);
  await writeScanFixture(0);
});

afterEach(async () => {
  await rm(workspace, { recursive: true, force: true });
});

async function writeScanFixture(code: number): Promise<void> {
  const results = code === 1 ? [finding] : [];
  await writeFile(join(checkout, "scan-fixture.json"), JSON.stringify({ code, results }));
}

async function invocation(): Promise<{ args: string[]; config?: string }> {
  return JSON.parse(await readFile(join(checkout, "scan-invocation.json"), "utf8"));
}

async function execute(args: string[], extraEnv: NodeJS.ProcessEnv = {}) {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (/^(?:GITHUB_|INPUT_|BETTERLEAKS_LICENSE_)/.test(key)) delete env[key];
  }
  try {
    const result = await runFile(process.execPath, [entrypoint, ...args], { cwd: workspace, env: { ...env, ...extraEnv } });
    return { ...result, code: 0 };
  } catch (error) {
    const { code, stdout, stderr } = error as { code?: unknown; stdout: string; stderr: string };
    if (typeof code !== "number") throw error;
    return { code, stdout, stderr };
  }
}

function cliArgs(...options: string[]): string[] {
  return ["scan", checkout, "--mode", "dir", "--binary", binary, ...options];
}

function actionInputs(extraEnv: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    GITHUB_ACTIONS: "true",
    GITHUB_WORKSPACE: workspace,
    INPUT_PATH: "repo with spaces",
    "INPUT_SCAN-MODE": "dir",
    "INPUT_BINARY-PATH": "fixture-scanner.cjs",
    ...extraEnv,
  };
}

describe("Node 24 entrypoint", () => {
  it("scans Git by default in CLI mode and exits zero for a clean checkout", async () => {
    await runFile("git", ["init", "--quiet", checkout]);
    const result = await execute(["scan", checkout, "--binary", binary]);
    expect(result).toMatchObject({ code: 0, stderr: "" });
    expect(result.stdout).toContain("[PASS]");
    expect((await invocation()).args[0]).toBe("git");
  });

  it("uses explicit CLI arguments inside GitHub Actions run steps", async () => {
    const output = join(workspace, "github-output");
    const env = actionInputs({ GITHUB_OUTPUT: output, "INPUT_SCAN-MODE": "invalid" });
    const help = await execute(["--help"], env);
    expect(help).toMatchObject({ code: 0, stdout: expect.stringContaining("Usage: betterleaks-action") });

    await writeScanFixture(1);
    const result = await execute(cliArgs("--format", "json"), env);
    expect(result).toMatchObject({ code: 1, stderr: "" });
    expect(JSON.parse(result.stdout)).toMatchObject({ findings: [{ id: "test-rule" }] });
    await expect(readFile(output, "utf8")).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("writes redacted JSON and SARIF, returning one for findings and zero in report-only mode", async () => {
    await writeScanFixture(1);
    await writeFile(join(checkout, "custom.toml"), 'title = "custom"\n');
    const sarif = join("reports", "local", "saved.sarif");
    const result = await execute(cliArgs("--config", "custom.toml", "--format", "json", "--sarif-out", sarif));
    expect(result).toMatchObject({ code: 1, stderr: "" });
    expect(JSON.parse(result.stdout)).toMatchObject({ passed: false, findings: [{ id: "test-rule", message: "Detected [REDACTED]" }] });
    expect(await invocation()).toMatchObject({ config: 'title = "custom"\n' });
    expect((await invocation()).args).toContain("--redact");
    const saved = JSON.parse(await readFile(join(workspace, sarif), "utf8"));
    expect(saved).toMatchObject({ version: "2.1.0", runs: [{ results: [{ ruleId: "test-rule" }] }] });

    const reportOnly = await execute(cliArgs("--format", "sarif", "--no-fail-on-findings"));
    expect(reportOnly).toMatchObject({ code: 0, stderr: "" });
    expect(JSON.parse(reportOnly.stdout)).toEqual(saved);
  });

  it("returns two for CLI usage errors, invalid configuration, and scanner failures", async () => {
    expect(await execute(["scan", "--mode", "unsupported"])).toMatchObject({ code: 2 });
    expect(await execute(cliArgs("--config", "missing.toml"))).toMatchObject({
      code: 2, stderr: expect.stringContaining("Scan config is missing"),
    });
    await writeScanFixture(2);
    expect(await execute(cliArgs("--no-fail-on-findings"))).toMatchObject({
      code: 2, stderr: expect.stringContaining("Betterleaks exited with code 2"),
    });
  });

  it("writes Action outputs, a job summary, and an optional PR comment", async () => {
    await writeScanFixture(1);
    const output = join(workspace, "github-output");
    const summary = join(workspace, "github-summary");
    const sarifOut = join("reports", "action report.sarif");
    const requests: { authorization?: string; url?: string; body: string }[] = [];
    const server = createServer(async (req, res) => {
      req.setEncoding("utf8");
      let body = "";
      for await (const chunk of req) body += chunk;
      requests.push({ authorization: req.headers.authorization, url: req.url, body });
      res.writeHead(201).end();
    });
    await new Promise<void>((ready, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", ready);
    });
    try {
      const { port } = server.address() as AddressInfo;
      const result = await execute([], actionInputs({
        GITHUB_OUTPUT: output,
        GITHUB_STEP_SUMMARY: summary,
        GITHUB_TOKEN: "fixture-token",
        GITHUB_REPOSITORY: "example/private-repo",
        GITHUB_REF: "refs/pull/42/merge",
        GITHUB_API_URL: `http://127.0.0.1:${port}`,
        "INPUT_SARIF-OUTPUT": sarifOut,
        "INPUT_FAIL-ON-FINDINGS": "false",
        "INPUT_COMMENT-PR": "true",
      }));
      expect(result).toMatchObject({ code: 0, stderr: "" });
      const sarif = join(workspace, sarifOut);
      expect(await readFile(output, "utf8")).toBe(`findings-count=1\nsarif-path=${sarif}\n`);
      const markdown = await readFile(summary, "utf8");
      expect(markdown).toContain("## Betterleaks scan");
      expect(markdown).toContain("Detected [REDACTED]");
      expect(JSON.parse(await readFile(sarif, "utf8"))).toMatchObject({ version: "2.1.0" });
      expect(requests).toEqual([{
        authorization: "Bearer fixture-token",
        url: "/repos/example/private-repo/issues/42/comments",
        body: JSON.stringify({ body: markdown }),
      }]);
    } finally {
      await new Promise<void>((closed) => {
        server.close(() => closed());
        server.closeAllConnections();
      });
    }
  });

  it("returns one for blocking Action findings and two for invalid inputs", async () => {
    await writeScanFixture(1);
    const output = join(workspace, "github-output");
    expect(await execute([], actionInputs({ GITHUB_OUTPUT: output }))).toMatchObject({ code: 1 });
    expect(await readFile(output, "utf8")).toBe("findings-count=1\nsarif-path=\n");
    expect(await execute([], actionInputs({ "INPUT_FAIL-ON-FINDINGS": "maybe" }))).toMatchObject({
      code: 2, stderr: expect.stringContaining("Input fail-on-findings must be true or false"),
    });
  });

  it("loads the packaged modern rules and extends a selected repo config", async () => {
    const rules = await readFile(new URL(rulesFile, project), "utf8");
    expect(rules).toContain("[extend]\nuseDefault = true");
    expect(Array.from(rules.matchAll(/^id = "([^"]+)"$/gm), (match) => match[1])).toEqual([
      "modern-openai-project-key", "modern-anthropic-key", "modern-supabase-secret-key",
      "modern-supabase-service-role-key", "modern-vercel-token", "modern-stripe-live-key", "modern-mcp-bearer",
    ]);

    expect(await execute(cliArgs("--rules-pack", "modern-2026"))).toMatchObject({ code: 0 });
    expect(await invocation()).toMatchObject({ config: rules });

    const configPath = join(checkout, ".gitleaks.toml");
    await writeFile(configPath, '[extend]\nuseDefault = true\n');
    expect(await execute([], actionInputs({ "INPUT_RULES-PACK": "modern-2026" }))).toMatchObject({ code: 0 });
    expect(await invocation()).toMatchObject({ config: rules.replace("useDefault = true", `path = ${JSON.stringify(configPath)}`) });
  });

  it("checks Ed25519 licenses offline in both modes when the modern pack has a configured public key", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const payload = Buffer.from(JSON.stringify({ email: "dev@example.com", tier: "pro", issued_at: "2026-01-01T00:00:00Z" }));
    const signature = sign(null, payload, privateKey).toString("base64url");
    const license = `${payload.toString("base64url")}.${signature}`;
    const tampered = `${Buffer.from(payload.toString().replace("pro", "team")).toString("base64url")}.${signature}`;
    const publicKeyEnv = { BETTERLEAKS_LICENSE_PUBLIC_KEY: publicKey.export({ type: "spki", format: "pem" }).toString() };
    const args = cliArgs("--rules-pack", "modern-2026");
    const action = actionInputs({ ...publicKeyEnv, "INPUT_RULES-PACK": "modern-2026" });

    const invalid = await execute([], { ...action, "INPUT_LICENSE-KEY": tampered, BETTERLEAKS_LICENSE_KEY: license });
    expect(invalid).toMatchObject({ code: 2, stderr: expect.stringContaining("valid offline Pro or Team license") });
    expect(invalid.stderr).not.toContain(tampered);
    await expect(invocation()).rejects.toMatchObject({ code: "ENOENT" });
    expect(await execute([], { ...action, "INPUT_LICENSE-KEY": license })).toMatchObject({ code: 0 });
    expect(await execute(args, publicKeyEnv)).toMatchObject({ code: 2 });
    expect(await execute(args, { ...publicKeyEnv, BETTERLEAKS_LICENSE_KEY: license })).toMatchObject({ code: 0 });
    expect(await execute(cliArgs(), publicKeyEnv)).toMatchObject({ code: 0 });
  });
});
