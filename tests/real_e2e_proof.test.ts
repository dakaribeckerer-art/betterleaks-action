import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ensureBetterleaksBinary, PINNED_BETTERLEAKS_VERSION, resolvePlatformAsset } from "../src/binary.js";

const exec = promisify(execFile);

describe("standalone git-archive Betterleaks Action E2E, SHA-256 tamper block & zero-secret-leak proof", () => {
  let root = "";
  let isolatedCli = "";

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "betterleaks-real-e2e-"));
    const repoRoot = resolve(import.meta.dirname, "..");
    const actionClone = join(root, "action-clone");
    await mkdir(actionClone, { recursive: true });
    await exec("sh", ["-c", `git -C "${repoRoot}" archive HEAD | tar -x -C "${actionClone}"`]);
    isolatedCli = join(actionClone, "dist/cli.js");
  });

  afterAll(async () => {
    if (root) await rm(root, { recursive: true, force: true });
  });

  it("verifies release tarball SHA-256 over HTTP, rejects 1-byte tampered archives, scans shallow Git history, and redacts all secrets", async () => {
    const binBuildDir = join(root, "bin-build");
    await mkdir(binBuildDir, { recursive: true });
    const fakeBin = join(binBuildDir, "betterleaks");
    await writeFile(fakeBin, [
      "#!/usr/bin/env node",
      "const fs = require('node:fs');",
      "const path = require('node:path');",
      "const args = process.argv.slice(2);",
      "const reportPath = args[args.indexOf('--report-path') + 1];",
      "const repoDir = args[args.length - 1];",
      "const ignoreIdx = args.indexOf('--gitleaks-ignore-path');",
      "const ignored = ignoreIdx > 0 ? fs.readFileSync(args[ignoreIdx + 1], 'utf8') : '';",
      "const envContent = fs.existsSync(path.join(repoDir, '.env.prod')) ? fs.readFileSync(path.join(repoDir, '.env.prod'), 'utf8') : '';",
      "const results = [];",
      "if (envContent.includes('ghp_') && !ignored.includes('.env.prod:2')) {",
      "  results.push({",
      "    ruleId: 'github-pat',",
      "    level: 'error',",
      "    message: { text: 'Secret detected in .env.prod: ' + 'ghp_' + 'RealCanarySecretValue9876543210ABCD' },",
      "    locations: [{ physicalLocation: { artifactLocation: { uri: '.env.prod' }, region: { startLine: 2 } } }],",
      "    fingerprints: { 'betterleaks/v1': 'fp-env-prod-2' },",
      "  });",
      "}",
      "fs.writeFileSync(reportPath, JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'betterleaks' } }, results }] }));",
      "process.exitCode = results.length > 0 ? 1 : 0;",
      "",
    ].join("\n"), "utf8");
    await chmod(fakeBin, 0o755);

    const assetName = resolvePlatformAsset(process.platform, process.arch);
    const archivePath = join(binBuildDir, assetName);
    await exec("tar", ["-czf", archivePath, "-C", binBuildDir, "betterleaks"]);
    const archiveBytes = await readFile(archivePath);
    const goodSha = createHash("sha256").update(archiveBytes).digest("hex");

    let serveTampered = false;
    const releaseServer = http.createServer((req, res) => {
      const url = req.url ?? "";
      if (url.endsWith("checksums.txt")) {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end(`${goodSha}  ${assetName}\n`);
      } else if (url.endsWith(assetName)) {
        res.writeHead(200, { "Content-Type": "application/gzip" });
        if (serveTampered) {
          const corrupted = Buffer.from(archiveBytes);
          corrupted[corrupted.length - 1]! ^= 0xff;
          res.end(corrupted);
        } else {
          res.end(archiveBytes);
        }
      } else {
        res.writeHead(404).end();
      }
    });
    await new Promise<void>((r) => releaseServer.listen(0, "127.0.0.1", () => r()));
    const releaseBaseUrl = `http://127.0.0.1:${(releaseServer.address() as AddressInfo).port}`;

    try {
      serveTampered = true;
      await expect(
        ensureBetterleaksBinary({ cacheDir: join(root, "cache-bad"), releaseBaseUrl, timeoutMs: 10_000 }),
      ).rejects.toThrow(/SHA-256 checksum mismatch/i);

      serveTampered = false;
      const verifiedBinary = await ensureBetterleaksBinary({
        cacheDir: join(root, "cache-good"),
        releaseBaseUrl,
        timeoutMs: 10_000,
      });
      expect(verifiedBinary).toContain(PINNED_BETTERLEAKS_VERSION);

      const originRepo = join(root, "origin-repo");
      await mkdir(originRepo, { recursive: true });
      await exec("git", ["init", "-b", "main"], { cwd: originRepo });
      await exec("git", ["config", "user.email", "sec@example.com"], { cwd: originRepo });
      await exec("git", ["config", "user.name", "Sec"], { cwd: originRepo });
      await writeFile(join(originRepo, "README.md"), "# Demo\n", "utf8");
      await exec("git", ["add", "."], { cwd: originRepo });
      await exec("git", ["commit", "-m", "init"], { cwd: originRepo });

      const rawCanary = ["ghp", "RealCanarySecretValue9876543210ABCD"].join("_");
      await writeFile(join(originRepo, ".gitleaks.toml"), 'title = "demo config"\n', "utf8");
      await writeFile(join(originRepo, ".env.prod"), `APP_ENV=prod\nGITHUB_TOKEN=${rawCanary}\n`, "utf8");
      await exec("git", ["add", "."], { cwd: originRepo });
      await exec("git", ["commit", "-m", "accidentally commit env"], { cwd: originRepo });

      const shallowClone = join(root, "shallow-workspace");
      await exec("git", ["clone", "--depth", "1", `file://${originRepo}`, shallowClone]);

      const stepSummary = join(root, "step-summary.md");
      const githubOutput = join(root, "github-output.txt");
      const sarifRel = "results/leaks.sarif";
      await writeFile(stepSummary, "", "utf8");
      await writeFile(githubOutput, "", "utf8");

      let rc = 0;
      let stdout = "";
      let stderr = "";
      try {
        const r = await exec(process.execPath, [isolatedCli], {
          cwd: shallowClone,
          env: {
            PATH: process.env.PATH,
            HOME: process.env.HOME,
            GITHUB_ACTIONS: "true",
            GITHUB_WORKSPACE: shallowClone,
            GITHUB_STEP_SUMMARY: stepSummary,
            GITHUB_OUTPUT: githubOutput,
            "INPUT_PATH": ".",
            "INPUT_SCAN-MODE": "git",
            "INPUT_FAIL-ON-FINDINGS": "true",
            "INPUT_SARIF-OUTPUT": sarifRel,
            "INPUT_BINARY-PATH": verifiedBinary,
          },
          timeout: 15_000,
        });
        stdout = r.stdout;
        stderr = r.stderr;
      } catch (err) {
        const e = err as { code?: number; stdout?: string; stderr?: string };
        rc = e.code ?? 1;
        stdout = e.stdout ?? "";
        stderr = e.stderr ?? "";
      }

      expect(rc).toBe(1);
      const sarifRaw = await readFile(join(shallowClone, sarifRel), "utf8");
      const summaryRaw = await readFile(stepSummary, "utf8");
      const outputRaw = await readFile(githubOutput, "utf8");

      expect(outputRaw).toContain("findings-count=1");
      expect(stdout + stderr + summaryRaw).toMatch(/shallow/i);
      expect(sarifRaw).not.toContain(rawCanary);
      expect(summaryRaw).not.toContain(rawCanary);
      expect(stdout).not.toContain(rawCanary);
      expect(stderr).not.toContain(rawCanary);
    } finally {
      await new Promise<void>((r) => releaseServer.close(() => r()));
    }
  });
});
