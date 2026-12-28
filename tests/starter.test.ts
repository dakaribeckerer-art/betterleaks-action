import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { computeExitCode, formatReport } from "../src/shared/format.js";
import { postPrComment, renderMarkdownSummary } from "../src/shared/github_output.js";
import { verifyOfflineLicense } from "../src/shared/license.js";
import { toSarif } from "../src/shared/sarif.js";

describe("shared Node 24 Action + CLI starter kit", () => {
  it("verifies Ed25519 offline licenses and rejects tampering", () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const payload = Buffer.from(
      JSON.stringify({ email: "dev@example.com", tier: "pro", issued_at: "2026-12-28T00:00:00Z" }),
    );
    const sig = crypto.sign(null, payload, privateKey);
    const key = `${payload.toString("base64url")}.${sig.toString("base64url")}`;

    expect(verifyOfflineLicense(key, pubPem).valid).toBe(true);
    expect(verifyOfflineLicense(`${key}x`, pubPem).valid).toBe(false);
  });

  it("formats SARIF 2.1.0, Markdown summary, and strict exit codes", () => {
    const findings = [
      {
        id: "ACT-001",
        severity: "CRITICAL" as const,
        title: "Sample critical finding",
        message: "Example issue",
        file: ".github/workflows/ci.yml",
        line: 10,
      },
    ];
    expect(toSarif("demo", "0.1.0", findings).version).toBe("2.1.0");
    const report = {
      tool: "demo",
      version: "0.1.0",
      target: ".",
      timestamp: "2026-12-28T00:00:00Z",
      findings,
      passed: false,
    };
    expect(computeExitCode(report)).toBe(1);
    expect(formatReport(report, "text")).toContain("[CRITICAL] ACT-001");
    expect(renderMarkdownSummary("Demo Report", findings)).toContain("| CRITICAL | `ACT-001` |");
  });

  it("posts PR comments to a mock GitHub API server", async () => {
    let seenAuth = "";
    let seenBody = "";
    const server = http.createServer((req, res) => {
      seenAuth = String(req.headers.authorization ?? "");
      let raw = "";
      req.on("data", (c) => { raw += c; });
      req.on("end", () => {
        seenBody = raw;
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify({ id: 1 }));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const addr = server.address() as AddressInfo;
      const out = await postPrComment({
        apiBaseUrl: `http://127.0.0.1:${addr.port}`,
        repository: "owner/repo",
        pullNumber: 7,
        token: "ghs_test_token",
        body: "Hello PR",
      });
      expect(out.ok).toBe(true);
      expect(out.status).toBe(201);
      expect(seenAuth).toBe("Bearer ghs_test_token");
      expect(seenBody).toContain("Hello PR");
    } finally {
      server.close();
    }
  });
});
