import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "betterleaks-demo-"));
const repoDir = path.join(tmpDir, "sample-repo");
const stubBin = path.join(tmpDir, "betterleaks");

fs.mkdirSync(repoDir, { recursive: true });
fs.writeFileSync(path.join(repoDir, ".gitleaks.toml"), 'title = "demo config"\n', "utf8");
fs.writeFileSync(path.join(repoDir, "app.ts"), 'export const ok = true;\n', "utf8");

fs.writeFileSync(
  stubBin,
  `#!/usr/bin/env node
import fs from "node:fs";
const idx = process.argv.indexOf("--report-path");
const reportPath = idx >= 0 ? process.argv[idx + 1] : "";
const sarif = {
  version: "2.1.0",
  runs: [{
    tool: { driver: { name: "betterleaks", version: "1.9.0", rules: [{ id: "generic-api-key", shortDescription: { text: "Detected hardcoded API key in git history" } }] } },
    results: [{
      ruleId: "generic-api-key",
      level: "error",
      message: { text: "Hardcoded credential detected in commit history (redacted)" },
      locations: [{ physicalLocation: { artifactLocation: { uri: "src/config.ts" }, region: { startLine: 14 } } }]
    }]
  }]
};
if (reportPath) fs.writeFileSync(reportPath, JSON.stringify(sarif, null, 2));
process.exit(1);
`,
  "utf8",
);
fs.chmodSync(stubBin, 0o755);

try {
  const code = await new Promise((resolve) => {
    const child = spawn(
      "node",
      ["dist/cli.js", "scan", repoDir, "--mode", "dir", "--binary", stubBin, "--format", "text"],
      { stdio: "inherit" },
    );
    child.on("close", (c) => resolve(c ?? 1));
  });
  process.exitCode = code;
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
