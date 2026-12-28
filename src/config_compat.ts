import { execFile } from "node:child_process";
import { statSync } from "node:fs";
import { resolve } from "node:path";
import { promisify } from "node:util";

const runFile = promisify(execFile);

export interface ScanConfig {
  configPath?: string;
  ignorePath?: string;
}

export function discoverScanConfig(repoDir: string, explicitConfig?: string): ScanConfig {
  let configPath: string | undefined;
  if (explicitConfig !== undefined) {
    configPath = resolve(repoDir, explicitConfig);
    if (!isFile(configPath)) throw new Error(`Scan config is missing or is not a file: ${configPath}`);
  } else {
    configPath = [".betterleaks.toml", ".gitleaks.toml"]
      .map((filename) => resolve(repoDir, filename))
      .find(isFile);
  }

  const ignorePath = resolve(repoDir, ".gitleaksignore");
  return { configPath, ignorePath: isFile(ignorePath) ? ignorePath : undefined };
}

export async function checkShallowClone(repoDir: string): Promise<{ isShallow: boolean; warning?: string }> {
  const { stdout } = await runFile("git", ["-C", repoDir, "rev-parse", "--is-shallow-repository"], { timeout: 5_000 });
  const result = stdout.trim();
  if (result === "false") return { isShallow: false };
  if (result !== "true") throw new Error(`Unexpected shallow repository status from Git: ${result}`);

  return {
    isShallow: true,
    warning: "The repository is shallow, so Betterleaks can only scan the available history. Set fetch-depth: 0 in actions/checkout to scan the full history.",
  };
}

function isFile(filePath: string): boolean {
  return statSync(filePath, { throwIfNoEntry: false })?.isFile() ?? false;
}
