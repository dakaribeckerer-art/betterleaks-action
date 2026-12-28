import { appendFile } from "node:fs/promises";
import type { Finding } from "./types.js";

function escapeCell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}

export function renderMarkdownSummary(
  title: string,
  findings: readonly Finding[],
): string {
  if (findings.length === 0) {
    return `## ${title}\n\nNo blocking findings detected.\n`;
  }
  const rows = findings.map((f) => {
    const loc = f.file ? `\`${f.file}${f.line ? `:${f.line}` : ""}\`` : "-";
    return `| ${f.severity} | \`${escapeCell(f.id)}\` | ${loc} | ${escapeCell(f.message)} |`;
  });
  return [
    `## ${title}`,
    "",
    "| Severity | Rule | Location | Detail |",
    "| --- | --- | --- | --- |",
    ...rows,
    "",
  ].join("\n");
}

export async function writeJobSummary(summaryPath: string | undefined, markdown: string): Promise<boolean> {
  if (!summaryPath) return false;
  await appendFile(summaryPath, markdown.endsWith("\n") ? markdown : `${markdown}\n`, "utf8");
  return true;
}

export interface PrCommentConfig {
  readonly apiBaseUrl?: string;
  readonly repository: string;
  readonly pullNumber: number;
  readonly token: string;
  readonly body: string;
  readonly timeoutMs?: number;
}

export async function postPrComment(cfg: PrCommentConfig): Promise<{ ok: boolean; status: number }> {
  const base = (cfg.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const url = `${base}/repos/${cfg.repository}/issues/${cfg.pullNumber}/comments`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs ?? 8000);
  try {
    const resp = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "betterleaks-action/0.1.0",
      },
      body: JSON.stringify({ body: cfg.body }),
      signal: controller.signal,
    });
    return { ok: resp.ok, status: resp.status };
  } finally {
    clearTimeout(timer);
  }
}
