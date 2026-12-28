import { readFile } from "node:fs/promises";
import { redactSensitiveText } from "./runner.js";
import { postPrComment, renderMarkdownSummary, writeJobSummary } from "./shared/github_output.js";
import type { ScanReport } from "./shared/types.js";

export interface GitHubReportOptions {
  readonly commentPr?: boolean;
  readonly shallowWarning?: string;
  readonly repository?: string;
  readonly pullNumber?: number;
  readonly apiBaseUrl?: string;
  readonly env?: NodeJS.ProcessEnv;
}

export interface GitHubReportResult {
  readonly markdown: string;
  readonly summaryWritten: boolean;
  readonly prComment?: Awaited<ReturnType<typeof postPrComment>>;
}

export async function publishGitHubReports(
  report: ScanReport,
  options: GitHubReportOptions = {},
): Promise<GitHubReportResult> {
  const env = options.env ?? process.env;
  const findings = report.findings.map((finding) => ({
    ...finding,
    id: escapeCodeCell(finding.id),
    file: finding.file === undefined ? undefined : escapeCodeCell(finding.file).replace(/\|/g, "\\|"),
    message: escapeMarkdownText(finding.message),
  }));
  const warning = options.shallowWarning
    ? `> [!WARNING]\n> ${escapeMarkdownText(options.shallowWarning)}\n\n`
    : "";
  const markdown = redactSensitiveText(warning + renderMarkdownSummary("Betterleaks scan", findings));
  const summaryWritten = await writeJobSummary(env.GITHUB_STEP_SUMMARY, markdown).catch(() => {
    throw new Error("Could not write the Betterleaks GitHub Job Summary");
  });

  const token = env.GITHUB_TOKEN;
  const repository = options.repository ?? env.GITHUB_REPOSITORY;
  if (!options.commentPr || !token || !repository || !/^[\w.-]+\/[\w.-]+$/.test(repository)) {
    return { markdown, summaryWritten };
  }

  const pullNumber = options.pullNumber ?? await readPullNumber(env);
  if (pullNumber === undefined || !Number.isSafeInteger(pullNumber) || pullNumber < 1) {
    return { markdown, summaryWritten };
  }

  const prComment = await postPrComment({
    apiBaseUrl: options.apiBaseUrl ?? env.GITHUB_API_URL,
    repository,
    pullNumber,
    token,
    body: markdown,
  }).catch(() => {
    throw new Error("Could not send the Betterleaks pull request comment");
  });
  return { markdown, summaryWritten, prComment };
}

async function readPullNumber(env: NodeJS.ProcessEnv): Promise<number | undefined> {
  if (env.GITHUB_EVENT_PATH) {
    try {
      const event = JSON.parse(await readFile(env.GITHUB_EVENT_PATH, "utf8"));
      const number = event?.pull_request?.number ?? (event?.pull_request && event.number);
      if (typeof number === "number" && Number.isSafeInteger(number) && number > 0) return number;
    } catch {
      // Some GitHub events can identify a pull request through the ref alone.
    }
  }
  const number = /^refs\/pull\/([1-9]\d*)\/(?:merge|head)$/.exec(env.GITHUB_REF ?? "")?.[1];
  return number === undefined ? undefined : Number(number);
}

function escapeCodeCell(text: string): string {
  return redactSensitiveText(text).replace(/\r\n?|\n/g, " ").replace(/\\/g, "%5C").replace(/`/g, "%60");
}

function escapeMarkdownText(text: string): string {
  return redactSensitiveText(text)
    .replace(/\r\n?|\n/g, " ")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\\/g, "&#92;")
    .replace(/[!*_`()~]|\[(?!REDACTED\])/g, "\\$&");
}
