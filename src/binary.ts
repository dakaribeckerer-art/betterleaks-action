import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { constants, createReadStream, createWriteStream } from "node:fs";
import { access, chmod, mkdir, mkdtemp, rename, rm, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, join, resolve } from "node:path";
import { pipeline } from "node:stream/promises";
import { promisify } from "node:util";

export const PINNED_BETTERLEAKS_VERSION = "1.9.0";

const DEFAULT_RELEASE_BASE_URL = "https://github.com/betterleaks/betterleaks/releases/download";
const DEFAULT_TIMEOUT_MS = 60_000;
const TAR_OPTIONS = { encoding: "buffer", timeout: 30_000, maxBuffer: 128 * 1024 * 1024 } as const;
const runFile = promisify(execFile);

export class BinaryError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "BinaryError";
  }
}

export interface BetterleaksBinaryOptions {
  binaryPath?: string;
  cacheDir?: string;
  version?: string;
  allowUnpinnedVersion?: boolean;
  /** URL of the release directory containing the archive and checksums. */
  releaseBaseUrl?: string;
  /** Deadline for downloading both the checksums and the archive. */
  timeoutMs?: number;
}

export function resolvePlatformAsset(platform: NodeJS.Platform, arch: string): string {
  return releaseAsset(platform, arch, PINNED_BETTERLEAKS_VERSION);
}

function releaseAsset(platform: NodeJS.Platform, arch: string, version: string): string {
  if ((platform !== "linux" && platform !== "darwin") || (arch !== "x64" && arch !== "arm64")) {
    throw new BinaryError(`No Betterleaks release archive for ${platform}/${arch}`);
  }
  return `betterleaks_${version}_${platform}_${arch}.tar.gz`;
}

export function parseChecksumsFile(content: string): Map<string, string> {
  const checksums = new Map<string, string>();
  for (const line of content.split(/\r?\n/)) {
    const match = /^([a-f0-9]{64})[ \t]+\*?(.+)$/i.exec(line.trim());
    if (!match) continue;

    const digest = match[1]!.toLowerCase();
    const filename = match[2]!;
    const previous = checksums.get(filename);
    if (previous !== undefined && previous !== digest) {
      throw new BinaryError(`Conflicting SHA-256 checksums for ${filename}`);
    }
    checksums.set(filename, digest);
  }
  return checksums;
}

export async function verifySha256(filePath: string, expectedHex: string): Promise<void> {
  if (expectedHex.length !== 64 || !/^[a-f0-9]+$/i.test(expectedHex)) {
    throw new BinaryError(`Invalid SHA-256 checksum for ${basename(filePath)}`);
  }

  const hash = createHash("sha256");
  try {
    for await (const chunk of createReadStream(filePath)) hash.update(chunk);
  } catch (cause) {
    throw new BinaryError(`Could not read ${filePath} for SHA-256 verification`, { cause });
  }
  if (hash.digest("hex") !== expectedHex.toLowerCase()) {
    throw new BinaryError(`SHA-256 checksum mismatch for ${basename(filePath)}`);
  }
}

export async function ensureBetterleaksBinary(options: BetterleaksBinaryOptions = {}): Promise<string> {
  const version = options.version ?? PINNED_BETTERLEAKS_VERSION;
  if (version !== PINNED_BETTERLEAKS_VERSION && options.allowUnpinnedVersion !== true) {
    throw new BinaryError(`Betterleaks is pinned to ${PINNED_BETTERLEAKS_VERSION}. Set allowUnpinnedVersion to use ${version}.`);
  }
  if (!/^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(version) || /\s/.test(version)) {
    throw new BinaryError(`Invalid Betterleaks version: ${version}`);
  }

  if (options.binaryPath !== undefined) {
    const binaryPath = resolve(options.binaryPath);
    if (!(await isExecutableFile(binaryPath))) {
      throw new BinaryError(`Betterleaks override is missing or is not an executable file: ${binaryPath}`);
    }
    return binaryPath;
  }

  const asset = releaseAsset(process.platform, process.arch, version);
  const cacheDir = resolve(options.cacheDir ?? join(homedir(), ".cache", "betterleaks-action"), basename(asset, ".tar.gz"));
  const binaryPath = join(cacheDir, "betterleaks");
  if (await isExecutableFile(binaryPath)) return binaryPath;

  const releaseUrl = (options.releaseBaseUrl ?? `${DEFAULT_RELEASE_BASE_URL}/v${version}`).replace(/\/+$/, "");
  try {
    await mkdir(cacheDir, { recursive: true });
    const stagingDir = await mkdtemp(join(cacheDir, ".download-"));
    try {
      const signal = AbortSignal.timeout(options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
      const checksums = parseChecksumsFile(await (await fetchAsset(`${releaseUrl}/checksums.txt`, signal)).text());
      const expected = checksums.get(asset);
      if (expected === undefined) throw new BinaryError(`Missing SHA-256 checksum for ${asset}`);

      const archive = join(stagingDir, asset);
      const response = await fetchAsset(`${releaseUrl}/${asset}`, signal);
      if (!response.body) throw new BinaryError(`Empty response for ${asset}`);
      await pipeline(response.body, createWriteStream(archive), { signal });
      await verifySha256(archive, expected);

      const stagedBinary = join(stagingDir, "betterleaks");
      await extractBinary(archive, stagedBinary);
      await rename(stagedBinary, binaryPath);
      return binaryPath;
    } finally {
      await rm(stagingDir, { recursive: true, force: true });
    }
  } catch (cause) {
    if (cause instanceof BinaryError) throw cause;
    throw new BinaryError(`Could not install Betterleaks ${version}: ${String(cause)}`, { cause });
  }
}

async function isExecutableFile(filePath: string): Promise<boolean> {
  try {
    if (!(await stat(filePath)).isFile()) return false;
    await access(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function fetchAsset(url: string, signal: AbortSignal): Promise<Response> {
  const response = await fetch(url, { signal });
  if (!response.ok) {
    await response.body?.cancel();
    throw new BinaryError(`Could not download ${url} (HTTP ${response.status})`);
  }
  return response;
}

async function extractBinary(archive: string, destination: string): Promise<void> {
  const { stdout: listing } = await runFile("tar", ["-tzf", archive], TAR_OPTIONS);
  const [entry, duplicate] = listing.toString().split("\n")
    .filter((name) => name === "betterleaks" || name === "./betterleaks");
  if (!entry || duplicate) throw new BinaryError("Expected one betterleaks executable in the release archive");

  const { stdout: binary } = await runFile("tar", ["-xOzf", archive, "--", entry], TAR_OPTIONS);
  if (!binary.length) throw new BinaryError("The betterleaks executable in the release archive is empty");
  await writeFile(destination, binary);
  await chmod(destination, 0o755);
}
