import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { createServer, type RequestListener } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  BinaryError,
  PINNED_BETTERLEAKS_VERSION,
  ensureBetterleaksBinary,
  parseChecksumsFile,
  resolvePlatformAsset,
} from "../src/binary.js";
import { checkShallowClone, discoverScanConfig } from "../src/config_compat.js";

const fakeExecutable = "#!/bin/sh\nprintf 'betterleaks fixture\\n'\n";

async function createArchive(directory: string): Promise<Buffer> {
  await writeFile(join(directory, "betterleaks"), fakeExecutable, { mode: 0o755 });
  const archive = join(directory, "fixture.tar.gz");
  execFileSync("tar", ["-czf", archive, "-C", directory, "betterleaks"]);
  return readFile(archive);
}

async function withReleaseServer(handleRequest: RequestListener, testRelease: (url: string) => Promise<void>): Promise<void> {
  const server = createServer(handleRequest);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  try {
    const { port } = server.address() as AddressInfo;
    await testRelease(`http://127.0.0.1:${port}/release/`);
  } finally {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  }
}

function releaseHandler(asset: string, archive: Buffer, checksums: string, requests: string[] = []): RequestListener {
  return (req, res) => {
    requests.push(req.url ?? "");
    if (req.url === "/release/checksums.txt") {
      res.end(checksums);
    } else if (req.url === `/release/${asset}`) {
      res.end(archive);
    } else {
      res.writeHead(404).end();
    }
  };
}

let temporaryDir: string;

beforeEach(async () => {
  temporaryDir = await mkdtemp(join(tmpdir(), "betterleaks-action-"));
});

afterEach(async () => {
  await rm(temporaryDir, { recursive: true, force: true });
});

describe("Betterleaks binaries", () => {
  it("maps the pinned Linux and macOS release archives", () => {
    expect(PINNED_BETTERLEAKS_VERSION).toBe("1.9.0");
    expect(resolvePlatformAsset("linux", "x64")).toBe("betterleaks_1.9.0_linux_x64.tar.gz");
    expect(resolvePlatformAsset("linux", "arm64")).toBe("betterleaks_1.9.0_linux_arm64.tar.gz");
    expect(resolvePlatformAsset("darwin", "x64")).toBe("betterleaks_1.9.0_darwin_x64.tar.gz");
    expect(resolvePlatformAsset("darwin", "arm64")).toBe("betterleaks_1.9.0_darwin_arm64.tar.gz");
    expect(() => resolvePlatformAsset("win32", "x64")).toThrow(BinaryError);
    expect(() => resolvePlatformAsset("linux", "ia32")).toThrow(BinaryError);
  });

  it("parses text and binary checksum entries and rejects conflicting digests", () => {
    const digest = "ab".repeat(32);
    expect(parseChecksumsFile(`${digest.toUpperCase()}  archive.tar.gz\r\n${digest} *other.tar.gz\r\n`))
      .toEqual(new Map([["archive.tar.gz", digest], ["other.tar.gz", digest]]));
    expect(() => parseChecksumsFile(`${digest}  archive.tar.gz\n${"00".repeat(32)}  archive.tar.gz`))
      .toThrow(BinaryError);
  });

  it("verifies, extracts, and caches the executable", async () => {
    const asset = resolvePlatformAsset(process.platform, process.arch);
    const archive = await createArchive(temporaryDir);
    const digest = createHash("sha256").update(archive).digest("hex");
    const cacheDir = join(temporaryDir, "cache");
    const requests: string[] = [];

    await withReleaseServer(releaseHandler(asset, archive, `${digest}  ${asset}\n`, requests), async (releaseBaseUrl) => {
      const options = { cacheDir, releaseBaseUrl };
      const binaryPath = await ensureBetterleaksBinary(options);
      expect(binaryPath.startsWith(`${cacheDir}/`)).toBe(true);
      expect(execFileSync(binaryPath, { encoding: "utf8" })).toBe("betterleaks fixture\n");
      expect(await ensureBetterleaksBinary(options)).toBe(binaryPath);
      expect(requests).toEqual(["/release/checksums.txt", `/release/${asset}`]);
    });
  });

  it.each([
    { validTarball: true, description: "valid tarball" },
    { validTarball: false, description: "invalid tarball" },
  ])("fails closed on a tampered checksum for a $description", async ({ validTarball }) => {
    const asset = resolvePlatformAsset(process.platform, process.arch);
    const archive = validTarball ? await createArchive(temporaryDir) : Buffer.from("Invalid tarball");
    const cacheDir = join(temporaryDir, "cache");
    const checksums = `${"00".repeat(32)}  ${asset}\n`;

    await withReleaseServer(releaseHandler(asset, archive, checksums), async (releaseBaseUrl) => {
      const installing = ensureBetterleaksBinary({ cacheDir, releaseBaseUrl });
      await expect(installing).rejects.toThrow(BinaryError);
      await expect(installing).rejects.toThrow(`SHA-256 checksum mismatch for ${asset}`);
    });
    const [platformCache] = await readdir(cacheDir);
    expect(await readdir(join(cacheDir, platformCache!))).toEqual([]);
  });

  it("times out while reading a stalled response body", async () => {
    await withReleaseServer((_req, res) => res.write("partial checksums"), async (releaseBaseUrl) => {
      const cacheDir = join(temporaryDir, "cache");
      await expect(ensureBetterleaksBinary({ cacheDir, releaseBaseUrl, timeoutMs: 200 })).rejects.toThrow(BinaryError);
    });
  });

  it("requires an executable override and explicit opt-in to a different version", async () => {
    const binaryPath = join(temporaryDir, "override");
    await expect(ensureBetterleaksBinary({ binaryPath })).rejects.toThrow(BinaryError);
    await writeFile(binaryPath, fakeExecutable, { mode: 0o644 });
    await expect(ensureBetterleaksBinary({ binaryPath })).rejects.toThrow(BinaryError);
    await writeFile(join(temporaryDir, "executable"), fakeExecutable, { mode: 0o755 });
    const options = { binaryPath: join(temporaryDir, "executable"), version: "2.0.0" };
    await expect(ensureBetterleaksBinary({ binaryPath: options.binaryPath })).resolves.toBe(options.binaryPath);
    await expect(ensureBetterleaksBinary(options)).rejects.toThrow(/pinned to 1\.9\.0/);
    await expect(ensureBetterleaksBinary({ ...options, allowUnpinnedVersion: true })).resolves.toBe(options.binaryPath);
  });
});

describe("Gitleaks configuration compatibility", () => {
  it("prefers an explicit config over Betterleaks and Gitleaks configs and discovers the ignore file", async () => {
    const gitleaks = join(temporaryDir, ".gitleaks.toml");
    const betterleaks = join(temporaryDir, ".betterleaks.toml");
    const ignorePath = join(temporaryDir, ".gitleaksignore");
    const explicit = join(temporaryDir, "custom.toml");

    expect(discoverScanConfig(temporaryDir)).toEqual({ configPath: undefined, ignorePath: undefined });
    await writeFile(ignorePath, "");
    expect(discoverScanConfig(temporaryDir)).toEqual({ configPath: undefined, ignorePath });
    await writeFile(gitleaks, "");
    expect(discoverScanConfig(temporaryDir)).toEqual({ configPath: gitleaks, ignorePath });
    await writeFile(betterleaks, "");
    expect(discoverScanConfig(temporaryDir)).toEqual({ configPath: betterleaks, ignorePath });
    await writeFile(explicit, "");
    expect(discoverScanConfig(temporaryDir, "custom.toml")).toEqual({ configPath: explicit, ignorePath });
    expect(discoverScanConfig(temporaryDir, explicit)).toEqual({ configPath: explicit, ignorePath });
    expect(() => discoverScanConfig(temporaryDir, "missing.toml")).toThrow(/Scan config is missing/);
  });

  it("detects a shallow clone and recommends fetching the full history", async () => {
    const origin = join(temporaryDir, "origin");
    const shallow = join(temporaryDir, "shallow");
    const full = join(temporaryDir, "full");
    await mkdir(origin);
    execFileSync("git", ["-C", origin, "init", "--quiet"]);
    const gitCommit = ["-C", origin, "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "commit", "--quiet", "--allow-empty", "-m"];
    execFileSync("git", [...gitCommit, "First commit"]);
    execFileSync("git", [...gitCommit, "Second commit"]);
    const originUrl = pathToFileURL(origin).href;
    execFileSync("git", ["clone", "--quiet", "--depth", "1", originUrl, shallow]);
    execFileSync("git", ["clone", "--quiet", originUrl, full]);

    await expect(checkShallowClone(shallow)).resolves.toEqual({
      isShallow: true,
      warning: expect.stringContaining("fetch-depth: 0"),
    });
    await expect(checkShallowClone(full)).resolves.toEqual({ isShallow: false });
  });
});
