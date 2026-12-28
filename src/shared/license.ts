import crypto from "node:crypto";

export interface LicensePayload {
  readonly email: string;
  readonly tier: "pro" | "team";
  readonly issued_at: string;
}

export interface LicenseCheckResult {
  readonly valid: boolean;
  readonly payload?: LicensePayload;
  readonly error?: string;
}

export function verifyOfflineLicense(
  licenseKey: string,
  publicKeyPem: string,
): LicenseCheckResult {
  const trimmed = licenseKey.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, error: "Malformed license key format" };
  }
  const [payloadB64, sigB64] = parts;
  try {
    const payloadBuf = Buffer.from(payloadB64, "base64url");
    const sigBuf = Buffer.from(sigB64, "base64url");
    const pubKey = crypto.createPublicKey(publicKeyPem);
    const ok = crypto.verify(null, payloadBuf, pubKey, sigBuf);
    if (!ok) {
      return { valid: false, error: "Invalid Ed25519 signature" };
    }
    const parsed = JSON.parse(payloadBuf.toString("utf8")) as Record<string, unknown>;
    if (
      typeof parsed.email !== "string" ||
      (parsed.tier !== "pro" && parsed.tier !== "team") ||
      typeof parsed.issued_at !== "string"
    ) {
      return { valid: false, error: "Invalid license payload fields" };
    }
    return {
      valid: true,
      payload: {
        email: parsed.email,
        tier: parsed.tier,
        issued_at: parsed.issued_at,
      },
    };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "License verification failed",
    };
  }
}
