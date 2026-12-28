// Optional Cloudflare Access Zero Trust JWT perimeter verifier (Cf-Access-Jwt-Assertion)
import { base64ToBytes } from "../crypto/hash.js";

interface JwkCacheEntry {
  keys: JsonWebKey[];
  fetchedAt: number;
}

const jwksCache = new Map<string, JwkCacheEntry>();

function decodeBase64Url(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  return base64ToBytes(padded);
}

export interface VerifiedCfAccessIdentity {
  email: string;
  sub: string;
  aud: string[];
  iss: string;
}

export async function verifyCloudflareAccessJwt(params: {
  jwtToken: string;
  teamDomain: string;
  expectedAud: string;
}): Promise<VerifiedCfAccessIdentity | null> {
  const parts = params.jwtToken.split(".");
  if (parts.length !== 3) return null;

  try {
    const header = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[0]!))) as {
      kid?: string;
      alg?: string;
    };
    const payload = JSON.parse(new TextDecoder().decode(decodeBase64Url(parts[1]!))) as {
      email?: string;
      sub?: string;
      aud?: string | string[];
      iss?: string;
      exp?: number;
    };

    const nowSec = Math.floor(Date.now() / 1000);
    if (!payload.exp || payload.exp < nowSec) return null;

    const audList = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
    if (!audList.includes(params.expectedAud)) return null;
    if (!payload.email) return null;

    const certsUrl = `https://${params.teamDomain.replace(/^https?:\/\//, "").replace(/\/$/, "")}/cdn-cgi/access/certs`;
    let entry = jwksCache.get(certsUrl);
    if (!entry || Date.now() - entry.fetchedAt > 10 * 60 * 1000) {
      const resp = await fetch(certsUrl);
      if (!resp.ok) return null;
      const body = (await resp.json()) as { keys?: JsonWebKey[] };
      entry = { keys: body.keys ?? [], fetchedAt: Date.now() };
      jwksCache.set(certsUrl, entry);
    }

    const matchingKey = entry.keys.find((k) => (k as any).kid === header.kid) ?? entry.keys[0];
    if (!matchingKey) return null;

    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      matchingKey,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );

    const signedData = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const sigBytes = decodeBase64Url(parts[2]!);
    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      cryptoKey,
      sigBytes.slice().buffer as ArrayBuffer,
      signedData,
    );
    if (!valid) return null;

    return {
      email: payload.email.toLowerCase(),
      sub: payload.sub ?? payload.email,
      aud: audList,
      iss: payload.iss ?? "",
    };
  } catch {
    return null;
  }
}
