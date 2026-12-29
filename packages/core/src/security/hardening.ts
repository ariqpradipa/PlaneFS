// Enterprise Defense-in-Depth & Tamper-Evident PQC Audit Chain Utilities
// - Fail-closed runtime secret validation (blocks hardcoded/weak keys in production)
// - Outbound SSRF URL guard (blocks IMDS 169.254.169.254, link-local, non-HTTP schemes)
// - SHA-256 hash-chained + NIST FIPS 204 ML-DSA-65 signed immutable audit log trail
// - Strict HTTP security headers & CSRF origin checks

import { asc, desc } from "drizzle-orm";
import { randomHex, sha256Hex } from "../crypto/hash.js";
import { signPqcMlDsa65, verifyPqcMlDsa65 } from "../crypto/pqc.js";
import * as schema from "../db/schema.sqlite.js";

const KNOWN_INSECURE_DEFAULTS = new Set([
  "planefs-dev-secret-please-change-in-production-32-chars",
  "dev-better-auth-secret-change-me-32-chars",
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "changeme",
  "secret",
]);

export function isWeakOrDefaultSecret(val: string | undefined | null): boolean {
  if (!val) return true;
  const trimmed = val.trim();
  if (trimmed.length < 32) return true;
  if (KNOWN_INSECURE_DEFAULTS.has(trimmed)) return true;
  // Reject trivial single-character repetition (e.g., "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
  if (new Set(trimmed).size < 6) return true;
  return false;
}

export function assertStrongRuntimeSecrets(params: {
  authSecret?: string | null;
  masterEncryptionKey?: string | null;
  allowInsecureDev?: boolean;
}): void {
  if (params.allowInsecureDev) return;
  if (isWeakOrDefaultSecret(params.authSecret)) {
    throw new Error(
      "SECURITY FATAL: BETTER_AUTH_SECRET is missing, shorter than 32 characters, or uses a known insecure default. " +
        "Generate a strong 256-bit secret with `openssl rand -hex 32` before starting PlaneFS.",
    );
  }
  if (isWeakOrDefaultSecret(params.masterEncryptionKey)) {
    throw new Error(
      "SECURITY FATAL: MASTER_ENCRYPTION_KEY is missing, shorter than 32 characters, or uses a known insecure default. " +
        "Generate a strong 256-bit key with `openssl rand -hex 32` before starting PlaneFS.",
    );
  }
}

/**
 * Validates outbound Processor Node / Webhook URLs against SSRF attacks:
 * - Only http:// and https:// schemes allowed
 * - Blocks cloud metadata endpoints (169.254.0.0/16, 100.100.100.200, metadata.google.internal, fe80::/10, 0.0.0.0)
 * - Blocks credentials embedded in URLs (user:pass@host)
 */
export function validateOutboundUrlForSsrf(rawUrl: string): { ok: true; normalizedUrl: string } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: "Invalid URL format" };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: `Disallowed URL scheme "${parsed.protocol}" (only https:// or http:// allowed)` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "URLs containing embedded credentials are not permitted" };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return { ok: false, reason: "URL hostname is empty" };

  // Block cloud metadata & link-local SSRF targets
  if (
    host === "0.0.0.0" ||
    host === "::" ||
    host === "metadata.google.internal" ||
    host === "metadata" ||
    host === "instance-data" ||
    host === "100.100.100.200" || // Alibaba Cloud IMDS
    host.startsWith("169.254.") || // AWS / GCP / Azure / DigitalOcean IMDS + link-local IPv4
    host.startsWith("fe80:") || // IPv6 link-local
    host.endsWith(".metadata.google.internal")
  ) {
    return { ok: false, reason: `Blocked SSRF / metadata target hostname "${host}"` };
  }

  // Block decimal / hex obfuscated IPv4 literals (e.g. http://2852039166 or http://0xa9fea9fe)
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) {
    return { ok: false, reason: "Obfuscated numeric IP hostnames are blocked" };
  }

  // Require HTTPS for public internet hosts (allow plain HTTP only on loopback or internal container hostnames without dots)
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1";
  const isDockerInternalHost = !host.includes(".") || host.endsWith(".internal") || host.endsWith(".local");
  const isPrivateRfc1918 =
    host.startsWith("10.") ||
    host.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host);

  if (parsed.protocol === "http:" && !isLoopback && !isDockerInternalHost && !isPrivateRfc1918) {
    return {
      ok: false,
      reason: "Public processor node URLs MUST use https:// (use Cloudflare Tunnel or TLS reverse proxy)",
    };
  }

  return { ok: true, normalizedUrl: parsed.toString().replace(/\/$/, "") };
}

export interface AuditIntegrityEnvelope {
  prevHash: string;
  entryHash: string;
  sigAlg: "ML-DSA-65";
  signature: string;
}

function buildCanonicalAuditString(fields: {
  id: string;
  prevHash: string;
  createdAt: number;
  actorEmail: string;
  action: string;
  target: string;
  status: string;
  payload: Record<string, unknown>;
}): string {
  // Strip _integrity before canonicalizing so verification reproduces the exact input
  const cleanPayload: Record<string, unknown> = {};
  for (const k of Object.keys(fields.payload).sort()) {
    if (k === "_integrity") continue;
    cleanPayload[k] = fields.payload[k];
  }
  return [
    "PLANEFS-AUDIT-V1",
    fields.id,
    fields.prevHash,
    String(fields.createdAt),
    fields.actorEmail,
    fields.action,
    fields.target,
    fields.status,
    JSON.stringify(cleanPayload),
  ].join("|");
}

let auditMonotonicSeq = 0;
let lastAuditTimestampMs = 0;
const auditWriteQueues = new WeakMap<object, Promise<unknown>>();

/**
 * Appends a tamper-evident SHA-256 hash-chained & NIST FIPS 204 ML-DSA-65 post-quantum signed
 * entry into `audit_logs`. Serialized per DB instance with strictly monotonic sortable IDs
 * so concurrent / same-millisecond writes always maintain a valid unbroken hash chain.
 */
export async function appendSignedAuditLog(params: {
  db: any;
  masterKey: Uint8Array;
  actorUserId?: string | null;
  actorEmail?: string | null;
  organizationId?: string | null;
  action: string;
  target: string;
  status?: "ok" | "warn" | "error";
  details?: Record<string, unknown>;
}): Promise<{ id: string; entryHash: string }> {
  const queueKey = (params.db && typeof params.db === "object" ? params.db : auditWriteQueues) as object;
  const prev = auditWriteQueues.get(queueKey) ?? Promise.resolve();

  const run = prev
    .catch(() => {})
    .then(async (): Promise<{ id: string; entryHash: string }> => {
      const now = Date.now();
      const createdAt = now >= lastAuditTimestampMs ? now : lastAuditTimestampMs;
      if (createdAt === lastAuditTimestampMs) {
        auditMonotonicSeq = (auditMonotonicSeq + 1) % 1_000_000;
      } else {
        lastAuditTimestampMs = createdAt;
        auditMonotonicSeq = 0;
      }
      const id = `aud_${String(createdAt).padStart(15, "0")}_${String(auditMonotonicSeq).padStart(6, "0")}_${randomHex(4)}`;
      const actorEmail = params.actorEmail || "system";
      const status = params.status ?? "ok";

      // Fetch the latest audit log entry to chain hashes chronologically
      let prevHash = "GENESIS";
      try {
        const [latest] = await params.db
          .select({ detailsJson: schema.auditLogs.detailsJson })
          .from(schema.auditLogs)
          .orderBy(desc(schema.auditLogs.createdAt), desc(schema.auditLogs.id))
          .limit(1);
        if (latest?.detailsJson) {
          const parsed = JSON.parse(latest.detailsJson) as { _integrity?: AuditIntegrityEnvelope };
          if (parsed?._integrity?.entryHash) {
            prevHash = parsed._integrity.entryHash;
          }
        }
      } catch {
        // start chain from GENESIS if table empty or unreadable
      }

      const payload: Record<string, unknown> = { ...(params.details ?? {}) };
      const canonical = buildCanonicalAuditString({
        id,
        prevHash,
        createdAt,
        actorEmail,
        action: params.action,
        target: params.target,
        status,
        payload,
      });
      const entryHash = await sha256Hex(canonical);
      const signature = await signPqcMlDsa65(params.masterKey, entryHash);

      payload._integrity = {
        prevHash,
        entryHash,
        sigAlg: "ML-DSA-65",
        signature,
      } satisfies AuditIntegrityEnvelope;

      await params.db.insert(schema.auditLogs).values({
        id,
        actorUserId: params.actorUserId ?? null,
        actorEmail,
        organizationId: params.organizationId ?? null,
        action: params.action,
        target: params.target,
        status,
        detailsJson: JSON.stringify(payload),
        createdAt,
      });

      return { id, entryHash };
    });

  auditWriteQueues.set(queueKey, run);
  return await run;
}

export interface AuditChainVerificationResult {
  ok: boolean;
  totalChecked: number;
  signedEntries: number;
  unsignedLegacyEntries: number;
  brokenLinks: number;
  invalidSignatures: number;
  firstBrokenId: string | null;
  signatureAlgorithm: "ML-DSA-65 (NIST FIPS 204)";
}

/**
 * Walks audit log entries chronologically, verifying every SHA-256 hash chain link AND
 * every NIST FIPS 204 ML-DSA-65 post-quantum digital signature!
 */
export async function verifyAuditLogChain(params: {
  db: any;
  masterKey: Uint8Array;
  limit?: number;
}): Promise<AuditChainVerificationResult> {
  const limit = Math.min(500, Math.max(1, params.limit ?? 200));
  const rows = await params.db
    .select()
    .from(schema.auditLogs)
    .orderBy(asc(schema.auditLogs.createdAt), asc(schema.auditLogs.id))
    .limit(limit);

  let signedEntries = 0;
  let unsignedLegacyEntries = 0;
  let brokenLinks = 0;
  let invalidSignatures = 0;
  let firstBrokenId: string | null = null;
  let lastVerifiedHash: string | null = null;

  for (const row of rows) {
    let parsed: Record<string, unknown> = {};
    try {
      parsed = row.detailsJson ? (JSON.parse(row.detailsJson) as Record<string, unknown>) : {};
    } catch {
      brokenLinks++;
      if (!firstBrokenId) firstBrokenId = row.id;
      continue;
    }

    const integrity = parsed._integrity as AuditIntegrityEnvelope | undefined;
    if (!integrity || !integrity.entryHash || !integrity.signature) {
      unsignedLegacyEntries++;
      continue;
    }

    signedEntries++;
    if (lastVerifiedHash !== null && integrity.prevHash !== lastVerifiedHash) {
      brokenLinks++;
      if (!firstBrokenId) firstBrokenId = row.id;
    }

    const expectedCanonical = buildCanonicalAuditString({
      id: row.id,
      prevHash: integrity.prevHash,
      createdAt: Number(row.createdAt),
      actorEmail: row.actorEmail ?? "system",
      action: row.action,
      target: row.target,
      status: row.status,
      payload: parsed,
    });
    const expectedHash = await sha256Hex(expectedCanonical);
    if (expectedHash !== integrity.entryHash) {
      brokenLinks++;
      if (!firstBrokenId) firstBrokenId = row.id;
    }

    const sigOk = await verifyPqcMlDsa65(params.masterKey, integrity.entryHash, integrity.signature);
    if (!sigOk) {
      invalidSignatures++;
      if (!firstBrokenId) firstBrokenId = row.id;
    }

    lastVerifiedHash = integrity.entryHash;
  }

  return {
    ok: brokenLinks === 0 && invalidSignatures === 0,
    totalChecked: rows.length,
    signedEntries,
    unsignedLegacyEntries,
    brokenLinks,
    invalidSignatures,
    firstBrokenId,
    signatureAlgorithm: "ML-DSA-65 (NIST FIPS 204)",
  };
}

function parseForwardedHeaderField(req: Request, field: "proto" | "host"): string | null {
  const raw = req.headers.get("forwarded");
  if (!raw) return null;
  const firstHop = raw.split(",")[0] ?? "";
  const match = new RegExp(`(?:^|;)\\s*${field}=(?:"([^"]+)"|([^;\\s]+))`, "i").exec(firstHop);
  return (match?.[1] ?? match?.[2] ?? null)?.trim() || null;
}

/**
 * Returns true if the client-facing request arrived over HTTPS (direct TLS, X-Forwarded-Proto,
 * RFC 7239 Forwarded, or Cloudflare CF-Visitor). Safe across multi-hop proxies ("https, http").
 */
export function isRequestHttps(req: Request): boolean {
  try {
    const url = new URL(req.url);
    if (url.protocol === "https:") return true;
    const xfp = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
    if (xfp === "https") return true;
    const fwdProto = parseForwardedHeaderField(req, "proto")?.toLowerCase();
    if (fwdProto === "https") return true;
    const cfVisitor = req.headers.get("cf-visitor");
    if (cfVisitor && /"scheme"\s*:\s*"https"/i.test(cfVisitor)) return true;
    return false;
  } catch {
    return false;
  }
}

/**
 * Resolves the real client-facing origin (`https://storage.example.com`) behind reverse proxies
 * (Nginx, Caddy, Cloudflare, Traefik, Envoy) while preserving loopback (`http://127.0.0.1:9000`)
 * for local same-host callers like `planefs-gateway` / `planefs-smb`.
 */
export function resolvePublicRequestOrigin(req: Request, fallbackBaseUrl?: string): string {
  const reqUrl = new URL(req.url);
  const xfp = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  const fwdProto = parseForwardedHeaderField(req, "proto")?.toLowerCase();
  let proto =
    xfp === "https" || xfp === "http"
      ? xfp
      : fwdProto === "https" || fwdProto === "http"
        ? fwdProto
        : isRequestHttps(req)
          ? "https"
          : reqUrl.protocol.replace(":", "");

  const rawHost =
    req.headers.get("x-forwarded-host")?.split(",")[0]?.trim() ||
    parseForwardedHeaderField(req, "host") ||
    req.headers.get("host")?.trim() ||
    reqUrl.host;

  // Reject malformed / injected host values cleanly
  const safeHost = rawHost && !/[\s/@\\]/.test(rawHost) ? rawHost : reqUrl.host;

  // If proxy omitted X-Forwarded-Proto but Host matches an https:// BETTER_AUTH_URL, upgrade to https
  if (proto === "http" && fallbackBaseUrl) {
    try {
      const fb = new URL(fallbackBaseUrl);
      if (fb.protocol === "https:" && fb.host.toLowerCase() === safeHost.toLowerCase()) {
        proto = "https";
      }
    } catch {
      // ignore invalid fallbackBaseUrl
    }
  }

  try {
    return new URL(`${proto}://${safeHost}`).origin;
  } catch {
    return reqUrl.origin;
  }
}

export function applyHttpSecurityHeaders(res: Response, req: Request): void {
  const url = new URL(req.url);
  const path = url.pathname;
  const h = res.headers;

  // Always prevent MIME-type sniffing on ALL endpoints (Console, API, AND S3 objects!)
  if (!h.has("x-content-type-options")) h.set("x-content-type-options", "nosniff");
  if (!h.has("referrer-policy")) h.set("referrer-policy", "no-referrer");

  // Enforce HSTS whenever served over HTTPS
  if (isRequestHttps(req) && !h.has("strict-transport-security")) {
    h.set("strict-transport-security", "max-age=63072000; includeSubDomains; preload");
  }

  if (path.startsWith("/_planefs/stream/")) {
    // Dedicated Media Streaming Gateway: allow cross-origin media players (VLC/MPV/HLS.js/<video>/<img>/PDF iframe)
    // while strictly blocking active script execution (anti-XSS) and MIME sniffing.
    if (!h.has("cross-origin-resource-policy")) h.set("cross-origin-resource-policy", "cross-origin");
    if (!h.has("content-security-policy")) {
      h.set(
        "content-security-policy",
        "default-src 'none'; media-src 'self'; img-src 'self' data:; object-src 'self'; style-src 'unsafe-inline'",
      );
    }
  } else if (path === "/_planefs/dav" || path.startsWith("/_planefs/dav/")) {
    // Native WebDAV Gateway: allow cross-origin OS/media mounts (Finder, Explorer, Infuse, VLC, Kodi, Zotero),
    // sandbox GET/HEAD file downloads against script execution, and preserve ETag/304 (no Cache-Control: no-store!).
    if (!h.has("cross-origin-resource-policy")) h.set("cross-origin-resource-policy", "cross-origin");
    const method = req.method.toUpperCase();
    const ct = (h.get("content-type") ?? "").toLowerCase();
    if (
      (method === "GET" || method === "HEAD") &&
      !ct.includes("application/xml") &&
      !h.has("content-security-policy")
    ) {
      h.set("content-security-policy", "sandbox; default-src 'none'");
    }
  } else if (path.startsWith("/_planefs")) {
    if (!h.has("x-frame-options")) h.set("x-frame-options", "DENY");
    if (!h.has("permissions-policy")) {
      h.set("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
    }
    if (!h.has("cross-origin-opener-policy")) h.set("cross-origin-opener-policy", "same-origin");
    if (!h.has("cross-origin-resource-policy")) h.set("cross-origin-resource-policy", "same-origin");

    if (path.startsWith("/_planefs/api/") || path.startsWith("/_planefs/mcp")) {
      const ct = h.get("content-type") ?? "";
      if (!ct.includes("text/event-stream") && !h.has("cache-control")) {
        h.set("cache-control", "no-store, private");
      }
    } else if ((h.get("content-type") ?? "").includes("text/html")) {
      if (!h.has("content-security-policy")) {
        h.set(
          "content-security-policy",
          "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; media-src 'self' blob: https:; font-src 'self' data:; connect-src 'self' https: wss: http://localhost:* http://127.0.0.1:*; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
        );
      }
    }
  } else {
    // S3 Data Plane: allow cross-origin asset embedding (<img>/<video>/<audio>/<font>/3D/PDF)
    // while strictly blocking script execution on untrusted uploaded files opened directly in a browser
    if (!h.has("cross-origin-resource-policy")) {
      h.set("cross-origin-resource-policy", "cross-origin");
    }
    const ct = (h.get("content-type") ?? "").toLowerCase();
    if (!ct.includes("application/xml") && !h.has("content-security-policy")) {
      h.set(
        "content-security-policy",
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; media-src 'self'; font-src 'self' data:; object-src 'self'",
      );
    }
  }
}

export function isTrustedCsrfOrigin(req: Request, baseURL: string): boolean {
  const method = req.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return true;

  // Stateless token-authenticated callers (CLI Bearer / REST x-api-key) are not vulnerable to cookie CSRF
  if (req.headers.get("authorization") || req.headers.get("x-api-key")) return true;

  const origin = req.headers.get("origin");
  if (!origin) {
    // Allow non-browser / same-origin requests without Origin unless Sec-Fetch-Site says cross-site
    const fetchSite = (req.headers.get("sec-fetch-site") ?? "").toLowerCase();
    return fetchSite !== "cross-site";
  }

  try {
    const reqUrl = new URL(req.url);
    const parsedBase = new URL(baseURL).origin;
    const publicOrigin = resolvePublicRequestOrigin(req, baseURL);
    const allowed = new Set<string>([
      reqUrl.origin,
      parsedBase,
      publicOrigin,
      "http://localhost:5173",
      "http://localhost:9000",
      "http://localhost:8787",
    ]);
    if (parsedBase.includes("127.0.0.1")) allowed.add(parsedBase.replace("127.0.0.1", "localhost"));
    if (parsedBase.includes("localhost")) allowed.add(parsedBase.replace("localhost", "127.0.0.1"));
    const host = req.headers.get("host");
    if (host) {
      const proto = isRequestHttps(req) ? "https" : reqUrl.protocol.replace(":", "");
      allowed.add(`${proto}://${host}`);
    }
    return allowed.has(origin);
  } catch {
    return false;
  }
}
