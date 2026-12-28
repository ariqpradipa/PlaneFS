// Enterprise Zero-Trust WebDAV Authentication & Authorization
// Supports 3 credential types over pure Web Standards (Cloudflare Workers Free + Bun Docker):
//   1. HTTP Basic Auth with dedicated `pfs_dav_*` gateway credentials (`gateway_credentials.kind = "webdav"`)
//   2. HTTP Basic Auth with `PFSA*` S3 Access Keys (`s3_access_keys`)
//   3. `Authorization: Bearer pfs_mcp_*` / `pfs_mgmt_*` (or `x-api-key`) Scoped Tokens (+ optional session cookie)
// Enforces:
//   - Plain-HTTP Basic Auth rejection (`426 Upgrade Required`) outside loopback unless `allowInsecureHttp: true`
//   - Live Better Auth user ban checks + `suspendedByBan` immediate `401 Unauthorized`
//   - IPv4 & IPv6 CIDR allowlist enforcement (`403 Forbidden`)
//   - `readOnly` kill-switch + strict bucket/prefix sandboxing + cross-tenant isolation

import { and, eq, isNull } from "drizzle-orm";
import type { PlanefsAuth } from "../auth/create-auth.js";
import {
  isInstanceAdmin,
  isKeyPrefixAllowedByToken,
  listAuthorizedBuckets,
  type ResolvedPrincipal,
  resolveAuthorizedBucket,
  resolveRequestPrincipal,
} from "../auth/rbac.js";
import {
  isS3ActionAllowedByScopes,
  type ResolvedS3Credential,
  resolveS3Credential,
  type S3ActionKind,
} from "../auth/s3-keys.js";
import { base64ToBytes, sha256Hex, timingSafeEqualString } from "../crypto/hash.js";
import { decryptSecretString, normalizeMasterKey } from "../crypto/pfenc.js";
import * as schema from "../db/schema.sqlite.js";

export type WebDavAction = "read" | "write" | "delete" | "list";

export interface WebDavPrincipal {
  authKind: "webdav_credential" | "s3_key" | "scoped_token" | "session";
  /** Stable identifier used for lock ownership & current-user-principal */
  principalId: string;
  userId: string;
  username: string;
  ownerType: "user" | "organization";
  organizationId: string | null;
  readOnly: boolean;
  isInstanceAdmin: boolean;
  /** Set when authenticated via a dedicated bucket/prefix-scoped `gateway_credentials` row */
  gatewayCred?: {
    id: string;
    bucket: string;
    /** Normalized prefix: `""` for root `"/"`, or `"sub/dir/"` with trailing slash */
    prefixNormalized: string;
  };
  /** Set when authenticated via an S3 Access Key */
  s3Cred?: ResolvedS3Credential;
  /** Set when authenticated via a Scoped Bearer Token or Better Auth session */
  rbacPrincipal?: ResolvedPrincipal;
}

export type WebDavAuthResult =
  | { ok: true; principal: WebDavPrincipal }
  | { ok: false; status: 401 | 403 | 426; reason: string };

export const WEBDAV_WWW_AUTHENTICATE = 'Basic realm="PlaneFS WebDAV", charset="UTF-8"';

function isUserCurrentlyBanned(u: { banned?: boolean | null; banExpires?: number | Date | null } | null | undefined): boolean {
  if (!u || !u.banned) return false;
  if (u.banExpires) {
    const expMs = u.banExpires instanceof Date ? u.banExpires.getTime() : Number(u.banExpires);
    if (!Number.isNaN(expMs) && expMs < Date.now()) return false;
  }
  return true;
}

function isLoopbackHost(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return clean === "localhost" || clean === "127.0.0.1" || clean === "::1" || clean.startsWith("127.");
}

export function isRequestSecureOrLoopback(req: Request): boolean {
  try {
    const url = new URL(req.url);
    const forwardedProto = req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
    if (url.protocol === "https:" || forwardedProto === "https") return true;
    const hostHeader = req.headers.get("host");
    const hostName = hostHeader ? hostHeader.replace(/:\d+$/, "") : url.hostname;
    return isLoopbackHost(hostName) && isLoopbackHost(url.hostname);
  } catch {
    return false;
  }
}

export function normalizeGatewayPrefix(rawPrefix: string): string {
  const trimmed = rawPrefix.trim().replace(/^\/+/, "").replace(/\/+$/, "");
  return trimmed ? `${trimmed}/` : "";
}

// ============================================================================
// Pure-TS IPv4 & IPv6 CIDR Matcher (zero Node deps — CF Workers & Bun safe)
// ============================================================================

function parseIpv4ToUint32(raw: string): number | null {
  const parts = raw.trim().split(".");
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc >>> 0;
}

function parseIpv6ToBigInt(raw: string): bigint | null {
  let s = raw.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);
  if (!s.includes(":")) return null;
  if (s.includes(":::")) return null;

  // Handle IPv4-mapped IPv6 tail (e.g. ::ffff:192.0.2.1)
  const lastColon = s.lastIndexOf(":");
  const tail = s.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4ToUint32(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    s = `${s.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (halves.length === 1 && left.length !== 8) return null;
  if (missing < 0) return null;

  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;

  let acc = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    acc = (acc << 16n) | BigInt(parseInt(g, 16));
  }
  return acc;
}

function extractClientIp(req: Request): string | null {
  const cfIp = req.headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;
  const realIp = req.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp;
  const xff = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  if (xff) return xff;
  return null;
}

export function ipMatchesCidr(clientIp: string, cidr: string): boolean {
  const slash = cidr.indexOf("/");
  if (slash <= 0) return false;
  const netIp = cidr.slice(0, slash).trim();
  const bits = Number(cidr.slice(slash + 1).trim());
  if (!Number.isInteger(bits) || bits < 0) return false;

  // Unwrap IPv4-mapped IPv6 client address (`::ffff:10.0.0.1` -> `10.0.0.1`)
  const normalizedClient = clientIp.trim().replace(/^::ffff:/i, "");
  const clientV4 = parseIpv4ToUint32(normalizedClient);
  const netV4 = parseIpv4ToUint32(netIp);
  if (clientV4 !== null && netV4 !== null) {
    if (bits > 32) return false;
    if (bits === 0) return true;
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    return ((clientV4 & mask) >>> 0) === ((netV4 & mask) >>> 0);
  }

  const clientV6 = parseIpv6ToBigInt(clientIp);
  const netV6 = parseIpv6ToBigInt(netIp);
  if (clientV6 !== null && netV6 !== null) {
    if (bits > 128) return false;
    if (bits === 0) return true;
    const shift = BigInt(128 - bits);
    return (clientV6 >> shift) === (netV6 >> shift);
  }

  return false;
}

export function ipMatchesAnyCidr(clientIp: string | null, allowedCidrs: string[]): boolean {
  if (allowedCidrs.length === 0) return true;
  if (!clientIp) return false;
  return allowedCidrs.some((cidr) => ipMatchesCidr(clientIp, cidr));
}

function parseBasicAuthHeader(authHeader: string): { username: string; password: string } | null {
  if (!/^Basic\s+/i.test(authHeader)) return null;
  const b64 = authHeader.replace(/^Basic\s+/i, "").trim();
  if (!b64) return null;
  try {
    const bytes = base64ToBytes(b64);
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const colon = decoded.indexOf(":");
    if (colon < 0) return null;
    return {
      username: decoded.slice(0, colon),
      password: decoded.slice(colon + 1),
    };
  } catch {
    return null;
  }
}

export async function authenticateWebDavRequest(params: {
  req: Request;
  db: any;
  auth: PlanefsAuth;
  masterEncryptionKey: string;
  allowInsecureHttp?: boolean;
}): Promise<WebDavAuthResult> {
  const { req, db, auth, masterEncryptionKey, allowInsecureHttp = false } = params;
  const authHeader = req.headers.get("authorization")?.trim() ?? "";

  // 1. HTTP Basic Auth (pfs_dav_* gateway credentials OR PFSA* S3 keys)
  if (/^Basic\s+/i.test(authHeader)) {
    if (!allowInsecureHttp && !isRequestSecureOrLoopback(req)) {
      return {
        ok: false,
        status: 426,
        reason: "HTTP Basic authentication requires HTTPS (TLS). Upgrade to https://.",
      };
    }

    const creds = parseBasicAuthHeader(authHeader);
    if (!creds || !creds.username) {
      return { ok: false, status: 401, reason: "Malformed Basic Authorization header" };
    }

    // 1a. S3 Access Key (`PFSA...`)
    if (creds.username.startsWith("PFSA")) {
      const s3Cred = await resolveS3Credential({
        db,
        masterEncryptionKey,
        accessKeyId: creds.username,
      });
      if (!s3Cred) {
        return { ok: false, status: 401, reason: "Invalid or revoked S3 access key" };
      }

      // Live Better Auth ban check (covers both personal and org-scoped keys)
      const [ownerRow] = await db
        .select({ banned: schema.user.banned, banExpires: schema.user.banExpires })
        .from(schema.user)
        .where(eq(schema.user.id, s3Cred.userId))
        .limit(1);
      if (isUserCurrentlyBanned(ownerRow)) {
        return { ok: false, status: 401, reason: "Account is suspended" };
      }

      if (!timingSafeEqualString(s3Cred.secretAccessKey, creds.password)) {
        return { ok: false, status: 401, reason: "Invalid credentials" };
      }

      const canMutate = s3Cred.scopes.some(
        (s) => s.actions.includes("write") || s.actions.includes("delete") || s.actions.includes("admin"),
      );

      return {
        ok: true,
        principal: {
          authKind: "s3_key",
          principalId: `s3:${s3Cred.accessKeyId}`,
          userId: s3Cred.userId,
          username: s3Cred.accessKeyId,
          ownerType: s3Cred.ownerType,
          organizationId: s3Cred.organizationId,
          readOnly: !canMutate,
          isInstanceAdmin: s3Cred.userRole === "admin" && s3Cred.ownerType === "user",
          s3Cred,
        },
      };
    }

    // 1b. Dedicated WebDAV Gateway Credential (`gateway_credentials.kind = "webdav"`)
    const usernameLower = creds.username.toLowerCase();
    const rows = await db
      .select({
        cred: schema.gatewayCredentials,
        ownerUser: schema.user,
      })
      .from(schema.gatewayCredentials)
      .innerJoin(schema.user, eq(schema.gatewayCredentials.userId, schema.user.id))
      .where(
        and(
          eq(schema.gatewayCredentials.username, usernameLower),
          eq(schema.gatewayCredentials.kind, "webdav"),
          isNull(schema.gatewayCredentials.revokedAt),
        ),
      )
      .limit(1);

    if (rows.length === 0) {
      return { ok: false, status: 401, reason: "Invalid WebDAV credentials" };
    }

    const { cred, ownerUser } = rows[0]!;
    const now = Date.now();
    if (!cred.enabled || cred.suspendedByBan || (cred.expiresAt && Number(cred.expiresAt) <= now)) {
      return { ok: false, status: 401, reason: "WebDAV credential is disabled or expired" };
    }
    if (isUserCurrentlyBanned(ownerUser)) {
      return { ok: false, status: 401, reason: "Account is suspended" };
    }
    if (!cred.encSecretMaterial) {
      return { ok: false, status: 401, reason: "WebDAV credential has no verifier configured" };
    }

    // Verify password against pfk2-wrapped salted SHA-256 verifier
    const masterKey = await normalizeMasterKey(masterEncryptionKey);
    let decryptedMaterial: string;
    try {
      decryptedMaterial = await decryptSecretString(masterKey, cred.encSecretMaterial);
    } catch {
      return { ok: false, status: 401, reason: "Credential verification failed" };
    }

    let passwordValid = false;
    if (decryptedMaterial.startsWith("sha256:v1:")) {
      const parts = decryptedMaterial.split(":");
      if (parts.length === 4) {
        const saltHex = parts[2]!;
        const expectedHex = parts[3]!;
        const computedHex = await sha256Hex(`${saltHex}:${cred.id}:${cred.username}:${creds.password}`);
        passwordValid = timingSafeEqualString(computedHex, expectedHex);
      }
    } else {
      passwordValid = timingSafeEqualString(decryptedMaterial, creds.password);
    }

    if (!passwordValid) {
      return { ok: false, status: 401, reason: "Invalid WebDAV credentials" };
    }

    // Enforce CIDR allowlist AFTER authentication succeeds (prevents unauthenticated IP enumeration)
    let allowedCidrs: string[] = [];
    try {
      const parsed = JSON.parse(cred.allowedCidrsJson || "[]");
      if (Array.isArray(parsed)) allowedCidrs = parsed.map(String);
    } catch {
      allowedCidrs = [];
    }
    if (allowedCidrs.length > 0) {
      const clientIp = extractClientIp(req);
      if (!ipMatchesAnyCidr(clientIp, allowedCidrs)) {
        return { ok: false, status: 403, reason: "Client IP address is not in the credential CIDR allowlist" };
      }
    }

    return {
      ok: true,
      principal: {
        authKind: "webdav_credential",
        principalId: `dav:${cred.id}`,
        userId: cred.userId,
        username: cred.username,
        ownerType: cred.ownerType === "organization" ? "organization" : "user",
        organizationId: cred.organizationId ?? null,
        readOnly: Boolean(cred.readOnly),
        isInstanceAdmin: false, // Gateway credentials are strictly sandboxed to their configured bucket & prefix!
        gatewayCred: {
          id: cred.id,
          bucket: cred.bucket,
          prefixNormalized: normalizeGatewayPrefix(cred.prefix),
        },
      },
    };
  }

  // 2. Scoped Bearer Token (`pfs_mcp_*`, `pfs_mgmt_*`), `x-api-key`, or Better Auth Session Cookie
  if (authHeader || req.headers.get("x-api-key") || req.headers.get("cookie")) {
    const rbacPrincipal = await resolveRequestPrincipal({
      req,
      db,
      auth,
      disableCookieCache: true,
    });
    if (!rbacPrincipal) {
      return { ok: false, status: 401, reason: "Invalid or revoked bearer token or session" };
    }

    const canMutate =
      !rbacPrincipal.readOnly &&
      (rbacPrincipal.permissions.has("objects:write") || rbacPrincipal.permissions.has("objects:delete"));

    return {
      ok: true,
      principal: {
        authKind: rbacPrincipal.authMethod === "session" ? "session" : "scoped_token",
        principalId: rbacPrincipal.tokenId ? `tok:${rbacPrincipal.tokenId}` : `usr:${rbacPrincipal.userId}`,
        userId: rbacPrincipal.userId,
        username: rbacPrincipal.email,
        ownerType: rbacPrincipal.activeOrganizationId ? "organization" : "user",
        organizationId: rbacPrincipal.activeOrganizationId,
        readOnly: !canMutate,
        isInstanceAdmin: isInstanceAdmin(rbacPrincipal),
        rbacPrincipal,
      },
    };
  }

  return { ok: false, status: 401, reason: "Authentication required" };
}

/**
 * Checks whether an object key (or directory path with optional trailing `/`) is within
 * a WebDAV principal's prefix sandbox.
 */
export function isKeyAllowedForWebDavPrincipal(
  principal: WebDavPrincipal,
  key: string,
  action: WebDavAction,
): boolean {
  const cleanKey = key.replace(/^\/+/, "");

  if (principal.gatewayCred) {
    const pref = principal.gatewayCred.prefixNormalized;
    if (!pref) return true; // "/" bucket root
    const prefNoSlash = pref.slice(0, -1);
    if (cleanKey === pref || cleanKey === prefNoSlash || cleanKey.startsWith(pref)) {
      return true;
    }
    // Allow listing/PROPFIND traversal on strict ancestor directories leading INTO the sandbox prefix
    if (action === "list") {
      const dirClean = cleanKey.endsWith("/") ? cleanKey : cleanKey ? `${cleanKey}/` : "";
      if (dirClean === "" || pref.startsWith(dirClean)) {
        return true;
      }
    }
    return false;
  }

  if (principal.s3Cred) {
    // Checked per-bucket in authorizeWebDavTarget
    return true;
  }

  if (principal.rbacPrincipal) {
    if (action === "list" && cleanKey === "") return true;
    return isKeyPrefixAllowedByToken(principal.rbacPrincipal, cleanKey);
  }

  return false;
}

/**
 * Resolves and strictly authorizes access to a target bucket (and optional object/folder key).
 */
export async function authorizeWebDavTarget(params: {
  db: any;
  principal: WebDavPrincipal;
  bucketName: string;
  key?: string;
  action: WebDavAction;
}): Promise<
  | { ok: true; bucket: typeof schema.buckets.$inferSelect }
  | { ok: false; status: 403 | 404; reason: string }
> {
  const { db, principal, bucketName, key, action } = params;

  if ((action === "write" || action === "delete") && principal.readOnly) {
    return { ok: false, status: 403, reason: "Credential is strictly read-only" };
  }

  // 1. Dedicated WebDAV Gateway Credential
  if (principal.gatewayCred) {
    if (principal.gatewayCred.bucket !== bucketName) {
      return { ok: false, status: 403, reason: `WebDAV credential is restricted to bucket '${principal.gatewayCred.bucket}'` };
    }
    if (key !== undefined && !isKeyAllowedForWebDavPrincipal(principal, key, action)) {
      return { ok: false, status: 403, reason: "Path is outside this WebDAV credential's prefix sandbox" };
    }

    const [bucket] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, bucketName)).limit(1);
    if (!bucket) return { ok: false, status: 404, reason: "Bucket not found" };

    // Verify bucket still belongs to the same tenant as the credential
    if (principal.ownerType === "organization") {
      if (bucket.ownerType !== "organization" || bucket.ownerOrgId !== principal.organizationId) {
        return { ok: false, status: 403, reason: "Cross-tenant bucket access denied" };
      }
    } else if (bucket.ownerType !== "user" || bucket.ownerUserId !== principal.userId) {
      return { ok: false, status: 403, reason: "Cross-tenant bucket access denied" };
    }

    return { ok: true, bucket };
  }

  // 2. S3 Access Key
  if (principal.s3Cred) {
    const s3Cred = principal.s3Cred;
    const [bucket] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, bucketName)).limit(1);
    if (!bucket) return { ok: false, status: 404, reason: "Bucket not found" };

    const tenantOk =
      (s3Cred.userRole === "admin" && s3Cred.ownerType === "user") ||
      (s3Cred.ownerType === "organization"
        ? bucket.ownerType === "organization" && bucket.ownerOrgId === s3Cred.organizationId
        : bucket.ownerType === "user" && bucket.ownerUserId === s3Cred.userId);
    if (!tenantOk) {
      return { ok: false, status: 403, reason: "S3 key does not belong to this bucket's tenant" };
    }

    const s3Action: S3ActionKind = action;
    if (!isS3ActionAllowedByScopes(s3Cred.scopes, bucket.name, key ?? "", s3Action)) {
      return { ok: false, status: 403, reason: `S3 key scopes do not permit '${s3Action}' on this resource` };
    }

    return { ok: true, bucket };
  }

  // 3. Scoped Bearer Token / Better Auth Session
  if (principal.rbacPrincipal) {
    const requiredPermission =
      action === "write"
        ? "objects:write"
        : action === "delete"
          ? "objects:delete"
          : key
            ? "objects:read"
            : "buckets:read";

    return await resolveAuthorizedBucket({
      db,
      principal: principal.rbacPrincipal,
      bucketName,
      requiredPermission,
      ...(key !== undefined && key !== "" ? { objectKey: key } : {}),
    });
  }

  return { ok: false, status: 403, reason: "Unauthorized" };
}

/**
 * Lists all buckets visible to a WebDAV principal at the DAV root (`/_planefs/dav/`).
 */
export async function listWebDavAuthorizedBuckets(
  db: any,
  principal: WebDavPrincipal,
): Promise<Array<typeof schema.buckets.$inferSelect>> {
  if (principal.gatewayCred) {
    const [bucket] = await db
      .select()
      .from(schema.buckets)
      .where(eq(schema.buckets.name, principal.gatewayCred.bucket))
      .limit(1);
    if (!bucket) return [];
    const tenantOk =
      principal.ownerType === "organization"
        ? bucket.ownerType === "organization" && bucket.ownerOrgId === principal.organizationId
        : bucket.ownerType === "user" && bucket.ownerUserId === principal.userId;
    return tenantOk ? [bucket] : [];
  }

  if (principal.s3Cred) {
    const s3Cred = principal.s3Cred;
    let rows: Array<typeof schema.buckets.$inferSelect>;
    if (s3Cred.userRole === "admin" && s3Cred.ownerType === "user") {
      rows = await db.select().from(schema.buckets);
    } else if (s3Cred.ownerType === "organization" && s3Cred.organizationId) {
      rows = await db
        .select()
        .from(schema.buckets)
        .where(and(eq(schema.buckets.ownerType, "organization"), eq(schema.buckets.ownerOrgId, s3Cred.organizationId)));
    } else {
      rows = await db
        .select()
        .from(schema.buckets)
        .where(and(eq(schema.buckets.ownerType, "user"), eq(schema.buckets.ownerUserId, s3Cred.userId)));
    }
    return rows
      .filter((b) => isS3ActionAllowedByScopes(s3Cred.scopes, b.name, "", "list"))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  if (principal.rbacPrincipal) {
    return await listAuthorizedBuckets(db, principal.rbacPrincipal);
  }

  return [];
}
