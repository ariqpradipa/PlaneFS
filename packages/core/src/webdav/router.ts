// Native Enterprise WebDAV Server (RFC 4918 Class 2 + RFC 4331 + RFC 5397 + RFC 8144)
// Runs natively inside @planefs/core at `/_planefs/dav/*` across ALL 4 PlaneFS deployment modes
// (including Cloudflare Workers Free $0/mo with zero VPS!).
// Full client compatibility: Windows Explorer (MiniRedir), macOS Finder, Linux davfs2/GVfs,
// Infuse, VLC, Kodi, Zotero, Joplin, Obsidian, KeePassXC, rclone, and litmus test suite.

import type { DeploymentProfile } from "@planefs/contracts";
import { and, asc, eq, like } from "drizzle-orm";
import { Hono } from "hono";
import type { PlanefsAuth } from "../auth/create-auth.js";
import * as schema from "../db/schema.sqlite.js";
import { resolveStreamingContentType } from "../media/mime.js";
import {
  evaluateIfRange,
  evaluateReadConditionals,
  parseHttpRangeHeader,
} from "../s3/conditionals.js";
import { quoteEtag } from "../s3/xml.js";
import { S3DomainError, type PlanefsStorageEngine } from "../storage/engine.js";
import {
  authenticateWebDavRequest,
  authorizeWebDavTarget,
  isKeyAllowedForWebDavPrincipal,
  listWebDavAuthorizedBuckets,
  WEBDAV_WWW_AUTHENTICATE,
  type WebDavPrincipal,
} from "./auth.js";
import {
  evaluateIfHeader,
  normalizeIfResourcePath,
  parseIfHeader,
  type ParsedIfHeader,
} from "./if-header.js";
import {
  acquireLock,
  checkLockConflict,
  deleteLocksUnderPath,
  getParentCollectionPath,
  listActiveLocksForPath,
  normalizeLockPath,
  parseLockTimeoutHeader,
  parseLockTokenHeader,
  refreshLock,
  unlock,
  type WebDavLockDepth,
  type WebDavLockRecord,
} from "./locks.js";
import {
  type ActiveLockRenderInfo,
  buildActiveLockXml,
  buildDavErrorXml,
  buildLockDiscoveryResponseXml,
  buildMultistatusXml,
  buildSupportedLockXml,
  DAV_NS,
  type DavPropstatBlock,
  type DavResponseEntry,
  encodeDavHref,
  formatHttpDate,
  formatIsoDate,
  MAX_WEBDAV_XML_BYTES,
  MS_NS,
  parseLockInfoXml,
  parsePropfindXml,
  parseProppatchXml,
  type PropNameRef,
  readXmlBodyWithLimit,
  type SerializedDavProp,
  xmlEscape,
} from "./xml.js";

export const DAV_MOUNT_PREFIX = "/_planefs/dav";
const CF_FREE_OPEN_RANGE_WINDOW_BYTES = 16 * 1024 * 1024; // 16 MiB sliding window for Infuse/VLC/Kodi on CF Free!
const MAX_DEAD_PROPS_TOTAL_BYTES = 8 * 1024; // 8 KiB cap per object for WebDAV dead properties
const DAV_META_PREFIX = "dav:";
const XML_VALUE_SENTINEL = "\x01xml:";

const PROTECTED_DAV_PROPS = new Set([
  "resourcetype",
  "getcontentlength",
  "getetag",
  "getlastmodified",
  "creationdate",
  "supportedlock",
  "lockdiscovery",
  "quota-available-bytes",
  "quota-used-bytes",
  "current-user-principal",
  "principal-URL",
]);

const WIN32_LIVE_DEFAULT_PROPS = new Set([
  "Win32CreationTime",
  "Win32LastAccessTime",
  "Win32LastModifiedTime",
  "Win32FileAttributes",
]);

const WRITABLE_ALLOW_HEADER =
  "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK";
const READONLY_ALLOW_HEADER = "OPTIONS, GET, HEAD, PROPFIND";

export interface WebDavRouterDeps {
  db: any;
  auth: PlanefsAuth;
  engine: PlanefsStorageEngine;
  masterEncryptionKey: string;
  baseURL: string;
  deploymentProfile: DeploymentProfile;
  /** Optional override for CF Free open-range streaming window (defaults to 16 MiB on CF Free without VPS) */
  openRangeWindowBytes?: number;
  /** Allow HTTP Basic Auth over plain non-loopback HTTP (default: false -> returns 426 Upgrade Required) */
  allowInsecureHttp?: boolean;
}

type ParsedDavPath =
  | { ok: true; kind: "dav_root"; hasTrailingSlash: boolean }
  | { ok: true; kind: "bucket_root"; bucketName: string; hasTrailingSlash: boolean }
  | {
      ok: true;
      kind: "object";
      bucketName: string;
      segments: string[];
      cleanPath: string;
      hasTrailingSlash: boolean;
    }
  | { ok: false; status: 400; reason: string };

type ResolvedBucketResource =
  | {
      kind: "collection";
      isBucketRoot: boolean;
      folderKey: string; // "" for bucket root, "a/b/" for subfolder
      markerVersion: typeof schema.objectVersions.$inferSelect | null;
      createdAt: number;
    }
  | {
      kind: "file";
      key: string;
      version: typeof schema.objectVersions.$inferSelect;
      createdAt: number;
    }
  | { kind: "missing" };

function escapeSqlLike(prefix: string): string {
  return prefix.replace(/[%_\\]/g, "\\$&");
}

function applyDavCorsHeaders(h: Headers, req: Request): void {
  const origin = req.headers.get("origin");
  if (!origin) return;
  h.set("Access-Control-Allow-Origin", origin);
  h.set("Access-Control-Allow-Credentials", "true");
  h.set("Vary", "Origin");
  h.set(
    "Access-Control-Allow-Methods",
    WRITABLE_ALLOW_HEADER,
  );
  h.set(
    "Access-Control-Allow-Headers",
    "Authorization, Content-Type, Depth, Destination, If, Lock-Token, Overwrite, Prefer, Range, If-Range, If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since, Timeout, X-Requested-With, x-api-key",
  );
  h.set(
    "Access-Control-Expose-Headers",
    "DAV, MS-Author-Via, Allow, Lock-Token, ETag, Content-Range, Accept-Ranges, Preference-Applied, Last-Modified",
  );
}

function applyDavBaseHeaders(h: Headers, req: Request, readOnly: boolean): void {
  h.set("DAV", readOnly ? "1" : "1, 2");
  h.set("MS-Author-Via", "DAV");
  h.set("Allow", readOnly ? READONLY_ALLOW_HEADER : WRITABLE_ALLOW_HEADER);
  h.set("Accept-Ranges", "bytes");
  applyDavCorsHeaders(h, req);
}

function xmlResponse(status: number, xml: string, req: Request, extraHeaders?: Record<string, string>): Response {
  const h = new Headers({
    "content-type": "application/xml; charset=utf-8",
    ...(extraHeaders ?? {}),
  });
  applyDavCorsHeaders(h, req);
  return new Response(xml, { status, headers: h });
}

function textErrorResponse(status: number, message: string, req: Request, extraHeaders?: Record<string, string>): Response {
  const h = new Headers({
    "content-type": "text/plain; charset=utf-8",
    ...(extraHeaders ?? {}),
  });
  applyDavCorsHeaders(h, req);
  return new Response(message, { status, headers: h });
}

function unauthorizedResponse(req: Request, message = "Authentication required"): Response {
  return textErrorResponse(401, message, req, {
    "WWW-Authenticate": WEBDAV_WWW_AUTHENTICATE,
  });
}

/**
 * Strictly parses a pathname under `/_planefs/dav`, rejecting NUL bytes, backslashes,
 * control characters, and `.` / `..` path traversal segments (raw or percent-encoded).
 */
export function parseDavRequestPath(rawPathname: string): ParsedDavPath {
  if (rawPathname.includes("\0") || rawPathname.includes("\\") || /%00|%5c/i.test(rawPathname)) {
    return { ok: false, status: 400, reason: "Invalid characters in WebDAV path" };
  }

  let tail: string;
  if (rawPathname === DAV_MOUNT_PREFIX) {
    return { ok: true, kind: "dav_root", hasTrailingSlash: false };
  } else if (rawPathname.startsWith(`${DAV_MOUNT_PREFIX}/`)) {
    tail = rawPathname.slice(DAV_MOUNT_PREFIX.length);
  } else {
    return { ok: false, status: 400, reason: "Path outside WebDAV mount prefix" };
  }

  const hasTrailingSlash = tail.endsWith("/");
  const trimmed = tail.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!trimmed) {
    return { ok: true, kind: "dav_root", hasTrailingSlash: true };
  }

  const rawSegments = trimmed.split("/");
  const decodedSegments: string[] = [];
  for (const rawSeg of rawSegments) {
    if (!rawSeg) continue;
    let decoded: string;
    try {
      decoded = decodeURIComponent(rawSeg);
    } catch {
      return { ok: false, status: 400, reason: "Invalid percent-encoding in path" };
    }
    if (
      !decoded ||
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\") ||
      decoded.includes("\0") ||
      /[\x00-\x1f\x7f]/.test(decoded)
    ) {
      return { ok: false, status: 400, reason: "Path traversal or illegal segment rejected" };
    }
    decodedSegments.push(decoded);
  }

  if (decodedSegments.length === 0) {
    return { ok: true, kind: "dav_root", hasTrailingSlash };
  }

  const bucketName = decodedSegments[0]!;
  if (decodedSegments.length === 1) {
    return { ok: true, kind: "bucket_root", bucketName, hasTrailingSlash };
  }

  const objSegments = decodedSegments.slice(1);
  return {
    ok: true,
    kind: "object",
    bucketName,
    segments: objSegments,
    cleanPath: objSegments.join("/"),
    hasTrailingSlash,
  };
}

function normalizeHostPort(hostname: string, port: string, protocol: string): string {
  const cleanHost = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const effectivePort = port || (protocol === "https:" ? "443" : "80");
  return `${cleanHost}:${effectivePort}`;
}

function parseAndValidateDestination(
  req: Request,
): { ok: true; dest: Extract<ParsedDavPath, { ok: true; kind: "object" }> } | { ok: false; status: 400 | 403 | 502; reason: string } {
  const rawDest = req.headers.get("destination")?.trim();
  if (!rawDest) {
    return { ok: false, status: 400, reason: "Missing Destination header" };
  }

  const reqUrl = new URL(req.url);
  const reqProto =
    req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase() === "https"
      ? "https:"
      : reqUrl.protocol;
  const reqHostHeader = req.headers.get("x-forwarded-host")?.split(",")[0]?.trim() || req.headers.get("host") || reqUrl.host;
  let reqHostUrl: URL;
  try {
    reqHostUrl = new URL(`${reqProto}//${reqHostHeader}`);
  } catch {
    reqHostUrl = reqUrl;
  }

  let destPathname: string;
  if (rawDest.startsWith("/")) {
    // Reject protocol-relative URLs like `//evil.com/...`
    if (rawDest.startsWith("//")) {
      return { ok: false, status: 502, reason: "Cross-host Destination URLs are not allowed" };
    }
    const qIdx = rawDest.indexOf("?");
    const hIdx = rawDest.indexOf("#");
    let end = rawDest.length;
    if (qIdx >= 0 && qIdx < end) end = qIdx;
    if (hIdx >= 0 && hIdx < end) end = hIdx;
    destPathname = rawDest.slice(0, end);
  } else {
    let destUrl: URL;
    try {
      destUrl = new URL(rawDest);
    } catch {
      return { ok: false, status: 400, reason: "Malformed Destination URL" };
    }
    if (destUrl.protocol !== "http:" && destUrl.protocol !== "https:") {
      return { ok: false, status: 502, reason: "Unsupported Destination URL scheme" };
    }
    const reqNorm = normalizeHostPort(reqHostUrl.hostname, reqHostUrl.port, reqProto);
    const destNorm = normalizeHostPort(destUrl.hostname, destUrl.port, destUrl.protocol);
    if (reqNorm !== destNorm) {
      return { ok: false, status: 502, reason: "Foreign Destination host is not supported" };
    }
    destPathname = destUrl.pathname;
  }

  if (destPathname !== DAV_MOUNT_PREFIX && !destPathname.startsWith(`${DAV_MOUNT_PREFIX}/`)) {
    return { ok: false, status: 502, reason: "Destination path is outside the WebDAV root" };
  }

  const parsed = parseDavRequestPath(destPathname);
  if (!parsed.ok) {
    return { ok: false, status: 400, reason: parsed.reason };
  }
  if (parsed.kind !== "object") {
    return { ok: false, status: 403, reason: "Cannot COPY or MOVE onto WebDAV root or bucket root" };
  }
  return { ok: true, dest: parsed };
}

function parseMetadataRecord(rawJson: string | null | undefined): Record<string, string> {
  if (!rawJson) return {};
  try {
    const obj = JSON.parse(rawJson);
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(obj)) {
        out[k] = String(v);
      }
      return out;
    }
  } catch {
    // ignore malformed json
  }
  return {};
}

function makeDeadPropMetaKey(ns: string, name: string): string {
  return `${DAV_META_PREFIX}${ns}|${name}`;
}

function extractDeadPropsFromMeta(meta: Record<string, string>): SerializedDavProp[] {
  const out: SerializedDavProp[] = [];
  for (const [k, v] of Object.entries(meta)) {
    if (!k.startsWith(DAV_META_PREFIX)) continue;
    const rest = k.slice(DAV_META_PREFIX.length);
    const sep = rest.indexOf("|");
    if (sep < 0) continue;
    const ns = rest.slice(0, sep);
    const name = rest.slice(sep + 1);
    if (!name) continue;
    if (v.startsWith(XML_VALUE_SENTINEL)) {
      out.push({ ns, name, rawXml: v.slice(XML_VALUE_SENTINEL.length) });
    } else {
      out.push({ ns, name, text: v });
    }
  }
  return out;
}

function measureDeadPropsBytes(meta: Record<string, string>): number {
  const enc = new TextEncoder();
  let total = 0;
  for (const [k, v] of Object.entries(meta)) {
    if (!k.startsWith(DAV_META_PREFIX)) continue;
    total += enc.encode(k).length + enc.encode(v).length;
  }
  return total;
}

function extractDavOnlyMeta(meta: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(meta)) {
    if (k.startsWith(DAV_META_PREFIX)) out[k] = v;
  }
  return out;
}

function prefersReturnMinimal(req: Request): boolean {
  const prefer = req.headers.get("prefer");
  if (!prefer) return false;
  return /(?:^|,)\s*return\s*=\s*minimal(?:\s*;|\s*,|\s*$)/i.test(prefer);
}

function lockRecordToRenderInfo(lock: WebDavLockRecord, bucketName: string): ActiveLockRenderInfo {
  const isCollection = lock.path === "" || lock.path.endsWith("/");
  const segments = lock.path ? lock.path.replace(/\/+$/, "").split("/").filter(Boolean) : [];
  const lockRootHref = encodeDavHref(DAV_MOUNT_PREFIX, [bucketName, ...segments], isCollection);
  return {
    token: lock.token,
    scope: lock.scope,
    depth: lock.depth,
    ownerXml: lock.ownerXml,
    timeoutSecondsRemaining: Math.max(1, Math.ceil((lock.expiresAt - Date.now()) / 1000)),
    lockRootHref,
  };
}

export function createWebDavRouter(deps: WebDavRouterDeps) {
  const router = new Hono();
  const db = deps.db;

  async function resolveBucketResource(
    bucket: typeof schema.buckets.$inferSelect,
    cleanPath: string,
    hasTrailingSlash: boolean,
  ): Promise<ResolvedBucketResource> {
    if (!cleanPath) {
      return {
        kind: "collection",
        isBucketRoot: true,
        folderKey: "",
        markerVersion: null,
        createdAt: Number(bucket.createdAt),
      };
    }

    const folderKey = `${cleanPath}/`;
    const [fileVer, dirVer] = await Promise.all([
      hasTrailingSlash ? Promise.resolve(null) : deps.engine.getObjectVersion(bucket.id, cleanPath),
      deps.engine.getObjectVersion(bucket.id, folderKey),
    ]);

    if (fileVer && !fileVer.isDeleteMarker && fileVer.contentType !== "application/x-directory") {
      return {
        kind: "file",
        key: cleanPath,
        version: fileVer,
        createdAt: Number(fileVer.createdAt),
      };
    }

    if (dirVer && !dirVer.isDeleteMarker) {
      return {
        kind: "collection",
        isBucketRoot: false,
        folderKey,
        markerVersion: dirVer,
        createdAt: Number(dirVer.createdAt),
      };
    }

    // Check for synthesized virtual folder (any latest non-delete-marker object beneath `cleanPath/`)
    const childRows = await db
      .select({
        key: schema.objectVersions.key,
        createdAt: schema.objectVersions.createdAt,
      })
      .from(schema.objectVersions)
      .where(
        and(
          eq(schema.objectVersions.bucketId, bucket.id),
          eq(schema.objectVersions.isLatest, true),
          eq(schema.objectVersions.isDeleteMarker, false),
          like(schema.objectVersions.key, `${escapeSqlLike(folderKey)}%`),
        ),
      )
      .limit(20);

    const matchingChildren = childRows.filter((r: any) => String(r.key).startsWith(folderKey));
    if (matchingChildren.length > 0) {
      const latestTs = matchingChildren.reduce(
        (max: number, r: any) => Math.max(max, Number(r.createdAt ?? 0)),
        Number(bucket.createdAt),
      );
      return {
        kind: "collection",
        isBucketRoot: false,
        folderKey,
        markerVersion: null,
        createdAt: latestTs,
      };
    }

    return { kind: "missing" };
  }

  async function ensureParentCollectionExists(
    bucket: typeof schema.buckets.$inferSelect,
    cleanPath: string,
  ): Promise<{ ok: true; parentFolderKey: string } | { ok: false; reason: string }> {
    const lastSlash = cleanPath.lastIndexOf("/");
    if (lastSlash < 0) {
      return { ok: true, parentFolderKey: "" };
    }
    const parentClean = cleanPath.slice(0, lastSlash);
    const parentRes = await resolveBucketResource(bucket, parentClean, false);
    if (parentRes.kind !== "collection") {
      return { ok: false, reason: "Parent collection does not exist" };
    }
    return { ok: true, parentFolderKey: `${parentClean}/` };
  }

  async function listCollectionChildren(
    bucket: typeof schema.buckets.$inferSelect,
    folderKey: string,
    principal: WebDavPrincipal,
  ): Promise<{
    folders: Array<{
      name: string;
      folderKey: string;
      markerVersion: typeof schema.objectVersions.$inferSelect | null;
      createdAt: number;
    }>;
    files: Array<{
      name: string;
      key: string;
      version: typeof schema.objectVersions.$inferSelect;
      createdAt: number;
    }>;
  }> {
    const rows = await db
      .select()
      .from(schema.objectVersions)
      .where(
        and(
          eq(schema.objectVersions.bucketId, bucket.id),
          eq(schema.objectVersions.isLatest, true),
          eq(schema.objectVersions.isDeleteMarker, false),
          ...(folderKey ? [like(schema.objectVersions.key, `${escapeSqlLike(folderKey)}%`)] : []),
        ),
      )
      .orderBy(asc(schema.objectVersions.key));

    const foldersMap = new Map<
      string,
      {
        name: string;
        folderKey: string;
        markerVersion: typeof schema.objectVersions.$inferSelect | null;
        createdAt: number;
      }
    >();
    const files: Array<{
      name: string;
      key: string;
      version: typeof schema.objectVersions.$inferSelect;
      createdAt: number;
    }> = [];

    for (const row of rows) {
      if (folderKey && !row.key.startsWith(folderKey)) continue;
      if (row.key === folderKey) continue;
      const rest = row.key.slice(folderKey.length);
      if (!rest) continue;

      const slashIdx = rest.indexOf("/");
      if (slashIdx >= 0) {
        const childName = rest.slice(0, slashIdx);
        if (!childName) continue;
        const childFolderKey = `${folderKey}${childName}/`;
        if (!isKeyAllowedForWebDavPrincipal(principal, childFolderKey, "list")) continue;

        const isExplicitMarker = rest === `${childName}/` && (row.contentType === "application/x-directory" || row.size === 0);
        const existing = foldersMap.get(childFolderKey);
        if (!existing) {
          foldersMap.set(childFolderKey, {
            name: childName,
            folderKey: childFolderKey,
            markerVersion: isExplicitMarker ? row : null,
            createdAt: Number(row.createdAt),
          });
        } else {
          if (isExplicitMarker) {
            existing.markerVersion = row;
            existing.createdAt = Number(row.createdAt);
          } else if (!existing.markerVersion) {
            existing.createdAt = Math.max(existing.createdAt, Number(row.createdAt));
          }
        }
      } else {
        if (row.contentType === "application/x-directory") continue;
        if (!isKeyAllowedForWebDavPrincipal(principal, row.key, "read")) continue;
        files.push({
          name: rest,
          key: row.key,
          version: row,
          createdAt: Number(row.createdAt),
        });
      }
    }

    return {
      folders: Array.from(foldersMap.values()).sort((a, b) => a.name.localeCompare(b.name)),
      files,
    };
  }

  /**
   * Evaluates RFC 4918 §10.4 `If` header across one or more referenced paths and extracts
   * submitted lock tokens indexed by normalized DAV pathname.
   */
  async function evaluateRequestIfHeader(params: {
    req: Request;
    principal: WebDavPrincipal;
  }): Promise<
    | {
        ok: true;
        parsed: ParsedIfHeader | null;
        submittedTokensByPath: Map<string, Set<string>>;
        allSubmittedTokens: Set<string>;
      }
    | { ok: false; status: 400 | 412; reason: string }
  > {
    const rawIf = params.req.headers.get("if");
    if (!rawIf) {
      return {
        ok: true,
        parsed: null,
        submittedTokensByPath: new Map(),
        allSubmittedTokens: new Set(),
      };
    }

    const parsed = parseIfHeader(rawIf);
    if (!parsed) {
      return { ok: false, status: 400, reason: "Malformed RFC 4918 If header" };
    }

    const reqPathname = new URL(params.req.url).pathname;
    const evalRes = await evaluateIfHeader({
      parsed,
      requestResourcePath: reqPathname,
      getResourceState: async (normalizedPath) => {
        const parsedTarget = parseDavRequestPath(normalizedPath);
        if (!parsedTarget.ok || parsedTarget.kind === "dav_root") {
          return { activeLockTokens: new Set(), etag: null };
        }
        const bucketName = parsedTarget.bucketName;
        const keyForAuth = parsedTarget.kind === "object" ? parsedTarget.cleanPath : "";
        const authz = await authorizeWebDavTarget({
          db,
          principal: params.principal,
          bucketName,
          key: keyForAuth,
          action: "read",
        });
        if (!authz.ok) {
          return { activeLockTokens: new Set(), etag: null };
        }

        const res =
          parsedTarget.kind === "bucket_root"
            ? ({ kind: "collection", isBucketRoot: true, folderKey: "", markerVersion: null, createdAt: Number(authz.bucket.createdAt) } as const)
            : await resolveBucketResource(authz.bucket, parsedTarget.cleanPath, false);

        let lockPath: string;
        let etag: string | null = null;
        if (res.kind === "file") {
          lockPath = normalizeLockPath(res.key, false);
          etag = res.version.etag;
        } else if (res.kind === "collection") {
          lockPath = res.folderKey;
          etag = res.markerVersion?.etag ?? null;
        } else {
          lockPath = normalizeLockPath(parsedTarget.kind === "object" ? parsedTarget.cleanPath : "", false);
        }

        const locks = await listActiveLocksForPath(db, authz.bucket.id, lockPath);
        return {
          activeLockTokens: new Set(locks.map((l) => l.token)),
          etag,
        };
      },
    });

    if (!evalRes.matched) {
      return { ok: false, status: 412, reason: "If header precondition failed" };
    }

    return {
      ok: true,
      parsed,
      submittedTokensByPath: evalRes.submittedTokensByPath,
      allSubmittedTokens: evalRes.allSubmittedTokens,
    };
  }

  /**
   * Checks whether a mutation on `(bucket, lockPath)` is blocked by any active lock
   * not satisfied by `submittedTokensByPath` (accepting tokens submitted either for the target path
   * OR for the lock's root URI via tagged `If` header!).
   */
  async function assertNotLocked(params: {
    bucket: typeof schema.buckets.$inferSelect;
    lockPath: string;
    submittedTokensByPath: Map<string, Set<string>>;
    includeDescendants?: boolean;
    checkParentDirectLock?: boolean;
  }): Promise<{ ok: true } | { ok: false; blockingLock: WebDavLockRecord }> {
    const targetSegs = params.lockPath ? params.lockPath.replace(/\/+$/, "").split("/").filter(Boolean) : [];
    const targetDavPath = normalizeIfResourcePath(
      encodeDavHref(DAV_MOUNT_PREFIX, [params.bucket.name, ...targetSegs], params.lockPath === "" || params.lockPath.endsWith("/")),
    );

    const activeLocks = await listActiveLocksForPath(db, params.bucket.id, params.lockPath, {
      includeDescendants: params.includeDescendants,
    });

    const parentLocks: WebDavLockRecord[] = [];
    if (params.checkParentDirectLock) {
      const parentPath = getParentCollectionPath(params.lockPath);
      if (parentPath !== null) {
        parentLocks.push(...(await listActiveLocksForPath(db, params.bucket.id, parentPath)));
      }
    }

    const allLocks = [...activeLocks, ...parentLocks];
    const targetTokens = params.submittedTokensByPath.get(targetDavPath) ?? new Set<string>();

    for (const lock of allLocks) {
      if (targetTokens.has(lock.token)) continue;
      // Also accept token explicitly tagged on the lock's root URI (or immediate parent URI)
      const rootSegs = lock.path ? lock.path.replace(/\/+$/, "").split("/").filter(Boolean) : [];
      const rootDavPath = normalizeIfResourcePath(
        encodeDavHref(DAV_MOUNT_PREFIX, [params.bucket.name, ...rootSegs], lock.path === "" || lock.path.endsWith("/")),
      );
      const rootTokens = params.submittedTokensByPath.get(rootDavPath);
      if (rootTokens?.has(lock.token)) continue;
      return { ok: false, blockingLock: lock };
    }

    // Double-check using core lock conflict helper for completeness
    const combinedTokens = new Set<string>(targetTokens);
    for (const lock of allLocks) {
      const rootSegs = lock.path ? lock.path.replace(/\/+$/, "").split("/").filter(Boolean) : [];
      const rootDavPath = normalizeIfResourcePath(
        encodeDavHref(DAV_MOUNT_PREFIX, [params.bucket.name, ...rootSegs], lock.path === "" || lock.path.endsWith("/")),
      );
      const rt = params.submittedTokensByPath.get(rootDavPath);
      if (rt?.has(lock.token)) combinedTokens.add(lock.token);
    }

    const conflict = await checkLockConflict({
      db,
      bucketId: params.bucket.id,
      path: params.lockPath,
      submittedTokens: combinedTokens,
      includeDescendants: params.includeDescendants,
      checkParentDirectLock: params.checkParentDirectLock,
    });
    if (conflict.conflict) {
      return { ok: false, blockingLock: conflict.blockingLock };
    }
    return { ok: true };
  }

  function lockedErrorResponse(req: Request, bucketName: string, blockingLock: WebDavLockRecord): Response {
    const info = lockRecordToRenderInfo(blockingLock, bucketName);
    return xmlResponse(423, buildDavErrorXml("lock-token-submitted", info.lockRootHref), req);
  }

  function buildPropResponseForEntry(params: {
    href: string;
    displayName: string;
    isCollection: boolean;
    size: number;
    etag: string | null;
    contentType: string | null;
    createdAt: number;
    metadata: Record<string, string>;
    activeLocks: ActiveLockRenderInfo[];
    quota: { availableBytes: number; usedTelegramBytes: number };
    principalHref: string;
    readOnly: boolean;
    mode: "allprop" | "propname" | "prop";
    requestedProps: PropNameRef[];
    includeProps: PropNameRef[];
    returnMinimal: boolean;
  }): DavResponseEntry {
    const deadProps = extractDeadPropsFromMeta(params.metadata);
    const deadPropMap = new Map<string, SerializedDavProp>();
    for (const dp of deadProps) {
      deadPropMap.set(`${dp.ns}|${dp.name}`, dp);
    }

    const resolveLiveProp = (ns: string, name: string): SerializedDavProp | null => {
      if (ns === DAV_NS) {
        switch (name) {
          case "resourcetype":
            return { ns: DAV_NS, name: "resourcetype", rawXml: params.isCollection ? "<D:collection/>" : "" };
          case "displayname": {
            const custom = deadPropMap.get(`${DAV_NS}|displayname`);
            return custom ?? { ns: DAV_NS, name: "displayname", text: params.displayName };
          }
          case "creationdate":
            return { ns: DAV_NS, name: "creationdate", text: formatIsoDate(params.createdAt) };
          case "getlastmodified":
            return { ns: DAV_NS, name: "getlastmodified", text: formatHttpDate(params.createdAt) };
          case "getcontentlength":
            return params.isCollection ? null : { ns: DAV_NS, name: "getcontentlength", text: String(params.size) };
          case "getcontenttype":
            return params.isCollection
              ? null
              : { ns: DAV_NS, name: "getcontenttype", text: params.contentType || "application/octet-stream" };
          case "getetag":
            return params.etag ? { ns: DAV_NS, name: "getetag", text: quoteEtag(params.etag) } : null;
          case "supportedlock":
            return { ns: DAV_NS, name: "supportedlock", rawXml: buildSupportedLockXml(params.readOnly) };
          case "lockdiscovery":
            return {
              ns: DAV_NS,
              name: "lockdiscovery",
              rawXml: params.activeLocks.map((l) => buildActiveLockXml(l)).join(""),
            };
          case "quota-available-bytes":
            return { ns: DAV_NS, name: "quota-available-bytes", text: String(params.quota.availableBytes) };
          case "quota-used-bytes":
            return { ns: DAV_NS, name: "quota-used-bytes", text: String(params.quota.usedTelegramBytes) };
          case "current-user-principal":
            return {
              ns: DAV_NS,
              name: "current-user-principal",
              rawXml: `<D:href>${xmlEscape(params.principalHref)}</D:href>`,
            };
          default:
            return deadPropMap.get(`${ns}|${name}`) ?? null;
        }
      }

      const dead = deadPropMap.get(`${ns}|${name}`);
      if (dead) return dead;

      if (ns === MS_NS && WIN32_LIVE_DEFAULT_PROPS.has(name)) {
        switch (name) {
          case "Win32CreationTime":
          case "Win32LastAccessTime":
          case "Win32LastModifiedTime":
            return { ns: MS_NS, name, text: formatHttpDate(params.createdAt) };
          case "Win32FileAttributes":
            return { ns: MS_NS, name, text: params.isCollection ? "00000010" : "00000020" };
        }
      }
      return null;
    };

    const standardAllPropNames: PropNameRef[] = [
      { ns: DAV_NS, name: "resourcetype" },
      { ns: DAV_NS, name: "displayname" },
      { ns: DAV_NS, name: "creationdate" },
      { ns: DAV_NS, name: "getlastmodified" },
      ...(!params.isCollection
        ? [
            { ns: DAV_NS, name: "getcontentlength" },
            { ns: DAV_NS, name: "getcontenttype" },
            { ns: DAV_NS, name: "getetag" },
          ]
        : [
            { ns: DAV_NS, name: "quota-available-bytes" },
            { ns: DAV_NS, name: "quota-used-bytes" },
          ]),
      { ns: DAV_NS, name: "supportedlock" },
      { ns: DAV_NS, name: "lockdiscovery" },
    ];

    if (params.mode === "propname") {
      const seen = new Set<string>();
      const names: SerializedDavProp[] = [];
      const pushName = (ns: string, name: string) => {
        const k = `${ns}|${name}`;
        if (seen.has(k)) return;
        seen.add(k);
        names.push({ ns, name });
      };
      for (const p of standardAllPropNames) {
        if (resolveLiveProp(p.ns, p.name) !== null) pushName(p.ns, p.name);
      }
      pushName(DAV_NS, "quota-available-bytes");
      pushName(DAV_NS, "quota-used-bytes");
      pushName(DAV_NS, "current-user-principal");
      for (const dp of deadProps) pushName(dp.ns, dp.name);
      return {
        href: params.href,
        propstats: [{ status: "HTTP/1.1 200 OK", props: names }],
      };
    }

    if (params.mode === "allprop") {
      const found: SerializedDavProp[] = [];
      const seen = new Set<string>();
      const addIfFound = (ns: string, name: string) => {
        const k = `${ns}|${name}`;
        if (seen.has(k)) return;
        const val = resolveLiveProp(ns, name);
        if (val) {
          seen.add(k);
          found.push(val);
        }
      };
      for (const p of standardAllPropNames) addIfFound(p.ns, p.name);
      for (const p of params.includeProps) addIfFound(p.ns, p.name);
      for (const dp of deadProps) {
        const k = `${dp.ns}|${dp.name}`;
        if (!seen.has(k)) {
          seen.add(k);
          found.push(dp);
        }
      }
      return {
        href: params.href,
        propstats: [{ status: "HTTP/1.1 200 OK", props: found }],
      };
    }

    // mode === "prop"
    const found: SerializedDavProp[] = [];
    const notFound: SerializedDavProp[] = [];
    for (const reqProp of params.requestedProps) {
      const val = resolveLiveProp(reqProp.ns, reqProp.name);
      if (val) {
        found.push(val);
      } else {
        notFound.push({ ns: reqProp.ns, name: reqProp.name });
      }
    }

    const propstats: DavPropstatBlock[] = [];
    if (found.length > 0) {
      propstats.push({ status: "HTTP/1.1 200 OK", props: found });
    }
    if (notFound.length > 0 && !params.returnMinimal) {
      propstats.push({ status: "HTTP/1.1 404 Not Found", props: notFound });
    }
    if (propstats.length === 0) {
      propstats.push({ status: "HTTP/1.1 200 OK", props: [] });
    }
    return { href: params.href, propstats };
  }

  async function resolveEffectiveOpenRangeWindow(): Promise<number | undefined> {
    if (deps.openRangeWindowBytes !== undefined) {
      return deps.openRangeWindowBytes;
    }
    const isCfFreeOnly =
      deps.deploymentProfile === "cloudflare-free" || deps.deploymentProfile === "cloudflare-free-r2";
    if (!isCfFreeOnly) return undefined;
    const activeNodes = await db
      .select({ id: schema.processorNodes.id })
      .from(schema.processorNodes)
      .where(eq(schema.processorNodes.enabled, true))
      .limit(1);
    return activeNodes.length === 0 ? CF_FREE_OPEN_RANGE_WINDOW_BYTES : undefined;
  }

  async function deleteCollectionRecursive(
    bucket: typeof schema.buckets.$inferSelect,
    folderKey: string,
    principal: WebDavPrincipal,
  ): Promise<{ ok: true } | { ok: false; status: 403; reason: string }> {
    const rows = await db
      .select({ key: schema.objectVersions.key })
      .from(schema.objectVersions)
      .where(
        and(
          eq(schema.objectVersions.bucketId, bucket.id),
          eq(schema.objectVersions.isLatest, true),
          eq(schema.objectVersions.isDeleteMarker, false),
          like(schema.objectVersions.key, `${escapeSqlLike(folderKey)}%`),
        ),
      );

    const matchingKeys = rows.map((r: any) => String(r.key)).filter((k: string) => k === folderKey || k.startsWith(folderKey));
    for (const k of matchingKeys) {
      if (!isKeyAllowedForWebDavPrincipal(principal, k, "delete")) {
        return { ok: false, status: 403, reason: `Deletion of '${k}' exceeds prefix sandbox` };
      }
    }
    for (const k of matchingKeys) {
      await deps.engine.deleteObject({ bucket, key: k });
    }
    await deleteLocksUnderPath(db, bucket.id, folderKey);
    return { ok: true };
  }

  // ============================================================================
  // MAIN WEBDAV REQUEST DISPATCHER (ALL 12 METHODS)
  // ============================================================================
  async function handleWebDavRequest(req: Request): Promise<Response> {
    const method = req.method.toUpperCase();
    const url = new URL(req.url);

    // 1. OPTIONS (handles CORS preflight & Windows MiniRedir / Finder / litmus discovery)
    if (method === "OPTIONS") {
      const isCorsPreflight = Boolean(req.headers.get("origin") && req.headers.get("access-control-request-method"));
      if (isCorsPreflight) {
        const h = new Headers();
        applyDavBaseHeaders(h, req, false);
        h.set("Access-Control-Max-Age", "86400");
        return new Response(null, { status: 204, headers: h });
      }

      // If Authorization is present, validate it so readOnly credentials get `DAV: 1`,
      // banned/invalid creds get `401`, and plain-HTTP Basic gets `426`!
      const hasAuthHeader = Boolean(req.headers.get("authorization") || req.headers.get("x-api-key"));
      let readOnly = false;
      if (hasAuthHeader) {
        const authRes = await authenticateWebDavRequest({
          req,
          db,
          auth: deps.auth,
          masterEncryptionKey: deps.masterEncryptionKey,
          allowInsecureHttp: deps.allowInsecureHttp,
        });
        if (!authRes.ok) {
          if (authRes.status === 426) {
            return textErrorResponse(426, authRes.reason, req, { Upgrade: "TLS/1.2, HTTP/1.1", Connection: "Upgrade" });
          }
          if (authRes.status === 401) return unauthorizedResponse(req, authRes.reason);
          return textErrorResponse(authRes.status, authRes.reason, req);
        }
        readOnly = authRes.principal.readOnly;
      }

      const h = new Headers();
      applyDavBaseHeaders(h, req, readOnly);
      h.set("Content-Length", "0");
      return new Response(null, { status: 200, headers: h });
    }

    // 2. Authenticate ALL non-OPTIONS methods strictly!
    const authRes = await authenticateWebDavRequest({
      req,
      db,
      auth: deps.auth,
      masterEncryptionKey: deps.masterEncryptionKey,
      allowInsecureHttp: deps.allowInsecureHttp,
    });
    if (!authRes.ok) {
      if (authRes.status === 426) {
        return textErrorResponse(426, authRes.reason, req, { Upgrade: "TLS/1.2, HTTP/1.1", Connection: "Upgrade" });
      }
      if (authRes.status === 401) return unauthorizedResponse(req, authRes.reason);
      return textErrorResponse(authRes.status, authRes.reason, req);
    }
    const principal = authRes.principal;
    const principalHref = `${DAV_MOUNT_PREFIX}/.principals/${encodeURIComponent(principal.username)}`;

    // 3. Parse & validate path strictly
    const parsedPath = parseDavRequestPath(url.pathname);
    if (!parsedPath.ok) {
      return textErrorResponse(parsedPath.status, parsedPath.reason, req);
    }

    try {
      switch (method) {
        // ------------------------------------------------------------------
        // PROPFIND (RFC 4918 §9.1 + RFC 4331 + RFC 5397 + RFC 8144)
        // ------------------------------------------------------------------
        case "PROPFIND": {
          const rawDepth = req.headers.get("depth")?.trim().toLowerCase() ?? null;
          if (rawDepth === "infinity") {
            return xmlResponse(403, buildDavErrorXml("propfind-finite-depth"), req);
          }
          if (rawDepth !== null && rawDepth !== "0" && rawDepth !== "1") {
            return textErrorResponse(400, "Invalid Depth header (supported: 0, 1)", req);
          }
          const depth: "0" | "1" = rawDepth === "0" ? "0" : "1";

          const bodyRes = await readXmlBodyWithLimit(req, MAX_WEBDAV_XML_BYTES);
          if (!bodyRes.ok) {
            return textErrorResponse(bodyRes.status, bodyRes.reason, req);
          }
          const propReq = parsePropfindXml(bodyRes.text);
          if (!propReq.ok) {
            return textErrorResponse(propReq.status, propReq.reason, req);
          }

          const returnMinimal = prefersReturnMinimal(req);
          const extraHeaders: Record<string, string> = returnMinimal
            ? { "Preference-Applied": "return=minimal" }
            : {};

          // Case A: DAV Root (`/_planefs/dav/` -> lists authorized buckets)
          if (parsedPath.kind === "dav_root") {
            const quotaOwnerId =
              principal.ownerType === "organization" && principal.organizationId
                ? principal.organizationId
                : principal.userId;
            const quota = await deps.engine.getTenantQuotaUsage(principal.ownerType, quotaOwnerId);
            const entries: DavResponseEntry[] = [
              buildPropResponseForEntry({
                href: encodeDavHref(DAV_MOUNT_PREFIX, [], true),
                displayName: "PlaneFS WebDAV",
                isCollection: true,
                size: 0,
                etag: null,
                contentType: null,
                createdAt: Date.now(),
                metadata: {},
                activeLocks: [],
                quota,
                principalHref,
                readOnly: principal.readOnly,
                mode: propReq.mode,
                requestedProps: propReq.props,
                includeProps: propReq.include,
                returnMinimal,
              }),
            ];

            if (depth === "1") {
              const visibleBuckets = await listWebDavAuthorizedBuckets(db, principal);
              for (const b of visibleBuckets) {
                const bOwnerType = b.ownerType as "user" | "organization";
                const bOwnerId = bOwnerType === "organization" && b.ownerOrgId ? b.ownerOrgId : b.ownerUserId;
                const bQuota = await deps.engine.getTenantQuotaUsage(bOwnerType, bOwnerId);
                const bLocks = await listActiveLocksForPath(db, b.id, "");
                entries.push(
                  buildPropResponseForEntry({
                    href: encodeDavHref(DAV_MOUNT_PREFIX, [b.name], true),
                    displayName: b.name,
                    isCollection: true,
                    size: 0,
                    etag: null,
                    contentType: null,
                    createdAt: Number(b.createdAt),
                    metadata: {},
                    activeLocks: bLocks.map((l) => lockRecordToRenderInfo(l, b.name)),
                    quota: bQuota,
                    principalHref,
                    readOnly: principal.readOnly,
                    mode: propReq.mode,
                    requestedProps: propReq.props,
                    includeProps: propReq.include,
                    returnMinimal,
                  }),
                );
              }
            }

            return xmlResponse(207, buildMultistatusXml(entries), req, extraHeaders);
          }

          // Case B & C: Bucket Root or Object/Collection inside Bucket
          const bucketName = parsedPath.bucketName;
          const cleanPath = parsedPath.kind === "object" ? parsedPath.cleanPath : "";
          const authz = await authorizeWebDavTarget({
            db,
            principal,
            bucketName,
            key: cleanPath,
            action: "list",
          });
          if (!authz.ok) {
            return textErrorResponse(authz.status, authz.reason, req);
          }
          const bucket = authz.bucket;

          const resolved = await resolveBucketResource(bucket, cleanPath, parsedPath.hasTrailingSlash);
          if (resolved.kind === "missing") {
            return textErrorResponse(404, "Resource not found", req);
          }

          const bOwnerType = bucket.ownerType as "user" | "organization";
          const bOwnerId = bOwnerType === "organization" && bucket.ownerOrgId ? bucket.ownerOrgId : bucket.ownerUserId;
          const quota = await deps.engine.getTenantQuotaUsage(bOwnerType, bOwnerId);

          if (resolved.kind === "file") {
            const locks = await listActiveLocksForPath(db, bucket.id, normalizeLockPath(resolved.key, false));
            const segs = resolved.key.split("/").filter(Boolean);
            const displayName = segs[segs.length - 1] ?? resolved.key;
            const entry = buildPropResponseForEntry({
              href: encodeDavHref(DAV_MOUNT_PREFIX, [bucket.name, ...segs], false),
              displayName,
              isCollection: false,
              size: Number(resolved.version.size),
              etag: resolved.version.etag,
              contentType: resolveStreamingContentType(resolved.key, resolved.version.contentType),
              createdAt: resolved.createdAt,
              metadata: parseMetadataRecord(resolved.version.metadataJson),
              activeLocks: locks.map((l) => lockRecordToRenderInfo(l, bucket.name)),
              quota,
              principalHref,
              readOnly: principal.readOnly,
              mode: propReq.mode,
              requestedProps: propReq.props,
              includeProps: propReq.include,
              returnMinimal,
            });
            return xmlResponse(207, buildMultistatusXml([entry]), req, extraHeaders);
          }

          // Collection (bucket root or folder)
          const selfSegs = resolved.folderKey ? resolved.folderKey.replace(/\/+$/, "").split("/").filter(Boolean) : [];
          const selfDisplayName = selfSegs.length > 0 ? selfSegs[selfSegs.length - 1]! : bucket.name;
          const selfLocks = await listActiveLocksForPath(db, bucket.id, resolved.folderKey);
          const entries: DavResponseEntry[] = [
            buildPropResponseForEntry({
              href: encodeDavHref(DAV_MOUNT_PREFIX, [bucket.name, ...selfSegs], true),
              displayName: selfDisplayName,
              isCollection: true,
              size: 0,
              etag: resolved.markerVersion?.etag ?? null,
              contentType: null,
              createdAt: resolved.createdAt,
              metadata: parseMetadataRecord(resolved.markerVersion?.metadataJson),
              activeLocks: selfLocks.map((l) => lockRecordToRenderInfo(l, bucket.name)),
              quota,
              principalHref,
              readOnly: principal.readOnly,
              mode: propReq.mode,
              requestedProps: propReq.props,
              includeProps: propReq.include,
              returnMinimal,
            }),
          ];

          if (depth === "1") {
            const { folders, files } = await listCollectionChildren(bucket, resolved.folderKey, principal);

            for (const f of folders) {
              const fSegs = f.folderKey.replace(/\/+$/, "").split("/").filter(Boolean);
              const fLocks = await listActiveLocksForPath(db, bucket.id, f.folderKey);
              entries.push(
                buildPropResponseForEntry({
                  href: encodeDavHref(DAV_MOUNT_PREFIX, [bucket.name, ...fSegs], true),
                  displayName: f.name,
                  isCollection: true,
                  size: 0,
                  etag: f.markerVersion?.etag ?? null,
                  contentType: null,
                  createdAt: f.createdAt,
                  metadata: parseMetadataRecord(f.markerVersion?.metadataJson),
                  activeLocks: fLocks.map((l) => lockRecordToRenderInfo(l, bucket.name)),
                  quota,
                  principalHref,
                  readOnly: principal.readOnly,
                  mode: propReq.mode,
                  requestedProps: propReq.props,
                  includeProps: propReq.include,
                  returnMinimal,
                }),
              );
            }

            for (const file of files) {
              const fSegs = file.key.split("/").filter(Boolean);
              const fLocks = await listActiveLocksForPath(db, bucket.id, normalizeLockPath(file.key, false));
              entries.push(
                buildPropResponseForEntry({
                  href: encodeDavHref(DAV_MOUNT_PREFIX, [bucket.name, ...fSegs], false),
                  displayName: file.name,
                  isCollection: false,
                  size: Number(file.version.size),
                  etag: file.version.etag,
                  contentType: resolveStreamingContentType(file.key, file.version.contentType),
                  createdAt: file.createdAt,
                  metadata: parseMetadataRecord(file.version.metadataJson),
                  activeLocks: fLocks.map((l) => lockRecordToRenderInfo(l, bucket.name)),
                  quota,
                  principalHref,
                  readOnly: principal.readOnly,
                  mode: propReq.mode,
                  requestedProps: propReq.props,
                  includeProps: propReq.include,
                  returnMinimal,
                }),
              );
            }
          }

          return xmlResponse(207, buildMultistatusXml(entries), req, extraHeaders);
        }

        // ------------------------------------------------------------------
        // PROPPATCH (RFC 4918 §9.2 Atomic Live/Dead + Windows Win32* Props)
        // ------------------------------------------------------------------
        case "PROPPATCH": {
          if (principal.readOnly) {
            return textErrorResponse(403, "Credential is read-only", req);
          }
          if (parsedPath.kind !== "object") {
            return textErrorResponse(403, "Cannot PROPPATCH WebDAV root or bucket root", req);
          }

          const bodyRes = await readXmlBodyWithLimit(req, MAX_WEBDAV_XML_BYTES);
          if (!bodyRes.ok) {
            return textErrorResponse(bodyRes.status, bodyRes.reason, req);
          }
          const patchReq = parseProppatchXml(bodyRes.text);
          if (!patchReq.ok) {
            return textErrorResponse(patchReq.status, patchReq.reason, req);
          }

          const authz = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: parsedPath.bucketName,
            key: parsedPath.cleanPath,
            action: "write",
          });
          if (!authz.ok) {
            return textErrorResponse(authz.status, authz.reason, req);
          }
          const bucket = authz.bucket;

          const resolved = await resolveBucketResource(bucket, parsedPath.cleanPath, parsedPath.hasTrailingSlash);
          if (resolved.kind === "missing") {
            return textErrorResponse(404, "Resource not found", req);
          }

          const ifEval = await evaluateRequestIfHeader({ req, principal });
          if (!ifEval.ok) {
            return textErrorResponse(ifEval.status, ifEval.reason, req);
          }

          const isCollection = resolved.kind === "collection";
          const lockPath = isCollection ? resolved.folderKey : normalizeLockPath(resolved.key, false);
          const lockCheck = await assertNotLocked({
            bucket,
            lockPath,
            submittedTokensByPath: ifEval.submittedTokensByPath,
          });
          if (!lockCheck.ok) {
            return lockedErrorResponse(req, bucket.name, lockCheck.blockingLock);
          }

          const targetVersion = isCollection ? resolved.markerVersion : resolved.version;
          const workingMeta = parseMetadataRecord(targetVersion?.metadataJson);
          let nextContentType: string | null = null;

          const forbiddenProps: SerializedDavProp[] = [];
          const oversizedProps: SerializedDavProp[] = [];
          const validProps: SerializedDavProp[] = [];

          for (const instr of patchReq.instructions) {
            const propRef: SerializedDavProp = { ns: instr.ns, name: instr.name };
            if (instr.ns === DAV_NS && PROTECTED_DAV_PROPS.has(instr.name)) {
              forbiddenProps.push(propRef);
              continue;
            }
            if (instr.ns === DAV_NS && instr.name === "getcontenttype") {
              if (isCollection) {
                forbiddenProps.push(propRef);
                continue;
              }
              if (instr.op === "set") {
                nextContentType = instr.text.trim() || "application/octet-stream";
              }
              validProps.push(propRef);
              continue;
            }

            const metaKey = makeDeadPropMetaKey(instr.ns, instr.name);
            if (instr.op === "set") {
              workingMeta[metaKey] = instr.hasChildElements ? `${XML_VALUE_SENTINEL}${instr.innerXml}` : instr.text;
              if (measureDeadPropsBytes(workingMeta) > MAX_DEAD_PROPS_TOTAL_BYTES) {
                oversizedProps.push(propRef);
                continue;
              }
            } else {
              delete workingMeta[metaKey];
            }
            validProps.push(propRef);
          }

          const targetHref = encodeDavHref(
            DAV_MOUNT_PREFIX,
            [bucket.name, ...parsedPath.segments],
            isCollection,
          );

          // RFC 4918 §9.2: ATOMIC execution — if ANY property fails, rollback ALL changes and report 424 Failed Dependency on siblings!
          if (forbiddenProps.length > 0 || oversizedProps.length > 0) {
            const propstats: DavPropstatBlock[] = [];
            if (forbiddenProps.length > 0) {
              propstats.push({
                status: "HTTP/1.1 403 Forbidden",
                props: forbiddenProps,
                errorTag: "cannot-modify-protected-property",
              });
            }
            if (oversizedProps.length > 0) {
              propstats.push({
                status: "HTTP/1.1 507 Insufficient Storage",
                props: oversizedProps,
                responseDescription: "Dead properties exceed 8 KiB per-object limit",
              });
            }
            if (validProps.length > 0) {
              propstats.push({
                status: "HTTP/1.1 424 Failed Dependency",
                props: validProps,
              });
            }
            return xmlResponse(207, buildMultistatusXml([{ href: targetHref, propstats }]), req);
          }

          // Commit updated dead properties atomically
          if (isCollection && !targetVersion) {
            // Materialize explicit folder marker object so virtual folders persist dead/Win32 props cleanly
            await deps.engine.putObject({
              bucket,
              key: resolved.folderKey,
              body: new Uint8Array(0),
              contentType: "application/x-directory",
              metadata: workingMeta,
            });
          } else if (targetVersion) {
            await db
              .update(schema.objectVersions)
              .set({
                metadataJson: JSON.stringify(workingMeta),
                ...(nextContentType !== null ? { contentType: nextContentType } : {}),
              })
              .where(eq(schema.objectVersions.versionId, targetVersion.versionId));
          }

          return xmlResponse(
            207,
            buildMultistatusXml([
              {
                href: targetHref,
                propstats: [{ status: "HTTP/1.1 200 OK", props: validProps }],
              },
            ]),
            req,
          );
        }

        // ------------------------------------------------------------------
        // MKCOL (RFC 4918 §9.3)
        // ------------------------------------------------------------------
        case "MKCOL": {
          if (principal.readOnly) {
            return textErrorResponse(403, "Credential is read-only", req);
          }

          // RFC 4918 §9.3.1: MKCOL with non-empty body MUST return 415 Unsupported Media Type
          const clHeader = req.headers.get("content-length");
          if (clHeader && Number(clHeader.trim()) > 0) {
            return textErrorResponse(415, "MKCOL with request body is not supported", req);
          }
          if (req.body) {
            const reader = req.body.getReader();
            try {
              const first = await reader.read();
              if (!first.done && first.value && first.value.length > 0) {
                try {
                  await reader.cancel();
                } catch {
                  // ignore
                }
                return textErrorResponse(415, "MKCOL with request body is not supported", req);
              }
            } finally {
              try {
                reader.releaseLock();
              } catch {
                // ignore
              }
            }
          }

          if (parsedPath.kind === "dav_root") {
            return textErrorResponse(405, "WebDAV root already exists", req);
          }
          if (parsedPath.kind === "bucket_root") {
            const [existingBucket] = await db
              .select({ id: schema.buckets.id })
              .from(schema.buckets)
              .where(eq(schema.buckets.name, parsedPath.bucketName))
              .limit(1);
            return textErrorResponse(
              existingBucket ? 405 : 403,
              existingBucket ? "Bucket collection already exists" : "Create buckets via PlaneFS Console, CLI, or S3 API",
              req,
            );
          }

          const folderKey = `${parsedPath.cleanPath}/`;
          const authz = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: parsedPath.bucketName,
            key: folderKey,
            action: "write",
          });
          if (!authz.ok) {
            return textErrorResponse(authz.status, authz.reason, req);
          }
          const bucket = authz.bucket;

          // 405 if target already exists (file OR explicit/virtual collection)
          const existing = await resolveBucketResource(bucket, parsedPath.cleanPath, false);
          if (existing.kind !== "missing") {
            return textErrorResponse(405, "Collection or resource already exists at target URL", req);
          }

          // 409 if parent collection does not exist (or parent is a file)
          const parentCheck = await ensureParentCollectionExists(bucket, parsedPath.cleanPath);
          if (!parentCheck.ok) {
            return textErrorResponse(409, parentCheck.reason, req);
          }

          const ifEval = await evaluateRequestIfHeader({ req, principal });
          if (!ifEval.ok) {
            return textErrorResponse(ifEval.status, ifEval.reason, req);
          }

          const lockCheck = await assertNotLocked({
            bucket,
            lockPath: folderKey,
            submittedTokensByPath: ifEval.submittedTokensByPath,
            checkParentDirectLock: true,
          });
          if (!lockCheck.ok) {
            return lockedErrorResponse(req, bucket.name, lockCheck.blockingLock);
          }

          await deps.engine.putObject({
            bucket,
            key: folderKey,
            body: new Uint8Array(0),
            contentType: "application/x-directory",
          });

          const h = new Headers();
          applyDavCorsHeaders(h, req);
          return new Response(null, { status: 201, headers: h });
        }

        // ------------------------------------------------------------------
        // GET & HEAD (Streaming, Range, If-Range, 304, 412, 416, CF Free 16 MiB Window)
        // ------------------------------------------------------------------
        case "GET":
        case "HEAD": {
          if (parsedPath.kind === "dav_root") {
            const h = new Headers({ "content-type": "text/html; charset=utf-8", "accept-ranges": "none" });
            applyDavCorsHeaders(h, req);
            if (method === "HEAD") {
              h.set("content-length", "0");
              return new Response(null, { status: 200, headers: h });
            }
            const visibleBuckets = await listWebDavAuthorizedBuckets(db, principal);
            const listHtml = visibleBuckets
              .map((b) => `<li><a href="${xmlEscape(encodeDavHref(DAV_MOUNT_PREFIX, [b.name], true))}">${xmlEscape(b.name)}/</a></li>`)
              .join("");
            return new Response(`<!doctype html><html><body><h1>PlaneFS WebDAV</h1><ul>${listHtml}</ul></body></html>`, {
              status: 200,
              headers: h,
            });
          }

          const cleanPath = parsedPath.kind === "object" ? parsedPath.cleanPath : "";
          const authz = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: parsedPath.bucketName,
            key: cleanPath,
            action: cleanPath ? "read" : "list",
          });
          if (!authz.ok) {
            return textErrorResponse(authz.status, authz.reason, req);
          }
          const bucket = authz.bucket;

          const resolved = await resolveBucketResource(bucket, cleanPath, parsedPath.hasTrailingSlash);
          if (resolved.kind === "missing") {
            return textErrorResponse(404, "Not Found", req);
          }

          if (resolved.kind === "collection") {
            const h = new Headers({
              "content-type": "text/html; charset=utf-8",
              "last-modified": formatHttpDate(resolved.createdAt),
              "accept-ranges": "none",
            });
            applyDavCorsHeaders(h, req);
            if (method === "HEAD") {
              h.set("content-length", "0");
              return new Response(null, { status: 200, headers: h });
            }
            const { folders, files } = await listCollectionChildren(bucket, resolved.folderKey, principal);
            const items = [
              ...folders.map((f) => {
                const segs = f.folderKey.replace(/\/+$/, "").split("/").filter(Boolean);
                return `<li><a href="${xmlEscape(encodeDavHref(DAV_MOUNT_PREFIX, [bucket.name, ...segs], true))}">${xmlEscape(f.name)}/</a></li>`;
              }),
              ...files.map((f) => {
                const segs = f.key.split("/").filter(Boolean);
                return `<li><a href="${xmlEscape(encodeDavHref(DAV_MOUNT_PREFIX, [bucket.name, ...segs], false))}">${xmlEscape(f.name)}</a> (${f.version.size} B)</li>`;
              }),
            ].join("");
            return new Response(
              `<!doctype html><html><body><h1>${xmlEscape(bucket.name)}/${xmlEscape(resolved.folderKey)}</h1><ul>${items}</ul></body></html>`,
              { status: 200, headers: h },
            );
          }

          const version = resolved.version;

          // RFC 9110 read conditionals (If-Match / If-Unmodified-Since -> 412, If-None-Match / If-Modified-Since -> 304)
          const cond = evaluateReadConditionals(req.headers, version.etag, version.createdAt);
          if (cond.status === 412) {
            return new Response(null, { status: 412 });
          }
          if (cond.status === 304) {
            const h = new Headers();
            applyDavCorsHeaders(h, req);
            h.set("etag", quoteEtag(version.etag));
            h.set("last-modified", formatHttpDate(version.createdAt));
            return new Response(null, { status: 304, headers: h });
          }

          const contentType = resolveStreamingContentType(resolved.key, version.contentType);
          const h = new Headers();
          applyDavCorsHeaders(h, req);
          h.set("accept-ranges", "bytes");
          h.set("content-type", contentType);
          h.set("etag", quoteEtag(version.etag));
          h.set("last-modified", formatHttpDate(version.createdAt));

          // RFC 9110 Range + If-Range handling (with CF Free 16 MiB open-range sliding window for Infuse/VLC/Kodi!)
          const rawRangeHeader = req.headers.get("range");
          const ifRangeOk = evaluateIfRange(req.headers, version.etag, version.createdAt);
          const rangeRes = ifRangeOk
            ? parseHttpRangeHeader(rawRangeHeader, version.size)
            : ({ kind: "none" } as const);

          if (rangeRes.kind === "unsatisfiable") {
            h.set("content-range", `bytes */${version.size}`);
            return new Response(null, { status: 416, headers: h });
          }

          let rangeToRead: { start: number; endInclusive: number } | null = null;
          if (rangeRes.kind === "range") {
            const isOpenEnded = Boolean(rawRangeHeader && /bytes=\d+-\s*$/i.test(rawRangeHeader.trim()));
            let endInclusive = rangeRes.endInclusive;
            if (isOpenEnded) {
              const effectiveWindow = await resolveEffectiveOpenRangeWindow();
              if (effectiveWindow && endInclusive - rangeRes.start + 1 > effectiveWindow) {
                endInclusive = Math.min(version.size - 1, rangeRes.start + effectiveWindow - 1);
              }
            }
            rangeToRead = { start: rangeRes.start, endInclusive };
          }

          if (method === "HEAD") {
            if (rangeToRead) {
              h.set("content-length", String(rangeToRead.endInclusive - rangeToRead.start + 1));
              h.set("content-range", `bytes ${rangeToRead.start}-${rangeToRead.endInclusive}/${version.size}`);
              return new Response(null, { status: 206, headers: h });
            }
            h.set("content-length", String(version.size));
            return new Response(null, { status: 200, headers: h });
          }

          const read = await deps.engine.readObjectStream({
            bucket,
            version,
            range: rangeToRead,
            prefetchChunks: 2,
          });
          h.set("content-length", String(read.contentLength));
          if (read.contentRange) {
            h.set("content-range", `bytes ${read.contentRange.start}-${read.contentRange.end}/${read.contentRange.total}`);
            return new Response(read.stream, { status: 206, headers: h });
          }
          return new Response(read.stream, { status: 200, headers: h });
        }

        // ------------------------------------------------------------------
        // PUT (Streaming O(1) via putObjectStream, 201 vs 204, 405, 409, 412, 423, 507)
        // ------------------------------------------------------------------
        case "PUT": {
          if (principal.readOnly) {
            return textErrorResponse(403, "Credential is read-only", req);
          }
          if (req.headers.has("content-range")) {
            return textErrorResponse(501, "PUT with Content-Range is not supported", req);
          }
          if (parsedPath.kind !== "object" || parsedPath.hasTrailingSlash) {
            return textErrorResponse(405, "Cannot PUT onto a collection", req);
          }

          const key = parsedPath.cleanPath;
          const authz = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: parsedPath.bucketName,
            key,
            action: "write",
          });
          if (!authz.ok) {
            return textErrorResponse(authz.status, authz.reason, req);
          }
          const bucket = authz.bucket;

          const existing = await resolveBucketResource(bucket, key, false);
          if (existing.kind === "collection") {
            return textErrorResponse(405, "Cannot PUT onto an existing collection", req);
          }

          const parentCheck = await ensureParentCollectionExists(bucket, key);
          if (!parentCheck.ok) {
            return textErrorResponse(409, parentCheck.reason, req);
          }

          const ifEval = await evaluateRequestIfHeader({ req, principal });
          if (!ifEval.ok) {
            return textErrorResponse(ifEval.status, ifEval.reason, req);
          }

          const existedBefore = existing.kind === "file";
          const lockCheck = await assertNotLocked({
            bucket,
            lockPath: normalizeLockPath(key, false),
            submittedTokensByPath: ifEval.submittedTokensByPath,
            checkParentDirectLock: !existedBefore,
          });
          if (!lockCheck.ok) {
            return lockedErrorResponse(req, bucket.name, lockCheck.blockingLock);
          }

          const clHeader = req.headers.get("content-length");
          const contentLength = clHeader !== null && /^\d+$/.test(clHeader.trim()) ? Number(clHeader.trim()) : null;
          const rawCt = req.headers.get("content-type")?.trim();
          const contentType = resolveStreamingContentType(key, rawCt || null);

          // Preserve existing WebDAV dead/Win32 properties across PUT overwrites (Windows MiniRedir flow!)
          const preservedDavMeta = existedBefore
            ? extractDavOnlyMeta(parseMetadataRecord(existing.version.metadataJson))
            : {};

          const putRes = await deps.engine.putObjectStream({
            bucket,
            key,
            stream: req.body,
            contentLength,
            contentType,
            metadata: preservedDavMeta,
            ifMatch: req.headers.get("if-match"),
            ifNoneMatch: req.headers.get("if-none-match"),
          });

          const h = new Headers();
          applyDavCorsHeaders(h, req);
          h.set("etag", quoteEtag(putRes.etag));
          h.set("last-modified", formatHttpDate(putRes.createdAt));
          return new Response(null, { status: existedBefore ? 204 : 201, headers: h });
        }

        // ------------------------------------------------------------------
        // DELETE (File or Recursive Collection, 404 missing, 400 non-infinity Depth on coll, 423 locks)
        // ------------------------------------------------------------------
        case "DELETE": {
          if (principal.readOnly) {
            return textErrorResponse(403, "Credential is read-only", req);
          }
          if (parsedPath.kind !== "object") {
            return textErrorResponse(403, "Cannot DELETE WebDAV root or bucket root", req);
          }

          const authz = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: parsedPath.bucketName,
            key: parsedPath.cleanPath,
            action: "delete",
          });
          if (!authz.ok) {
            return textErrorResponse(authz.status, authz.reason, req);
          }
          const bucket = authz.bucket;

          const resolved = await resolveBucketResource(bucket, parsedPath.cleanPath, parsedPath.hasTrailingSlash);
          if (resolved.kind === "missing") {
            return textErrorResponse(404, "Resource not found", req);
          }

          // RFC 4918 §9.6.1: DELETE on a collection MUST act as Depth: infinity; reject explicit Depth: 0 or 1!
          const rawDepth = req.headers.get("depth")?.trim().toLowerCase() ?? null;
          if (resolved.kind === "collection" && rawDepth !== null && rawDepth !== "infinity") {
            return textErrorResponse(400, "DELETE on a collection requires Depth: infinity (or omitted)", req);
          }

          const ifEval = await evaluateRequestIfHeader({ req, principal });
          if (!ifEval.ok) {
            return textErrorResponse(ifEval.status, ifEval.reason, req);
          }

          const lockPath =
            resolved.kind === "collection" ? resolved.folderKey : normalizeLockPath(resolved.key, false);
          const lockCheck = await assertNotLocked({
            bucket,
            lockPath,
            submittedTokensByPath: ifEval.submittedTokensByPath,
            includeDescendants: resolved.kind === "collection",
            checkParentDirectLock: true,
          });
          if (!lockCheck.ok) {
            return lockedErrorResponse(req, bucket.name, lockCheck.blockingLock);
          }

          if (resolved.kind === "file") {
            await deps.engine.deleteObject({ bucket, key: resolved.key });
            await deleteLocksUnderPath(db, bucket.id, normalizeLockPath(resolved.key, false));
          } else {
            const delRes = await deleteCollectionRecursive(bucket, resolved.folderKey, principal);
            if (!delRes.ok) {
              return textErrorResponse(delRes.status, delRes.reason, req);
            }
          }

          const h = new Headers();
          applyDavCorsHeaders(h, req);
          return new Response(null, { status: 204, headers: h });
        }

        // ------------------------------------------------------------------
        // COPY & MOVE (O(1) Zero-Copy via engine.copyObject, Strict Destination Validation)
        // ------------------------------------------------------------------
        case "COPY":
        case "MOVE": {
          if (principal.readOnly) {
            return textErrorResponse(403, "Credential is read-only", req);
          }
          if (parsedPath.kind !== "object") {
            return textErrorResponse(403, `Cannot ${method} WebDAV root or bucket root`, req);
          }

          const destParsed = parseAndValidateDestination(req);
          if (!destParsed.ok) {
            return textErrorResponse(destParsed.status, destParsed.reason, req);
          }
          const dest = destParsed.dest;

          const rawOverwrite = (req.headers.get("overwrite")?.trim().toUpperCase() || "T");
          if (rawOverwrite !== "T" && rawOverwrite !== "F") {
            return textErrorResponse(400, "Invalid Overwrite header (expected 'T' or 'F')", req);
          }
          const overwrite = rawOverwrite === "T";

          // Authorize source (read, and delete if MOVE)
          const srcReadAuth = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: parsedPath.bucketName,
            key: parsedPath.cleanPath,
            action: "read",
          });
          if (!srcReadAuth.ok) {
            return textErrorResponse(srcReadAuth.status, srcReadAuth.reason, req);
          }
          if (method === "MOVE") {
            const srcDelAuth = await authorizeWebDavTarget({
              db,
              principal,
              bucketName: parsedPath.bucketName,
              key: parsedPath.cleanPath,
              action: "delete",
            });
            if (!srcDelAuth.ok) {
              return textErrorResponse(srcDelAuth.status, srcDelAuth.reason, req);
            }
          }
          const srcBucket = srcReadAuth.bucket;

          // Authorize destination (write)
          const dstWriteAuth = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: dest.bucketName,
            key: dest.cleanPath,
            action: "write",
          });
          if (!dstWriteAuth.ok) {
            return textErrorResponse(dstWriteAuth.status, dstWriteAuth.reason, req);
          }
          const dstBucket = dstWriteAuth.bucket;

          const srcResolved = await resolveBucketResource(srcBucket, parsedPath.cleanPath, parsedPath.hasTrailingSlash);
          if (srcResolved.kind === "missing") {
            return textErrorResponse(404, "Source resource not found", req);
          }

          // Reject self-copy / self-move and copying/moving a collection into its own descendant
          if (srcBucket.id === dstBucket.id) {
            if (parsedPath.cleanPath === dest.cleanPath) {
              return textErrorResponse(403, "Source and Destination URLs must not be identical", req);
            }
            if (srcResolved.kind === "collection" && `${dest.cleanPath}/`.startsWith(srcResolved.folderKey)) {
              return textErrorResponse(403, "Cannot copy or move a collection into a descendant of itself", req);
            }
          }

          const rawDepth = req.headers.get("depth")?.trim().toLowerCase() ?? null;
          if (method === "MOVE" && srcResolved.kind === "collection" && rawDepth !== null && rawDepth !== "infinity") {
            return textErrorResponse(400, "MOVE on a collection requires Depth: infinity (or omitted)", req);
          }
          if (method === "COPY" && rawDepth !== null && rawDepth !== "0" && rawDepth !== "infinity") {
            return textErrorResponse(400, "COPY Depth header must be '0' or 'infinity'", req);
          }
          const copyDepth: "0" | "infinity" = rawDepth === "0" ? "0" : "infinity";

          // Destination parent collection MUST exist -> 409 Conflict
          const dstParentCheck = await ensureParentCollectionExists(dstBucket, dest.cleanPath);
          if (!dstParentCheck.ok) {
            return textErrorResponse(409, dstParentCheck.reason, req);
          }

          const dstResolved = await resolveBucketResource(dstBucket, dest.cleanPath, false);
          const dstExisted = dstResolved.kind !== "missing";
          if (dstExisted && !overwrite) {
            return textErrorResponse(412, "Destination resource already exists and Overwrite is F", req);
          }

          if (dstExisted) {
            const dstDelAuth = await authorizeWebDavTarget({
              db,
              principal,
              bucketName: dest.bucketName,
              key: dest.cleanPath,
              action: "delete",
            });
            if (!dstDelAuth.ok) {
              return textErrorResponse(dstDelAuth.status, dstDelAuth.reason, req);
            }
          }

          const ifEval = await evaluateRequestIfHeader({ req, principal });
          if (!ifEval.ok) {
            return textErrorResponse(ifEval.status, ifEval.reason, req);
          }

          // Enforce locks on source (MOVE) and destination (COPY & MOVE)
          if (method === "MOVE") {
            const srcLockPath =
              srcResolved.kind === "collection" ? srcResolved.folderKey : normalizeLockPath(srcResolved.key, false);
            const srcLockCheck = await assertNotLocked({
              bucket: srcBucket,
              lockPath: srcLockPath,
              submittedTokensByPath: ifEval.submittedTokensByPath,
              includeDescendants: srcResolved.kind === "collection",
              checkParentDirectLock: true,
            });
            if (!srcLockCheck.ok) {
              return lockedErrorResponse(req, srcBucket.name, srcLockCheck.blockingLock);
            }
          }

          const dstLockPath =
            dstResolved.kind === "collection"
              ? dstResolved.folderKey
              : srcResolved.kind === "collection"
                ? `${dest.cleanPath}/`
                : normalizeLockPath(dest.cleanPath, false);
          const dstLockCheck = await assertNotLocked({
            bucket: dstBucket,
            lockPath: dstLockPath,
            submittedTokensByPath: ifEval.submittedTokensByPath,
            includeDescendants: dstResolved.kind === "collection",
            checkParentDirectLock: !dstExisted,
          });
          if (!dstLockCheck.ok) {
            return lockedErrorResponse(req, dstBucket.name, dstLockCheck.blockingLock);
          }

          // If overwriting an existing destination, remove it first (required by RFC 4918 §9.8.4 when collection overwritten)
          if (dstExisted) {
            if (dstResolved.kind === "collection") {
              const delRes = await deleteCollectionRecursive(dstBucket, dstResolved.folderKey, principal);
              if (!delRes.ok) {
                return textErrorResponse(delRes.status, delRes.reason, req);
              }
            } else {
              await deps.engine.deleteObject({ bucket: dstBucket, key: dstResolved.key });
            }
          }

          if (srcResolved.kind === "file") {
            await deps.engine.copyObject({
              sourceBucket: srcBucket,
              sourceVersion: srcResolved.version,
              destBucket: dstBucket,
              destKey: dest.cleanPath,
              metadataDirective: "COPY",
              taggingDirective: "COPY",
            });
            if (method === "MOVE") {
              await deps.engine.deleteObject({ bucket: srcBucket, key: srcResolved.key });
              await deleteLocksUnderPath(db, srcBucket.id, normalizeLockPath(srcResolved.key, false));
            }
          } else {
            const dstFolderKey = `${dest.cleanPath}/`;

            // Fast Path: Same-bucket WebDAV MOVE on a collection -> O(1) instant metadata prefix rename!
            if (method === "MOVE" && srcBucket.id === dstBucket.id) {
              const children = await db
                .select({ key: schema.objectVersions.key })
                .from(schema.objectVersions)
                .where(
                  and(
                    eq(schema.objectVersions.bucketId, srcBucket.id),
                    eq(schema.objectVersions.isLatest, true),
                    eq(schema.objectVersions.isDeleteMarker, false),
                    like(schema.objectVersions.key, `${escapeSqlLike(srcResolved.folderKey)}%`),
                  ),
                );

              const matching = children.filter(
                (r: any) => String(r.key) === srcResolved.folderKey || String(r.key).startsWith(srcResolved.folderKey),
              );

              for (const child of matching) {
                if (!isKeyAllowedForWebDavPrincipal(principal, child.key, "delete")) {
                  return textErrorResponse(403, `Access denied for nested key '${child.key}'`, req);
                }
                const rel = child.key.slice(srcResolved.folderKey.length);
                const targetChildKey = `${dstFolderKey}${rel}`;
                if (!isKeyAllowedForWebDavPrincipal(principal, targetChildKey, "write")) {
                  return textErrorResponse(403, `Destination key '${targetChildKey}' exceeds prefix sandbox`, req);
                }
              }

              await deps.engine.renamePrefix({
                bucket: srcBucket,
                sourcePrefix: srcResolved.folderKey,
                destPrefix: dstFolderKey,
                overwrite: true,
              });
              await deleteLocksUnderPath(db, srcBucket.id, srcResolved.folderKey);
            } else {
              // Copy explicit folder marker (or create one for destination collection)
              if (srcResolved.markerVersion) {
                await deps.engine.copyObject({
                  sourceBucket: srcBucket,
                  sourceVersion: srcResolved.markerVersion,
                  destBucket: dstBucket,
                  destKey: dstFolderKey,
                  metadataDirective: "COPY",
                  taggingDirective: "COPY",
                });
              } else {
                await deps.engine.putObject({
                  bucket: dstBucket,
                  key: dstFolderKey,
                  body: new Uint8Array(0),
                  contentType: "application/x-directory",
                });
              }

              if (copyDepth === "infinity") {
                const children = await db
                  .select()
                  .from(schema.objectVersions)
                  .where(
                    and(
                      eq(schema.objectVersions.bucketId, srcBucket.id),
                      eq(schema.objectVersions.isLatest, true),
                      eq(schema.objectVersions.isDeleteMarker, false),
                      like(schema.objectVersions.key, `${escapeSqlLike(srcResolved.folderKey)}%`),
                    ),
                  );

                const matching = children.filter(
                  (r: any) => String(r.key).startsWith(srcResolved.folderKey) && r.key !== srcResolved.folderKey,
                );

                for (const child of matching) {
                  if (!isKeyAllowedForWebDavPrincipal(principal, child.key, method === "MOVE" ? "delete" : "read")) {
                    return textErrorResponse(403, `Access denied for nested key '${child.key}'`, req);
                  }
                  const rel = child.key.slice(srcResolved.folderKey.length);
                  const targetChildKey = `${dstFolderKey}${rel}`;
                  if (!isKeyAllowedForWebDavPrincipal(principal, targetChildKey, "write")) {
                    return textErrorResponse(403, `Destination key '${targetChildKey}' exceeds prefix sandbox`, req);
                  }
                  await deps.engine.copyObject({
                    sourceBucket: srcBucket,
                    sourceVersion: child,
                    destBucket: dstBucket,
                    destKey: targetChildKey,
                    metadataDirective: "COPY",
                    taggingDirective: "COPY",
                  });
                }
              }

              if (method === "MOVE") {
                const delRes = await deleteCollectionRecursive(srcBucket, srcResolved.folderKey, principal);
                if (!delRes.ok) {
                  return textErrorResponse(delRes.status, delRes.reason, req);
                }
              }
            }
          }

          const h = new Headers();
          applyDavCorsHeaders(h, req);
          return new Response(null, { status: dstExisted ? 204 : 201, headers: h });
        }

        // ------------------------------------------------------------------
        // LOCK (RFC 4918 §9.10: Exclusive/Shared, Depth 0/infinity, Unmapped 201, Refresh 200)
        // ------------------------------------------------------------------
        case "LOCK": {
          if (principal.readOnly) {
            return textErrorResponse(403, "Credential is read-only", req);
          }
          if (parsedPath.kind === "dav_root") {
            return textErrorResponse(403, "Cannot LOCK WebDAV root", req);
          }

          const rawDepth = req.headers.get("depth")?.trim().toLowerCase() ?? "infinity";
          if (rawDepth !== "0" && rawDepth !== "infinity") {
            return textErrorResponse(400, "LOCK Depth header must be '0' or 'infinity'", req);
          }
          const depth: WebDavLockDepth = rawDepth;
          const timeoutSeconds = parseLockTimeoutHeader(req.headers.get("timeout"));

          const bodyRes = await readXmlBodyWithLimit(req, MAX_WEBDAV_XML_BYTES);
          if (!bodyRes.ok) {
            return textErrorResponse(bodyRes.status, bodyRes.reason, req);
          }

          const cleanPath = parsedPath.kind === "object" ? parsedPath.cleanPath : "";
          const authz = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: parsedPath.bucketName,
            key: cleanPath,
            action: "write",
          });
          if (!authz.ok) {
            return textErrorResponse(authz.status, authz.reason, req);
          }
          const bucket = authz.bucket;

          const resolved = await resolveBucketResource(bucket, cleanPath, parsedPath.hasTrailingSlash);

          // Branch A: Lock Refresh (empty request body + `If` header)
          if (!bodyRes.text.trim()) {
            const rawIf = req.headers.get("if");
            if (!rawIf) {
              return textErrorResponse(400, "Empty LOCK body requires an If header specifying the lock token to refresh", req);
            }
            const ifEval = await evaluateRequestIfHeader({ req, principal });
            if (!ifEval.ok) {
              return textErrorResponse(ifEval.status, ifEval.reason, req);
            }
            if (resolved.kind === "missing") {
              return textErrorResponse(412, "No active lock exists at target resource", req);
            }

            const lockPath =
              resolved.kind === "collection" ? resolved.folderKey : normalizeLockPath(resolved.key, false);
            const refreshed = await refreshLock(db, {
              bucketId: bucket.id,
              path: lockPath,
              tokens: ifEval.allSubmittedTokens,
              timeoutSeconds,
            });
            if (!refreshed) {
              return textErrorResponse(412, "No matching active lock found for refresh", req);
            }

            return xmlResponse(
              200,
              buildLockDiscoveryResponseXml(lockRecordToRenderInfo(refreshed, bucket.name)),
              req,
              { "Lock-Token": `<${refreshed.token}>` },
            );
          }

          // Branch B: Acquire New Lock
          const lockInfo = parseLockInfoXml(bodyRes.text);
          if (!lockInfo.ok) {
            return textErrorResponse(lockInfo.status, lockInfo.reason, req);
          }

          const ifEval = await evaluateRequestIfHeader({ req, principal });
          if (!ifEval.ok) {
            return textErrorResponse(ifEval.status, ifEval.reason, req);
          }

          let createdUnmapped = false;
          let lockPath: string;

          if (resolved.kind === "missing") {
            // RFC 4918 §7.3: Locking an unmapped URL creates an empty 0-byte resource -> 201 Created!
            if (parsedPath.kind !== "object" || parsedPath.hasTrailingSlash) {
              return textErrorResponse(405, "Cannot create unmapped lock at collection URL", req);
            }
            const parentCheck = await ensureParentCollectionExists(bucket, cleanPath);
            if (!parentCheck.ok) {
              return textErrorResponse(409, parentCheck.reason, req);
            }
            lockPath = normalizeLockPath(cleanPath, false);

            // Ensure parent collection is not locked by another token
            const parentLockCheck = await assertNotLocked({
              bucket,
              lockPath,
              submittedTokensByPath: ifEval.submittedTokensByPath,
              checkParentDirectLock: true,
            });
            if (!parentLockCheck.ok) {
              return lockedErrorResponse(req, bucket.name, parentLockCheck.blockingLock);
            }

            const acquired = await acquireLock(db, {
              bucketId: bucket.id,
              path: lockPath,
              scope: lockInfo.scope,
              depth,
              ownerXml: lockInfo.ownerXml,
              principalId: principal.principalId,
              timeoutSeconds,
            });
            if (!acquired.ok) {
              return lockedErrorResponse(req, bucket.name, acquired.conflictLock);
            }

            // Create 0-byte L0 inline object (zero Telegram calls!)
            await deps.engine.putObject({
              bucket,
              key: cleanPath,
              body: new Uint8Array(0),
              contentType: resolveStreamingContentType(cleanPath, null),
            });
            createdUnmapped = true;

            return xmlResponse(
              201,
              buildLockDiscoveryResponseXml(lockRecordToRenderInfo(acquired.lock, bucket.name)),
              req,
              { "Lock-Token": `<${acquired.lock.token}>` },
            );
          }

          lockPath = resolved.kind === "collection" ? resolved.folderKey : normalizeLockPath(resolved.key, false);
          const acquired = await acquireLock(db, {
            bucketId: bucket.id,
            path: lockPath,
            scope: lockInfo.scope,
            depth,
            ownerXml: lockInfo.ownerXml,
            principalId: principal.principalId,
            timeoutSeconds,
          });
          if (!acquired.ok) {
            return lockedErrorResponse(req, bucket.name, acquired.conflictLock);
          }

          return xmlResponse(
            createdUnmapped ? 201 : 200,
            buildLockDiscoveryResponseXml(lockRecordToRenderInfo(acquired.lock, bucket.name)),
            req,
            { "Lock-Token": `<${acquired.lock.token}>` },
          );
        }

        // ------------------------------------------------------------------
        // UNLOCK (RFC 4918 §9.11: 204 No Content, 400, 403, 409)
        // ------------------------------------------------------------------
        case "UNLOCK": {
          if (principal.readOnly) {
            return textErrorResponse(403, "Credential is read-only", req);
          }
          if (parsedPath.kind === "dav_root") {
            return textErrorResponse(403, "Cannot UNLOCK WebDAV root", req);
          }

          const token = parseLockTokenHeader(req.headers.get("lock-token"));
          if (!token) {
            return textErrorResponse(400, "Missing or malformed Lock-Token header (expected <urn:uuid:...>)", req);
          }

          const cleanPath = parsedPath.kind === "object" ? parsedPath.cleanPath : "";
          const authz = await authorizeWebDavTarget({
            db,
            principal,
            bucketName: parsedPath.bucketName,
            key: cleanPath,
            action: "write",
          });
          if (!authz.ok) {
            return textErrorResponse(authz.status, authz.reason, req);
          }
          const bucket = authz.bucket;

          const resolved = await resolveBucketResource(bucket, cleanPath, parsedPath.hasTrailingSlash);
          const lockPath =
            resolved.kind === "collection"
              ? resolved.folderKey
              : resolved.kind === "file"
                ? normalizeLockPath(resolved.key, false)
                : parsedPath.kind === "bucket_root"
                  ? ""
                  : normalizeLockPath(cleanPath, parsedPath.hasTrailingSlash);

          const res = await unlock(db, {
            bucketId: bucket.id,
            path: lockPath,
            token,
            principalId: principal.principalId,
            isAdmin: principal.isInstanceAdmin,
          });

          if (res.status === 409) {
            return xmlResponse(409, buildDavErrorXml("lock-token-matches-request-uri"), req);
          }
          if (res.status === 403) {
            return textErrorResponse(403, "Lock is owned by another principal", req);
          }

          const h = new Headers();
          applyDavCorsHeaders(h, req);
          return new Response(null, { status: 204, headers: h });
        }

        default: {
          return textErrorResponse(405, `Method '${method}' not allowed on WebDAV endpoint`, req, {
            Allow: principal.readOnly ? READONLY_ALLOW_HEADER : WRITABLE_ALLOW_HEADER,
          });
        }
      }
    } catch (err) {
      if (err instanceof S3DomainError) {
        const extra: Record<string, string> = {};
        if (err.retryAfter) extra["Retry-After"] = String(err.retryAfter);
        return textErrorResponse(err.status, err.message, req, extra);
      }
      console.error("[PlaneFS WebDAV Error]", err);
      return textErrorResponse(500, err instanceof Error ? err.message : "Internal WebDAV Server Error", req);
    }
  }

  // Handle exact `/_planefs/dav`, `/_planefs/dav/`, and `/_planefs/dav/*` cleanly without redirects!
  router.all("/", (c) => handleWebDavRequest(c.req.raw));
  router.all("/*", (c) => handleWebDavRequest(c.req.raw));

  return router;
}
