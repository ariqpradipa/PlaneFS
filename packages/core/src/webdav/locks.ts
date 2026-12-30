// Portable Drizzle RFC 4918 Class 2 WebDAV Lock Manager (SQLite, Cloudflare D1, and PostgreSQL)
// Supports exclusive & shared write locks, Depth: 0 & Depth: infinity ancestor/descendant enforcement,
// lazy expiry cleanup, lock refresh, and recursive subtree cleanup on DELETE / MOVE.

import { and, eq, inArray, lte, or } from "drizzle-orm";
import { chunkForD1In, sqlPrefixMatch } from "../db/prefix-match.js";
import * as schema from "../db/schema.sqlite.js";

export type WebDavLockScope = "exclusive" | "shared";
export type WebDavLockDepth = "0" | "infinity";

export interface WebDavLockRecord {
  token: string;
  bucketId: string;
  path: string;
  scope: WebDavLockScope;
  depth: WebDavLockDepth;
  ownerXml: string | null;
  principalId: string;
  expiresAt: number;
  createdAt: number;
}

export const DEFAULT_LOCK_TIMEOUT_SECONDS = 3_600; // 1 hour
export const MIN_LOCK_TIMEOUT_SECONDS = 60;
export const MAX_LOCK_TIMEOUT_SECONDS = 86_400; // 24 hours

/**
 * Normalizes a resource path within a bucket for lock storage:
 * - Bucket root -> `""`
 * - Collection  -> `"dir/"` or `"dir/sub/"` (no leading `/`, always trailing `/`)
 * - File        -> `"dir/file.txt"` (no leading `/`, no trailing `/`)
 */
export function normalizeLockPath(key: string, isCollection: boolean): string {
  const clean = key.replace(/^\/+/, "").replace(/\/+$/, "");
  if (!clean) return "";
  return isCollection ? `${clean}/` : clean;
}

/**
 * Returns all strict ancestor collection paths of `path` within a bucket.
 * - `""` -> `[]`
 * - `"a.txt"` -> `[""]`
 * - `"dir/"` -> `[""]`
 * - `"dir/sub/file.txt"` -> `["", "dir/", "dir/sub/"]`
 */
export function getAncestorCollectionPaths(path: string): string[] {
  if (!path) return [];
  const trimmed = path.endsWith("/") ? path.slice(0, -1) : path;
  const parts = trimmed.split("/").filter(Boolean);
  const ancestors: string[] = [""];
  let acc = "";
  for (let i = 0; i < parts.length - 1; i++) {
    acc += `${parts[i]!}/`;
    ancestors.push(acc);
  }
  return ancestors;
}

export function getParentCollectionPath(path: string): string | null {
  if (!path) return null;
  const trimmed = path.endsWith("/") ? path.slice(0, -1) : path;
  const lastSlash = trimmed.lastIndexOf("/");
  if (lastSlash < 0) return "";
  return trimmed.slice(0, lastSlash + 1);
}

/**
 * Parses an RFC 4918 §10.7 `Timeout` header (e.g. `Second-3600`, `Infinite, Second-4100000000`)
 * and clamps the result safely into `[MIN_LOCK_TIMEOUT_SECONDS, MAX_LOCK_TIMEOUT_SECONDS]`.
 */
export function parseLockTimeoutHeader(raw: string | null): number {
  if (!raw) return DEFAULT_LOCK_TIMEOUT_SECONDS;
  const tokens = raw.split(",").map((t) => t.trim());
  let sawInfinite = false;
  for (const tok of tokens) {
    if (/^infinite$/i.test(tok)) {
      sawInfinite = true;
      continue;
    }
    const m = /^second-(\d+)$/i.exec(tok);
    if (m) {
      const secs = Number(m[1]!);
      if (Number.isFinite(secs) && secs > 0) {
        return Math.max(MIN_LOCK_TIMEOUT_SECONDS, Math.min(MAX_LOCK_TIMEOUT_SECONDS, Math.floor(secs)));
      }
    }
  }
  if (sawInfinite) return MAX_LOCK_TIMEOUT_SECONDS;
  return DEFAULT_LOCK_TIMEOUT_SECONDS;
}

/**
 * Parses an RFC 4918 §10.5 `Lock-Token` header: MUST be `<Coded-URL>`, e.g. `<urn:uuid:...>`.
 */
export function parseLockTokenHeader(raw: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("<") || !trimmed.endsWith(">")) return null;
  const inner = trimmed.slice(1, -1).trim();
  if (!inner || /[\s<>]/.test(inner)) return null;
  return inner;
}

function mapLockRow(row: typeof schema.webdavLocks.$inferSelect): WebDavLockRecord {
  return {
    token: row.token,
    bucketId: row.bucketId,
    path: row.path,
    scope: row.scope === "shared" ? "shared" : "exclusive",
    depth: row.depth === "infinity" ? "infinity" : "0",
    ownerXml: row.ownerXml ?? null,
    principalId: row.principalId,
    expiresAt: Number(row.expiresAt),
    createdAt: Number(row.createdAt),
  };
}

function isLockCoveringPath(lock: WebDavLockRecord, targetPath: string): boolean {
  if (lock.path === targetPath) return true;
  if (lock.depth !== "infinity") return false;
  if (lock.path === "") return true; // Depth: infinity lock on bucket root covers everything in bucket
  return lock.path.endsWith("/") && targetPath.startsWith(lock.path);
}

/**
 * Lazily purges expired locks for a bucket (or globally) so stale locks never linger.
 */
export async function purgeExpiredLocks(db: any, now = Date.now()): Promise<void> {
  try {
    await db.delete(schema.webdavLocks).where(lte(schema.webdavLocks.expiresAt, now));
  } catch {
    // best-effort lazy cleanup
  }
}

/**
 * Lists all active (non-expired) locks covering `path`:
 * - Direct locks on `path`
 * - Any `Depth: infinity` locks on strict ancestor collections of `path`
 * - Optionally (`includeDescendants = true`), any locks strictly inside `path` when `path` is a collection or bucket root.
 */
export async function listActiveLocksForPath(
  db: any,
  bucketId: string,
  path: string,
  opts?: { includeDescendants?: boolean },
): Promise<WebDavLockRecord[]> {
  const now = Date.now();
  const ancestors = getAncestorCollectionPaths(path);
  const directAndAncestors = [path, ...ancestors];

  const rowsByToken = new Map<string, typeof schema.webdavLocks.$inferSelect>();
  if (opts?.includeDescendants && path === "") {
    const allRows = await db
      .select()
      .from(schema.webdavLocks)
      .where(eq(schema.webdavLocks.bucketId, bucketId));
    for (const r of allRows) rowsByToken.set(r.token, r);
  } else {
    for (const pathBatch of chunkForD1In(directAndAncestors)) {
      const batchRows = await db
        .select()
        .from(schema.webdavLocks)
        .where(and(eq(schema.webdavLocks.bucketId, bucketId), inArray(schema.webdavLocks.path, pathBatch)));
      for (const r of batchRows) rowsByToken.set(r.token, r);
    }
    if (opts?.includeDescendants && path.endsWith("/")) {
      const descRows = await db
        .select()
        .from(schema.webdavLocks)
        .where(and(eq(schema.webdavLocks.bucketId, bucketId), sqlPrefixMatch(schema.webdavLocks.path, path)));
      for (const r of descRows) rowsByToken.set(r.token, r);
    }
  }
  const rows = Array.from(rowsByToken.values());

  let foundExpired = false;
  const active: WebDavLockRecord[] = [];
  for (const r of rows) {
    const mapped = mapLockRow(r);
    if (mapped.expiresAt <= now) {
      foundExpired = true;
      continue;
    }
    if (isLockCoveringPath(mapped, path)) {
      active.push(mapped);
    } else if (
      opts?.includeDescendants &&
      (path === "" || (path.endsWith("/") && mapped.path.startsWith(path)))
    ) {
      active.push(mapped);
    }
  }

  if (foundExpired) {
    await purgeExpiredLocks(db, now);
  }

  return active;
}

/**
 * Checks whether a mutation on `path` is blocked by any active lock whose token was NOT submitted.
 * Also optionally checks direct locks on the immediate parent collection (e.g. adding/removing a member
 * of a collection locked with Depth: 0 or Depth: infinity per RFC 4918 §7.5).
 */
export async function checkLockConflict(params: {
  db: any;
  bucketId: string;
  path: string;
  submittedTokens: Set<string>;
  includeDescendants?: boolean;
  checkParentDirectLock?: boolean;
}): Promise<{ conflict: false } | { conflict: true; blockingLock: WebDavLockRecord }> {
  const active = await listActiveLocksForPath(params.db, params.bucketId, params.path, {
    includeDescendants: params.includeDescendants,
  });

  for (const lock of active) {
    if (!params.submittedTokens.has(lock.token)) {
      return { conflict: true, blockingLock: lock };
    }
  }

  if (params.checkParentDirectLock) {
    const parentPath = getParentCollectionPath(params.path);
    if (parentPath !== null) {
      const parentLocks = await listActiveLocksForPath(params.db, params.bucketId, parentPath);
      for (const lock of parentLocks) {
        if (!params.submittedTokens.has(lock.token)) {
          return { conflict: true, blockingLock: lock };
        }
      }
    }
  }

  return { conflict: false };
}

/**
 * Acquires a new RFC 4918 write lock (`exclusive` or `shared`), checking for conflicts against
 * existing direct, ancestor (`Depth: infinity`), and (when requesting `Depth: infinity`) descendant locks.
 */
export async function acquireLock(
  db: any,
  params: {
    bucketId: string;
    path: string;
    scope: WebDavLockScope;
    depth: WebDavLockDepth;
    ownerXml: string | null;
    principalId: string;
    timeoutSeconds: number;
  },
): Promise<{ ok: true; lock: WebDavLockRecord } | { ok: false; conflictLock: WebDavLockRecord }> {
  const existing = await listActiveLocksForPath(db, params.bucketId, params.path, {
    includeDescendants: params.depth === "infinity" && (params.path === "" || params.path.endsWith("/")),
  });

  for (const lock of existing) {
    if (params.scope === "exclusive" || lock.scope === "exclusive") {
      return { ok: false, conflictLock: lock };
    }
  }

  const now = Date.now();
  const clampedTimeout = Math.max(
    MIN_LOCK_TIMEOUT_SECONDS,
    Math.min(MAX_LOCK_TIMEOUT_SECONDS, Math.floor(params.timeoutSeconds)),
  );
  const token = `urn:uuid:${crypto.randomUUID()}`;
  const record: WebDavLockRecord = {
    token,
    bucketId: params.bucketId,
    path: params.path,
    scope: params.scope,
    depth: params.depth,
    ownerXml: params.ownerXml,
    principalId: params.principalId,
    expiresAt: now + clampedTimeout * 1000,
    createdAt: now,
  };

  await db.insert(schema.webdavLocks).values(record);
  return { ok: true, lock: record };
}

/**
 * Refreshes an existing active lock's expiration timestamp (RFC 4918 §9.10.2).
 */
export async function refreshLock(
  db: any,
  params: {
    bucketId: string;
    path: string;
    tokens: Iterable<string>;
    timeoutSeconds: number;
  },
): Promise<WebDavLockRecord | null> {
  const now = Date.now();
  const tokenList = Array.from(params.tokens);
  if (tokenList.length === 0) return null;

  const active = await listActiveLocksForPath(db, params.bucketId, params.path);
  const target = active.find((l) => tokenList.includes(l.token));
  if (!target) return null;

  const clampedTimeout = Math.max(
    MIN_LOCK_TIMEOUT_SECONDS,
    Math.min(MAX_LOCK_TIMEOUT_SECONDS, Math.floor(params.timeoutSeconds)),
  );
  const nextExpiresAt = now + clampedTimeout * 1000;

  await db
    .update(schema.webdavLocks)
    .set({ expiresAt: nextExpiresAt })
    .where(eq(schema.webdavLocks.token, target.token));

  return { ...target, expiresAt: nextExpiresAt };
}

/**
 * Removes an active lock token (RFC 4918 §9.11).
 * Returns:
 * - `204` on success
 * - `409` if token does not exist, is expired, or does not cover the requested path
 * - `403` if owned by another principal (and caller is not instance admin)
 */
export async function unlock(
  db: any,
  params: {
    bucketId: string;
    path: string;
    token: string;
    principalId: string;
    isAdmin?: boolean;
  },
): Promise<{ status: 204 | 403 | 409 }> {
  const [row] = await db
    .select()
    .from(schema.webdavLocks)
    .where(and(eq(schema.webdavLocks.token, params.token), eq(schema.webdavLocks.bucketId, params.bucketId)))
    .limit(1);

  if (!row) return { status: 409 };
  const lock = mapLockRow(row);
  const now = Date.now();
  if (lock.expiresAt <= now) {
    await db.delete(schema.webdavLocks).where(eq(schema.webdavLocks.token, lock.token));
    return { status: 409 };
  }

  if (!isLockCoveringPath(lock, params.path)) {
    return { status: 409 };
  }

  if (!params.isAdmin && lock.principalId !== params.principalId) {
    return { status: 403 };
  }

  await db.delete(schema.webdavLocks).where(eq(schema.webdavLocks.token, lock.token));
  return { status: 204 };
}

/**
 * Deletes locks on `path` and (when `path` is a collection or bucket root) all descendant locks beneath it.
 * Used when cleaning up locks after `DELETE` or `MOVE`.
 */
export async function deleteLocksUnderPath(db: any, bucketId: string, path: string): Promise<void> {
  if (path === "") {
    await db.delete(schema.webdavLocks).where(eq(schema.webdavLocks.bucketId, bucketId));
    return;
  }
  if (path.endsWith("/")) {
    const rows = await db
      .select({ token: schema.webdavLocks.token, path: schema.webdavLocks.path })
      .from(schema.webdavLocks)
      .where(
        and(
          eq(schema.webdavLocks.bucketId, bucketId),
          or(eq(schema.webdavLocks.path, path), sqlPrefixMatch(schema.webdavLocks.path, path)),
        ),
      );
    const matchingTokens: string[] = rows
      .filter((r: any) => r.path === path || String(r.path).startsWith(path))
      .map((r: any) => String(r.token));
    for (const tokenBatch of chunkForD1In<string>(matchingTokens)) {
      await db.delete(schema.webdavLocks).where(inArray(schema.webdavLocks.token, tokenBatch));
    }
    return;
  }

  await db
    .delete(schema.webdavLocks)
    .where(and(eq(schema.webdavLocks.bucketId, bucketId), eq(schema.webdavLocks.path, path)));
}
