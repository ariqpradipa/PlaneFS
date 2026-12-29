// Self-hosted local-disk hygiene helpers for `telegram-bot-api --local` and `LOCAL_CACHE_DIR`.
// Guarantees 100 GB+ re-chunking & streaming stay bounded in constant local VPS disk space while
// NEVER touching TDLib session databases (`td.binlog`, `*.sqlite*`).

import fs from "node:fs";
import path from "node:path";
import {
  isSafeEphemeralTelegramMediaPath,
  type LocalTelegramFileDeleter,
  type LocalTelegramFileReader,
} from "@planefs/core";

export const DEFAULT_TELEGRAM_LOCAL_CACHE_MAX_BYTES = 512 * 1024 * 1024; // 512 MiB cap
export const DEFAULT_TELEGRAM_LOCAL_CACHE_MAX_AGE_MS = 15 * 60 * 1000; // 15 minutes
export const DEFAULT_MIN_FREE_DISK_BYTES = 512 * 1024 * 1024; // 512 MiB safety floor

/**
 * Hardened local-disk reader for `telegram-bot-api --local` absolute `file_path` downloads.
 * Strictly canonicalizes and verifies the file resides inside an allowlisted directory before reading.
 */
export function createLocalTelegramFileReader(allowedRoots: string[]): LocalTelegramFileReader {
  return async (absPath, byteRange) => {
    if (!absPath.startsWith("/")) return null;
    let canonFile: string;
    try {
      canonFile = fs.realpathSync(absPath);
    } catch {
      return null;
    }

    let allowed = false;
    for (const root of allowedRoots) {
      try {
        const canonRoot = fs.realpathSync(root);
        if (canonFile === canonRoot || canonFile.startsWith(`${canonRoot}${path.sep}`)) {
          allowed = true;
          break;
        }
      } catch {
        // root dir may not exist on this host
      }
    }
    if (!allowed) return null;

    let stat: fs.Stats;
    try {
      stat = fs.statSync(canonFile);
      if (!stat.isFile()) return null;
    } catch {
      return null;
    }

    if (byteRange) {
      const start = Math.max(0, byteRange.start);
      const end = Math.min(stat.size - 1, byteRange.endInclusive);
      if (start > end || stat.size === 0) return new Uint8Array(0);
      const len = end - start + 1;
      const buf = Buffer.allocUnsafe(len);
      const fd = fs.openSync(canonFile, "r");
      try {
        let totalRead = 0;
        while (totalRead < len) {
          const n = fs.readSync(fd, buf, totalRead, len - totalRead, start + totalRead);
          if (n <= 0) break;
          totalRead += n;
        }
        return new Uint8Array(buf.buffer, buf.byteOffset, totalRead);
      } finally {
        fs.closeSync(fd);
      }
    }

    return new Uint8Array(fs.readFileSync(canonFile));
  };
}

/**
 * Hardened ephemeral local-disk deleter for `telegram-bot-api --local` downloaded media files.
 * Only unlinks regular files matching `isSafeEphemeralTelegramMediaPath` (e.g. `<root>/<bot>/documents/*`
 * or `<root>/tmp/*`), strictly refusing to touch TDLib session DBs (`td.binlog`, `*.sqlite*`).
 */
export function createLocalTelegramFileDeleter(allowedRoots: string[]): LocalTelegramFileDeleter {
  return async (absPath) => {
    if (!absPath.startsWith("/")) return false;
    let canonFile: string;
    try {
      canonFile = fs.realpathSync(absPath);
    } catch {
      return false;
    }

    let safe = false;
    for (const root of allowedRoots) {
      try {
        const canonRoot = fs.realpathSync(root);
        if (isSafeEphemeralTelegramMediaPath(canonRoot, canonFile)) {
          safe = true;
          break;
        }
      } catch {
        // root may not exist
      }
    }
    if (!safe) return false;

    try {
      const st = fs.statSync(canonFile);
      if (!st.isFile()) return false;
      fs.unlinkSync(canonFile);
      return true;
    } catch {
      return false;
    }
  };
}

export interface LocalMediaPruneOptions {
  maxBytes: number;
  maxAgeMs: number;
  minProtectAgeMs?: number;
}

export interface LocalMediaPruneReport {
  deletedFiles: number;
  freedBytes: number;
  remainingBytes: number;
}

function collectSafeTelegramMediaFiles(
  canonRoot: string,
  dir: string,
  out: Array<{ filePath: string; size: number; mtimeMs: number }>,
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectSafeTelegramMediaFiles(canonRoot, full, out);
    } else if (entry.isFile()) {
      let canonFile: string;
      try {
        canonFile = fs.realpathSync(full);
      } catch {
        continue;
      }
      if (!isSafeEphemeralTelegramMediaPath(canonRoot, canonFile)) continue;
      try {
        const st = fs.statSync(canonFile);
        if (st.isFile()) {
          out.push({ filePath: canonFile, size: st.size, mtimeMs: st.mtimeMs });
        }
      } catch {
        // ignore vanished file
      }
    }
  }
}

/**
 * Enforces both max-age and strict byte-size LRU caps on ephemeral `telegram-bot-api --local`
 * media/temp files across `allowedRoots` while NEVER touching TDLib session DBs (`td.binlog`, `*.sqlite*`).
 */
export function pruneLocalTelegramMediaCache(
  allowedRoots: string[],
  opts: LocalMediaPruneOptions,
): LocalMediaPruneReport {
  const now = Date.now();
  const maxBytes = Math.max(0, Math.floor(opts.maxBytes));
  const maxAgeMs = Math.max(0, Math.floor(opts.maxAgeMs));
  const minProtectAgeMs = Math.max(0, Math.floor(opts.minProtectAgeMs ?? 20_000));

  const files: Array<{ filePath: string; size: number; mtimeMs: number }> = [];
  const seenRoots = new Set<string>();

  for (const root of allowedRoots) {
    let canonRoot: string;
    try {
      canonRoot = fs.realpathSync(root);
    } catch {
      continue;
    }
    if (seenRoots.has(canonRoot)) continue;
    seenRoots.add(canonRoot);
    collectSafeTelegramMediaFiles(canonRoot, canonRoot, files);
  }

  files.sort((a, b) => a.mtimeMs - b.mtimeMs);

  let deletedFiles = 0;
  let freedBytes = 0;
  let totalKeptBytes = 0;
  const kept: Array<{ filePath: string; size: number; mtimeMs: number }> = [];

  for (const f of files) {
    const ageMs = Math.max(0, now - f.mtimeMs);
    if (ageMs >= minProtectAgeMs && ageMs >= maxAgeMs) {
      try {
        fs.unlinkSync(f.filePath);
        deletedFiles++;
        freedBytes += f.size;
        continue;
      } catch {
        // fall through to kept
      }
    }
    totalKeptBytes += f.size;
    kept.push(f);
  }

  if (totalKeptBytes > maxBytes) {
    for (const f of kept) {
      if (totalKeptBytes <= maxBytes) break;
      const ageMs = Math.max(0, now - f.mtimeMs);
      if (ageMs < minProtectAgeMs) continue;
      try {
        fs.unlinkSync(f.filePath);
        deletedFiles++;
        freedBytes += f.size;
        totalKeptBytes = Math.max(0, totalKeptBytes - f.size);
      } catch {
        // ignore EACCES/ENOENT
      }
    }
  }

  return { deletedFiles, freedBytes, remainingBytes: totalKeptBytes };
}

function collectAllRegularFiles(
  dir: string,
  out: Array<{ filePath: string; size: number; mtimeMs: number }>,
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectAllRegularFiles(full, out);
    } else if (entry.isFile()) {
      try {
        const st = fs.statSync(full);
        if (st.isFile()) {
          out.push({ filePath: full, size: st.size, mtimeMs: st.mtimeMs });
        }
      } catch {
        // ignore
      }
    }
  }
}

/** Enforces a hard LRU disk cap on `LOCAL_CACHE_DIR` by evicting oldest cache files first. */
export function pruneDirectoryToMaxBytes(baseDir: string, maxBytes: number): LocalMediaPruneReport {
  const cap = Math.max(0, Math.floor(maxBytes));
  const files: Array<{ filePath: string; size: number; mtimeMs: number }> = [];
  collectAllRegularFiles(baseDir, files);
  let totalBytes = files.reduce((acc, f) => acc + f.size, 0);
  if (totalBytes <= cap) {
    return { deletedFiles: 0, freedBytes: 0, remainingBytes: totalBytes };
  }
  files.sort((a, b) => a.mtimeMs - b.mtimeMs);
  let deletedFiles = 0;
  let freedBytes = 0;
  for (const f of files) {
    if (totalBytes <= cap) break;
    try {
      fs.unlinkSync(f.filePath);
      deletedFiles++;
      freedBytes += f.size;
      totalBytes = Math.max(0, totalBytes - f.size);
    } catch {
      // ignore
    }
  }
  return { deletedFiles, freedBytes, remainingBytes: totalBytes };
}

/** Returns available free disk bytes for the filesystem containing `targetPath`, or null if unsupported. */
export function getAvailableDiskBytes(targetPath: string): number | null {
  try {
    const statfs = (fs as unknown as { statfsSync?: (p: string) => { bavail: number | bigint; bsize: number | bigint } })
      .statfsSync;
    if (typeof statfs !== "function") return null;
    const probePath = fs.existsSync(targetPath) ? targetPath : path.dirname(targetPath);
    const st = statfs(probePath);
    const free = Number(st.bavail) * Number(st.bsize);
    return Number.isFinite(free) && free >= 0 ? free : null;
  } catch {
    return null;
  }
}
