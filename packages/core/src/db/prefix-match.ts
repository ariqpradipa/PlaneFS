// Cross-dialect exact, case-sensitive SQL prefix & substring matchers + Cloudflare D1 batching helpers.
//
// CRITICAL CLOUDFLARE D1 CONSTRAINTS (verified in production):
// 1. D1 enforces a hard 50-byte cap on `LIKE` pattern length (`SQLITE_ERROR: LIKE or GLOB pattern too complex`).
//    Therefore BOTH `sqlPrefixMatch` AND `sqlContainsInsensitive` strictly avoid `LIKE` completely!
//    - `sqlPrefixMatch` uses B-tree lexicographical range bounds (`col >= prefix AND col < nextLexPrefix(prefix)`)
//      paired with `substr(col, 1, codePointLen) = prefix` — O(log N + K) index range scan, 100% case-sensitive,
//      immune to metacharacters (`_`, `%`, `!`, `:`), and works for arbitrary prefix lengths (50..4096+ bytes!).
//    - `sqlContainsInsensitive` uses `instr(LOWER(COALESCE(col, '')), lowerTerm) > 0` — arbitrary term length,
//      zero metacharacter escaping bugs!
// 2. D1 enforces a hard 100 bound-parameter limit per SQL query (much lower than local SQLite's 999).
//    Every dynamic `IN (...)` query must be chunked with `chunkForD1In(items, D1_SAFE_IN_BATCH)`.

import { and, sql, type SQL } from "drizzle-orm";

/** Max items per SQL `IN (...)` clause so total bound params stay strictly below Cloudflare D1's 100-param cap. */
export const D1_SAFE_IN_BATCH = 50;

/** Splits an array into D1-safe slices of at most `batchSize` items (default 50). */
export function chunkForD1In<T>(items: readonly T[], batchSize = D1_SAFE_IN_BATCH): T[][] {
  if (items.length === 0) return [];
  const step = Math.max(1, Math.floor(batchSize));
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += step) {
    out.push(items.slice(i, i + step));
  }
  return out;
}

/**
 * Computes the strict lexicographical exclusive upper bound for UTF-8 / Unicode code-point prefix
 * range scans (`column >= prefix AND column < nextLexPrefix(prefix)`).
 * Skips invalid UTF-16 surrogate scalar range (`0xD800..0xDFFF`) and returns `null` only if every
 * code point in `prefix` is `U+10FFFF` (in which case no strictly greater prefix exists).
 */
export function nextLexPrefix(prefix: string): string | null {
  const chars = Array.from(prefix);
  for (let i = chars.length - 1; i >= 0; i--) {
    const cp = chars[i]!.codePointAt(0)!;
    if (cp < 0x10ffff) {
      const nextCp = cp === 0xd7ff ? 0xe000 : cp + 1;
      return chars.slice(0, i).join("") + String.fromCodePoint(nextCp);
    }
  }
  return null;
}

/**
 * Matches rows where `column` starts with `prefix` (exact, case-sensitive, arbitrary length,
 * metacharacter-safe, and 100% immune to Cloudflare D1's 50-byte `LIKE` pattern limit).
 */
export function sqlPrefixMatch(column: unknown, prefix: string): SQL {
  if (!prefix) {
    return sql`1 = 1`;
  }
  // SQLite, D1 & PostgreSQL substr() count Unicode code points, not UTF-16 code units!
  const codePointLen = Array.from(prefix).length;
  const upper = nextLexPrefix(prefix);
  if (upper !== null) {
    return and(
      sql`${column} >= ${prefix}`,
      sql`${column} < ${upper}`,
      sql`substr(${column}, 1, ${codePointLen}) = ${prefix}`,
    )!;
  }
  return and(
    sql`${column} >= ${prefix}`,
    sql`substr(${column}, 1, ${codePointLen}) = ${prefix}`,
  )!;
}

/**
 * Case-insensitive substring matcher (`instr(LOWER(COALESCE(col, '')), lowerTerm) > 0`).
 * Immune to Cloudflare D1's 50-byte `LIKE` limit and metacharacters (`_`, `%`, `!`).
 */
export function sqlContainsInsensitive(column: unknown, term: string): SQL {
  const lower = term.toLowerCase();
  if (!lower) {
    return sql`1 = 1`;
  }
  return sql`instr(LOWER(COALESCE(${column}, '')), ${lower}) > 0`;
}
