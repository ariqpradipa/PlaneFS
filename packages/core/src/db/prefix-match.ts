// Cross-dialect exact, case-sensitive SQL prefix matcher for SQLite, Cloudflare D1, and PostgreSQL.
// SQLite / D1 do NOT define a default LIKE escape character (so escaping `_` as `\_` without an explicit
// `ESCAPE` clause causes SQLite to look for a literal backslash and return 0 rows!), AND SQLite `LIKE`
// is ASCII case-insensitive by default while S3, WebDAV, FUSE, NFS, and SMB keys are case-sensitive.

import { and, sql, type SQL } from "drizzle-orm";

/**
 * Matches rows where `column` starts with `prefix` (exact, case-sensitive, metacharacter-safe).
 *
 * Uses `LIKE ... ESCAPE '!'` (portable across SQLite, Cloudflare D1, and PostgreSQL with zero
 * backslash-escaping ambiguity) paired with `substr(column, 1, codePointLen) = prefix` so ASCII
 * case differences (`Dir_a/` vs `dir_a/`) never cross-match on SQLite.
 */
export function sqlPrefixMatch(column: unknown, prefix: string): SQL {
  const escaped = prefix.replace(/[!%_]/g, "!$&");
  // SQLite & PostgreSQL substr() count Unicode code points, not UTF-16 code units!
  const codePointLen = Array.from(prefix).length;
  return and(
    sql`${column} LIKE ${`${escaped}%`} ESCAPE '!'`,
    sql`substr(${column}, 1, ${codePointLen}) = ${prefix}`,
  )!;
}

/**
 * Portable case-insensitive substring matcher (`LOWER(COALESCE(col, '')) LIKE '%term%' ESCAPE '!'`).
 * Safely escapes `!`, `%`, and `_` across SQLite, Cloudflare D1, and PostgreSQL.
 */
export function sqlContainsInsensitive(column: unknown, term: string): SQL {
  const escaped = term.toLowerCase().replace(/[!%_]/g, "!$&");
  return sql`LOWER(COALESCE(${column}, '')) LIKE ${`%${escaped}%`} ESCAPE '!'`;
}
