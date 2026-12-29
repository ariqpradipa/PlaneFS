// Pure, runtime-agnostic path safety classifier for `telegram-bot-api --local` ephemeral media/temp files.
// Guarantees PlaneFS ONLY ever deletes transient media/temp files and NEVER touches TDLib session DBs
// (td.binlog, db.sqlite, etc.) directly under `<root>/<bot_token>/`.

export const SAFE_TELEGRAM_BOT_MEDIA_SUBDIRS = new Set([
  "documents",
  "temp",
  "videos",
  "photos",
  "audio",
  "voice",
  "animations",
  "stickers",
  "video_notes",
  "thumbnails",
]);

export const SAFE_TELEGRAM_ROOT_TEMP_SUBDIRS = new Set(["tmp", "temp"]);

/**
 * Given a canonicalized allowlisted root (e.g. `/var/lib/planefs/telegram-bot-api`) and a
 * canonicalized regular file path inside it, returns `true` ONLY when the file resides inside:
 *   1. `<root>/tmp/...` or `<root>/temp/...` (depth >= 2), OR
 *   2. `<root>/<bot_dir>/<safe_media_subdir>/...` (depth >= 3, e.g. `<root>/12345:ABC/documents/file_9.bin`).
 *
 * Strictly returns `false` for files at `<root>/<file>` or `<root>/<bot_dir>/<file>` (such as
 * `td.binlog`, `db.sqlite`, `db.sqlite-wal`), path traversals, or paths outside `canonRoot`.
 */
export function isSafeEphemeralTelegramMediaPath(canonRoot: string, canonFile: string): boolean {
  const normRoot = canonRoot.replace(/\/+$/, "");
  if (!normRoot || !canonFile.startsWith(`${normRoot}/`)) {
    return false;
  }
  const rel = canonFile.slice(normRoot.length + 1);
  if (!rel) return false;
  const parts = rel.split("/").filter(Boolean);
  if (parts.some((p) => p === "." || p === "..")) {
    return false;
  }

  // Case A: `<root>/tmp/<file...>` or `<root>/temp/<file...>`
  if (parts.length >= 2 && SAFE_TELEGRAM_ROOT_TEMP_SUBDIRS.has(parts[0]!.toLowerCase())) {
    return true;
  }

  // Case B: `<root>/<bot_dir>/<media_subdir>/<file...>`
  if (parts.length >= 3 && SAFE_TELEGRAM_BOT_MEDIA_SUBDIRS.has(parts[1]!.toLowerCase())) {
    return true;
  }

  return false;
}
