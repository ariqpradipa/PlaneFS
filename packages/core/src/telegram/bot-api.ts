// Production Telegram Cloud Bot API (and compatible Local Bot API) HTTPS Transport
// Works natively on Cloudflare Workers Free (0 extra servers, ~0ms JS CPU) and Bun Docker!
import { randomBytes, sha256Hex } from "../crypto/hash.js";
import {
  type BotProbeResult,
  type ChannelProbeResult,
  type DecryptedBot,
  type DownloadChunkParams,
  type StorageChannelInfo,
  TelegramFloodWaitError,
  type TelegramTransport,
  type UploadedChunkReceipt,
} from "./types.js";

const FILE_PATH_CACHE_TTL_MS = 45 * 60 * 1000; // 45 min (Telegram guarantees >= 60 min)

export const PUBLIC_BOT_API_MAX_CHUNK_BYTES = 16 * 1024 * 1024; // 16 MiB plaintext stays safely under Telegram's 20 MiB getFile cap
export const PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT = 20 * 1024 * 1024; // Hard Telegram Cloud Bot API getFile ceiling
export const DEFAULT_LOCAL_BOT_API_CHUNK_BYTES = 64 * 1024 * 1024; // 64 MiB balanced default for Local Bot API Server
export const MAX_LOCAL_BOT_API_CHUNK_BYTES = 512 * 1024 * 1024; // 512 MiB practical in-memory chunk ceiling

/**
 * Returns true when `apiBaseUrl` points at Telegram's public Cloud Bot API (`https://api.telegram.org`)
 * which enforces 20 MiB getFile downloads and 50 MiB sendDocument uploads.
 */
export function isPublicTelegramApiBase(apiBaseUrl?: string | null): boolean {
  const raw = (apiBaseUrl ?? "").trim();
  if (!raw) return true;
  try {
    const host = new URL(raw).hostname.toLowerCase();
    return host === "api.telegram.org" || host.endsWith(".api.telegram.org");
  } catch {
    return raw.toLowerCase().includes("api.telegram.org");
  }
}

/**
 * Computes a guaranteed-safe Telegram chunk size in bytes:
 * - Public Cloud Bot API (`api.telegram.org`): strictly clamped to <= 16 MiB (so PFENC1 stays < 20 MiB).
 * - Local Telegram Bot API Server: defaults to 64 MiB, or honors `requestedMaxChunkBytes` up to `maxBodyBytes`.
 */
export function resolveTelegramMaxChunkBytes(opts?: {
  apiBaseUrl?: string | null;
  isLocalBotApi?: boolean;
  requestedMaxChunkBytes?: number | null;
  maxBodyBytes?: number | null;
}): number {
  const isLocal =
    typeof opts?.isLocalBotApi === "boolean"
      ? opts.isLocalBotApi
      : !isPublicTelegramApiBase(opts?.apiBaseUrl);

  const requested =
    typeof opts?.requestedMaxChunkBytes === "number" &&
    Number.isFinite(opts.requestedMaxChunkBytes) &&
    opts.requestedMaxChunkBytes > 0
      ? Math.floor(opts.requestedMaxChunkBytes)
      : null;

  if (!isLocal) {
    const cap = PUBLIC_BOT_API_MAX_CHUNK_BYTES;
    return requested ? Math.max(64 * 1024, Math.min(requested, cap)) : cap;
  }

  const bodyCap =
    typeof opts?.maxBodyBytes === "number" && Number.isFinite(opts.maxBodyBytes) && opts.maxBodyBytes > 0
      ? Math.floor(opts.maxBodyBytes)
      : MAX_LOCAL_BOT_API_CHUNK_BYTES;
  // Leave headroom for PFENC1 framing overhead + HTTP multipart envelope inside maxBodyBytes
  const safeLocalCeiling = Math.max(
    PUBLIC_BOT_API_MAX_CHUNK_BYTES,
    Math.min(MAX_LOCAL_BOT_API_CHUNK_BYTES, Math.floor(bodyCap * 0.95)),
  );
  const desired = requested ?? DEFAULT_LOCAL_BOT_API_CHUNK_BYTES;
  return Math.max(64 * 1024, Math.min(desired, safeLocalCeiling));
}

export type LocalTelegramFileReader = (
  absFilePath: string,
  byteRange?: { start: number; endInclusive: number },
) => Promise<Uint8Array | null>;

/** Safely unlinks an ephemeral local media file written by `telegram-bot-api --local` after reading. */
export type LocalTelegramFileDeleter = (absFilePath: string) => Promise<boolean>;

export interface BotApiTransportOptions {
  apiBaseUrl?: string;
  isLocalBotApi?: boolean;
  maxChunkBytes?: number;
  /** Optional safe local-disk reader for `telegram-bot-api --local` absolute `file_path` downloads (self-hosted only). */
  readLocalFile?: LocalTelegramFileReader;
  /** Optional safe local-disk deleter for immediate post-read ephemeral cleanup during migrations/scrubs. */
  deleteLocalFile?: LocalTelegramFileDeleter;
}

interface TgApiResponse<T> {
  ok: boolean;
  result?: T;
  error_code?: number;
  description?: string;
  parameters?: {
    retry_after?: number;
    migrate_to_chat_id?: number;
  };
}

export interface BotCloudLogOutResult {
  ok: boolean;
  detail: string;
}

/**
 * Calls Telegram Cloud Bot API `logOut` (`https://api.telegram.org/bot<TOKEN>/logOut`),
 * required by Telegram before connecting an existing bot token to a self-hosted Local Bot API Server.
 * Note: Telegram enforces a 10-minute cooldown before the bot can log back into public api.telegram.org.
 */
export async function logOutFromCloudBotApi(
  token: string,
  cloudApiBase = "https://api.telegram.org",
): Promise<BotCloudLogOutResult> {
  const cleanToken = token.trim().replace(/^bot(?=\d+:)/i, "");
  if (!cleanToken) {
    return { ok: false, detail: "Empty bot token" };
  }
  const base = cloudApiBase.replace(/\/$/, "");
  try {
    const resp = await fetch(`${base}/bot${cleanToken}/logOut`, { method: "POST" });
    const payload = (await resp.json().catch(() => null)) as TgApiResponse<boolean> | null;
    if (resp.ok && payload?.ok) {
      return { ok: true, detail: "Logged out from Telegram Cloud Bot API (ready for Local Bot API Server)" };
    }
    return {
      ok: false,
      detail: payload?.description ?? `HTTP ${resp.status} ${resp.statusText}`,
    };
  } catch (err) {
    return {
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

export class BotApiTransport implements TelegramTransport {
  readonly kind: "bot_api" | "local_bot_api";
  readonly maxChunkBytes: number;
  readonly supportsRangeSeek: boolean;
  readonly supportsCrossBotRead = false;
  private readonly apiBaseUrl: string;
  private readonly readLocalFile?: LocalTelegramFileReader;
  private readonly deleteLocalFile?: LocalTelegramFileDeleter;

  constructor(options?: BotApiTransportOptions) {
    this.apiBaseUrl = (options?.apiBaseUrl?.trim() || "https://api.telegram.org").replace(/\/$/, "");
    const isLocal =
      typeof options?.isLocalBotApi === "boolean"
        ? options.isLocalBotApi
        : !isPublicTelegramApiBase(this.apiBaseUrl);
    this.kind = isLocal ? "local_bot_api" : "bot_api";
    this.readLocalFile = isLocal ? options?.readLocalFile : undefined;
    this.deleteLocalFile = isLocal ? options?.deleteLocalFile : undefined;
    // Enable partial range-seeking when a local-disk reader is attached to a Local Bot API Server
    this.supportsRangeSeek = Boolean(this.readLocalFile);
    this.maxChunkBytes = resolveTelegramMaxChunkBytes({
      apiBaseUrl: this.apiBaseUrl,
      isLocalBotApi: isLocal,
      requestedMaxChunkBytes: options?.maxChunkBytes,
    });
  }

  /**
   * Probes reachability of a Local Telegram Bot API Server (`telegram-bot-api`).
   * Unlike `planefs-engine`, `telegram-bot-api` has no `/health` route — calling `/bot0:probe/getMe`
   * returns a valid Telegram JSON envelope (`ok: false, error_code: 401/404`), proving the server is live!
   */
  async checkHealth(): Promise<{ ok: boolean; latencyMs: number; version?: string; error?: string }> {
    const start = Date.now();
    try {
      const resp = await fetch(`${this.apiBaseUrl}/bot0:planefs_probe/getMe`);
      const latencyMs = Date.now() - start;
      const payload = (await resp.json().catch(() => null)) as TgApiResponse<unknown> | null;
      if (payload && typeof payload.ok === "boolean") {
        return {
          ok: true,
          latencyMs,
          version: this.kind === "local_bot_api" ? "telegram-bot-api-local" : "telegram-bot-api",
        };
      }
      if (resp.ok) {
        return { ok: true, latencyMs, version: "telegram-bot-api" };
      }
      return { ok: false, latencyMs, error: `Unexpected HTTP ${resp.status} from ${this.apiBaseUrl}` };
    } catch (err) {
      return {
        ok: false,
        latencyMs: Date.now() - start,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private handleTgError(resp: Response, payload: TgApiResponse<unknown>, botId?: string): never {
    if (resp.status === 429 || payload.error_code === 429) {
      const retryAfter = payload.parameters?.retry_after ?? Number(resp.headers.get("retry-after") || "5");
      throw new TelegramFloodWaitError(retryAfter, botId, payload.description);
    }
    throw new Error(`Telegram Bot API error (${payload.error_code ?? resp.status}): ${payload.description ?? resp.statusText}`);
  }

  async uploadChunk(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    data: Uint8Array;
    obfuscatedFilename: string;
  }): Promise<UploadedChunkReceipt> {
    if (this.kind === "bot_api" && params.data.length > PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT) {
      throw new Error(
        `Refusing to upload ${params.data.length}-byte chunk to public api.telegram.org: exceeds Telegram's 20 MiB getFile download ceiling. Cap chunk size to 16 MiB or configure a Local Telegram Bot API Server.`,
      );
    }

    const form = new FormData();
    form.set("chat_id", params.channel.chatId);
    form.set("disable_notification", "true");
    form.set(
      "document",
      new Blob([params.data.slice().buffer as ArrayBuffer], { type: "application/octet-stream" }),
      params.obfuscatedFilename,
    );

    const url = `${this.apiBaseUrl}/bot${params.bot.token}/sendDocument`;
    const resp = await fetch(url, { method: "POST", body: form });
    const payload = (await resp.json()) as TgApiResponse<{
      message_id: number;
      document?: { file_id: string; file_unique_id: string; file_size?: number };
    }>;

    if (!resp.ok || !payload.ok || !payload.result?.document) {
      this.handleTgError(resp, payload, params.bot.id);
    }

    return {
      channelId: params.channel.id,
      messageId: payload.result.message_id,
      botId: params.bot.id,
      botFileId: payload.result.document.file_id,
      fileUniqueId: payload.result.document.file_unique_id,
    };
  }

  private async resolveFilePath(bot: DecryptedBot, fileId: string): Promise<{ filePath: string; expiresAt: number }> {
    const url = `${this.apiBaseUrl}/bot${bot.token}/getFile?file_id=${encodeURIComponent(fileId)}`;
    const resp = await fetch(url);
    const payload = (await resp.json()) as TgApiResponse<{ file_path?: string }>;
    if (!resp.ok || !payload.ok || !payload.result?.file_path) {
      this.handleTgError(resp, payload, bot.id);
    }
    return {
      filePath: payload.result.file_path,
      expiresAt: Date.now() + FILE_PATH_CACHE_TTL_MS,
    };
  }

  async downloadChunk(params: DownloadChunkParams): Promise<Uint8Array> {
    const now = Date.now();
    let filePath =
      params.cachedFilePath && params.filePathExpiresAt && params.filePathExpiresAt > now
        ? params.cachedFilePath
        : null;

    const tryReadLocalDisk = async (fp: string): Promise<Uint8Array | null> => {
      if (this.kind !== "local_bot_api" || !this.readLocalFile || !fp.startsWith("/")) {
        return null;
      }
      const bytes = await this.readLocalFile(fp, params.byteRange);
      if (bytes !== null && params.ephemeralLocalRead && this.deleteLocalFile) {
        try {
          const removed = await this.deleteLocalFile(fp);
          if (removed) {
            await params.onFilePathCleared?.();
          }
        } catch {
          // Non-fatal: periodic/GC pruner will reclaim the file if unlink is restricted (e.g. :ro mount)
        }
      }
      return bytes;
    };

    const fetchWithPath = async (fp: string): Promise<Response> => {
      const cleanPath = fp.replace(/^\/+/, "");
      const fileUrl = `${this.apiBaseUrl}/file/bot${params.bot.token}/${cleanPath}`;
      const headers = params.byteRange
        ? { range: `bytes=${params.byteRange.start}-${params.byteRange.endInclusive}` }
        : undefined;
      return await fetch(fileUrl, headers ? { headers } : undefined);
    };

    if (!filePath) {
      const resolved = await this.resolveFilePath(params.bot, params.botFileId);
      filePath = resolved.filePath;
      if (!params.ephemeralLocalRead) {
        await params.onFilePathRefreshed?.(resolved.filePath, resolved.expiresAt);
      }
    }

    // Native `telegram-bot-api --local` fast path: read absolute path straight from shared local disk (0 HTTP overhead!)
    const localBytes = await tryReadLocalDisk(filePath);
    if (localBytes !== null) {
      return localBytes;
    }

    // If cached local path was evicted/cleaned up on disk, refresh getFile once to trigger TDLib re-download
    if (this.kind === "local_bot_api" && filePath.startsWith("/") && params.cachedFilePath) {
      const resolved = await this.resolveFilePath(params.bot, params.botFileId);
      filePath = resolved.filePath;
      if (!params.ephemeralLocalRead) {
        await params.onFilePathRefreshed?.(resolved.filePath, resolved.expiresAt);
      }
      const retriedLocal = await tryReadLocalDisk(filePath);
      if (retriedLocal !== null) {
        return retriedLocal;
      }
    }

    let fileResp = await fetchWithPath(filePath);
    // If cached file_path expired early, refresh once cleanly
    if (!fileResp.ok && (fileResp.status === 404 || fileResp.status === 400) && params.cachedFilePath) {
      const resolved = await this.resolveFilePath(params.bot, params.botFileId);
      filePath = resolved.filePath;
      if (!params.ephemeralLocalRead) {
        await params.onFilePathRefreshed?.(resolved.filePath, resolved.expiresAt);
      }
      const refreshedLocal = await tryReadLocalDisk(filePath);
      if (refreshedLocal !== null) {
        return refreshedLocal;
      }
      fileResp = await fetchWithPath(filePath);
    }

    if (fileResp.status === 429) {
      const retryAfter = Number(fileResp.headers.get("retry-after") || "5");
      throw new TelegramFloodWaitError(retryAfter, params.bot.id);
    }
    if (!fileResp.ok && fileResp.status !== 206) {
      if (this.kind === "local_bot_api" && filePath.startsWith("/") && fileResp.status === 404) {
        throw new Error(
          `Local Telegram Bot API returned absolute path "${filePath}" which is not served over HTTP (/file/bot...) and was not readable under TELEGRAM_LOCAL_FILES_DIR. Share the telegram-bot-api data directory with PlaneFS or enable an HTTP file server.`,
        );
      }
      throw new Error(`Telegram file download failed (${fileResp.status}): ${fileResp.statusText}`);
    }

    const buf = new Uint8Array(await fileResp.arrayBuffer());
    if (params.byteRange && fileResp.status !== 206) {
      return buf.subarray(params.byteRange.start, params.byteRange.endInclusive + 1);
    }
    return buf;
  }

  async deleteMessage(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    messageId: number;
  }): Promise<boolean> {
    const url = `${this.apiBaseUrl}/bot${params.bot.token}/deleteMessage`;
    const resp = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chat_id: params.channel.chatId,
        message_id: params.messageId,
      }),
    });
    const payload = (await resp.json()) as TgApiResponse<boolean>;
    if (resp.status === 429 || payload.error_code === 429) {
      this.handleTgError(resp, payload, params.bot.id);
    }
    return Boolean(payload.ok);
  }

  async pinMessage(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    messageId: number;
  }): Promise<boolean> {
    const url = `${this.apiBaseUrl}/bot${params.bot.token}/pinChatMessage`;
    const resp = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chat_id: params.channel.chatId,
        message_id: params.messageId,
        disable_notification: true,
      }),
    });
    const payload = (await resp.json()) as TgApiResponse<boolean>;
    return Boolean(payload.ok);
  }

  async testBot(token: string): Promise<BotProbeResult> {
    const start = Date.now();
    const cleanToken = token.trim().replace(/^bot(?=\d+:)/i, "");
    try {
      const resp = await fetch(`${this.apiBaseUrl}/bot${cleanToken}/getMe`);
      const payload = (await resp.json()) as TgApiResponse<{
        id: number;
        username?: string;
        first_name?: string;
      }>;
      const latencyMs = Date.now() - start;
      if (!resp.ok || !payload.ok || !payload.result) {
        return { ok: false, latencyMs, error: payload.description ?? `HTTP ${resp.status}` };
      }
      return {
        ok: true,
        botId: String(payload.result.id),
        username: payload.result.username ?? `bot_${payload.result.id}`,
        firstName: payload.result.first_name,
        latencyMs,
      };
    } catch (err) {
      return { ok: false, latencyMs: Date.now() - start, error: err instanceof Error ? err.message : String(err) };
    }
  }

  async probeChannel(bot: DecryptedBot, channel: StorageChannelInfo): Promise<ChannelProbeResult> {
    const steps: ChannelProbeResult["steps"] = [];

    // 1. Verify bot identity
    const t0 = Date.now();
    const botCheck = await this.testBot(bot.token);
    steps.push({
      name: "Verify Bot Admin Credentials",
      ok: botCheck.ok,
      latencyMs: Date.now() - t0,
      detail: botCheck.ok ? `@${botCheck.username} authenticated` : (botCheck.error ?? "Bot check failed"),
    });
    if (!botCheck.ok) return { ok: false, steps };

    // 2. Upload 4 KiB probe chunk
    const probeBytes = randomBytes(4096);
    const expectedHash = await sha256Hex(probeBytes);
    const t1 = Date.now();
    let receipt: UploadedChunkReceipt;
    try {
      receipt = await this.uploadChunk({
        bot,
        channel,
        data: probeBytes,
        obfuscatedFilename: `probe_${expectedHash.slice(0, 12)}.bin`,
      });
      steps.push({
        name: "Upload 4 KiB Encrypted Probe Chunk",
        ok: true,
        latencyMs: Date.now() - t1,
        detail: `Stored as Telegram Message #${receipt.messageId}`,
      });
    } catch (err) {
      steps.push({
        name: "Upload 4 KiB Encrypted Probe Chunk",
        ok: false,
        latencyMs: Date.now() - t1,
        detail: err instanceof Error ? err.message : String(err),
      });
      return { ok: false, steps };
    }

    // 3. Read back & verify SHA-256
    const t2 = Date.now();
    try {
      const fetched = await this.downloadChunk({
        bot,
        channel,
        messageId: receipt.messageId,
        botFileId: receipt.botFileId,
      });
      const actualHash = await sha256Hex(fetched);
      const match = actualHash === expectedHash;
      steps.push({
        name: "Read & Verify SHA-256 Integrity",
        ok: match,
        latencyMs: Date.now() - t2,
        detail: match ? `SHA-256 matched (${actualHash.slice(0, 16)}...)` : "Checksum mismatch!",
      });
      if (!match) return { ok: false, steps };
    } catch (err) {
      steps.push({
        name: "Read & Verify SHA-256 Integrity",
        ok: false,
        latencyMs: Date.now() - t2,
        detail: err instanceof Error ? err.message : String(err),
      });
      return { ok: false, steps };
    }

    // 4. Clean up probe message
    const t3 = Date.now();
    const deleted = await this.deleteMessage({ bot, channel, messageId: receipt.messageId });
    steps.push({
      name: "Delete Probe Message",
      ok: deleted,
      latencyMs: Date.now() - t3,
      detail: deleted ? `Cleaned up Message #${receipt.messageId}` : "Could not delete probe message (check can_delete_messages admin right)",
    });

    return { ok: steps.every((s) => s.ok), steps };
  }
}
