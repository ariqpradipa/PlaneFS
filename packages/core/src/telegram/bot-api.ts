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

export class BotApiTransport implements TelegramTransport {
  readonly kind: "bot_api" | "local_bot_api";
  readonly maxChunkBytes: number;
  readonly supportsRangeSeek = false;
  readonly supportsCrossBotRead = false;
  private readonly apiBaseUrl: string;

  constructor(options?: { apiBaseUrl?: string; isLocalBotApi?: boolean }) {
    this.apiBaseUrl = (options?.apiBaseUrl ?? "https://api.telegram.org").replace(/\/$/, "");
    this.kind = options?.isLocalBotApi ? "local_bot_api" : "bot_api";
    // Cloud Bot API: 16 MiB plaintext stays safely beneath 20 MB getFile download limit (even with PFENC1 tags)
    // Local Bot API Server: supports up to 2,000 MB!
    this.maxChunkBytes = options?.isLocalBotApi ? 256 * 1024 * 1024 : 16 * 1024 * 1024;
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

    const fetchWithPath = async (fp: string): Promise<Response> => {
      const fileUrl = `${this.apiBaseUrl}/file/bot${params.bot.token}/${fp}`;
      return await fetch(fileUrl);
    };

    if (!filePath) {
      const resolved = await this.resolveFilePath(params.bot, params.botFileId);
      filePath = resolved.filePath;
      await params.onFilePathRefreshed?.(resolved.filePath, resolved.expiresAt);
    }

    let fileResp = await fetchWithPath(filePath);
    // If cached file_path expired early, refresh once cleanly
    if (!fileResp.ok && (fileResp.status === 404 || fileResp.status === 400) && params.cachedFilePath) {
      const resolved = await this.resolveFilePath(params.bot, params.botFileId);
      filePath = resolved.filePath;
      await params.onFilePathRefreshed?.(resolved.filePath, resolved.expiresAt);
      fileResp = await fetchWithPath(filePath);
    }

    if (fileResp.status === 429) {
      const retryAfter = Number(fileResp.headers.get("retry-after") || "5");
      throw new TelegramFloodWaitError(retryAfter, params.bot.id);
    }
    if (!fileResp.ok) {
      throw new Error(`Telegram file download failed (${fileResp.status}): ${fileResp.statusText}`);
    }

    const buf = new Uint8Array(await fileResp.arrayBuffer());
    if (params.byteRange) {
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
