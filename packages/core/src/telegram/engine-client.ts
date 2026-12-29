// Transport client for the Rust `planefs-engine` sidecar / Cloudflare Paid Container / External VPS Processor (via cloudflared Tunnel)
// Authenticates automatically with Better Auth short-lived JWKS JWTs + optional Cloudflare Access Service Tokens.
import { randomBytes, sha256Hex } from "../crypto/hash.js";
import { PUBLIC_BOT_API_MAX_CHUNK_BYTES } from "./bot-api.js";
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

export interface EngineEndpointConfig {
  baseUrl: string;
  /** Optional custom fetch (e.g. Cloudflare Container `container.getTcpPort(8080).fetch`) */
  fetcher?: typeof fetch;
  /** Optional short-lived Better Auth JWT generator */
  getAuthToken?: () => Promise<string | null>;
  cfAccessClientId?: string | null;
  cfAccessClientSecret?: string | null;
  maxChunkBytes?: number;
}

export class RustEngineTransport implements TelegramTransport {
  readonly kind = "mtproto_engine" as const;
  readonly maxChunkBytes: number;
  readonly supportsRangeSeek = true;
  readonly supportsCrossBotRead = true;
  private readonly baseUrl: string;
  private readonly fetcher: typeof fetch;
  private readonly cfg: EngineEndpointConfig;

  constructor(cfg: EngineEndpointConfig) {
    this.cfg = cfg;
    this.baseUrl = cfg.baseUrl.replace(/\/$/, "");
    this.fetcher = cfg.fetcher ?? fetch;
    // Fail-safe default: 16 MiB stays strictly beneath public api.telegram.org's 20 MiB getFile cap!
    // Larger chunks (e.g. 64–512 MiB) are enabled explicitly when backed by a Local Telegram Bot API Server.
    this.maxChunkBytes =
      typeof cfg.maxChunkBytes === "number" && Number.isFinite(cfg.maxChunkBytes) && cfg.maxChunkBytes > 0
        ? Math.max(64 * 1024, Math.floor(cfg.maxChunkBytes))
        : PUBLIC_BOT_API_MAX_CHUNK_BYTES;
  }

  hasAuthTokenProvider(): boolean {
    return typeof this.cfg.getAuthToken === "function";
  }

  setAuthTokenProvider(provider: () => Promise<string | null>): void {
    this.cfg.getAuthToken = provider;
  }

  private async buildHeaders(extra?: Record<string, string>): Promise<Headers> {
    const headers = new Headers(extra);
    if (this.cfg.getAuthToken) {
      const token = await this.cfg.getAuthToken();
      if (token) headers.set("authorization", `Bearer ${token}`);
    }
    if (this.cfg.cfAccessClientId && this.cfg.cfAccessClientSecret) {
      headers.set("CF-Access-Client-Id", this.cfg.cfAccessClientId);
      headers.set("CF-Access-Client-Secret", this.cfg.cfAccessClientSecret);
    }
    return headers;
  }

  async checkHealth(): Promise<{ ok: boolean; latencyMs: number; version?: string; capabilities?: Record<string, unknown>; error?: string }> {
    const start = Date.now();
    try {
      const headers = await this.buildHeaders();
      const resp = await this.fetcher(`${this.baseUrl}/health`, { headers });
      const latencyMs = Date.now() - start;
      if (!resp.ok) {
        return { ok: false, latencyMs, error: `HTTP ${resp.status}` };
      }
      const data = (await resp.json()) as { version?: string; capabilities?: Record<string, unknown> };
      return { ok: true, latencyMs, version: data.version, capabilities: data.capabilities };
    } catch (err) {
      return { ok: false, latencyMs: Date.now() - start, error: err instanceof Error ? err.message : String(err) };
    }
  }

  async uploadChunk(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    data: Uint8Array;
    obfuscatedFilename: string;
  }): Promise<UploadedChunkReceipt> {
    const headers = await this.buildHeaders({
      "content-type": "application/octet-stream",
      "x-planefs-bot-token": params.bot.token,
      "x-planefs-bot-id": params.bot.id,
      "x-planefs-chat-id": params.channel.chatId,
      "x-planefs-filename": params.obfuscatedFilename,
    });
    const resp = await this.fetcher(`${this.baseUrl}/v1/chunks`, {
      method: "PUT",
      headers,
      body: params.data.slice().buffer as ArrayBuffer,
    });

    if (resp.status === 429) {
      const retryAfter = Number(resp.headers.get("retry-after") || "5");
      throw new TelegramFloodWaitError(retryAfter, params.bot.id);
    }
    if (!resp.ok) {
      throw new Error(`planefs-engine upload failed (${resp.status}): ${await resp.text()}`);
    }

    const receipt = (await resp.json()) as {
      message_id: number;
      file_id: string;
      file_unique_id: string;
      dc_id?: number;
    };
    return {
      channelId: params.channel.id,
      messageId: receipt.message_id,
      botId: params.bot.id,
      botFileId: receipt.file_id,
      fileUniqueId: receipt.file_unique_id,
      dcId: receipt.dc_id,
    };
  }

  async downloadChunk(params: DownloadChunkParams): Promise<Uint8Array> {
    const extra: Record<string, string> = {
      "x-planefs-bot-token": params.bot.token,
      "x-planefs-chat-id": params.channel.chatId,
      "x-planefs-file-id": params.botFileId,
    };
    if (params.byteRange) {
      extra["range"] = `bytes=${params.byteRange.start}-${params.byteRange.endInclusive}`;
    }
    if (params.ephemeralLocalRead) {
      extra["x-planefs-ephemeral-read"] = "1";
    }
    const headers = await this.buildHeaders(extra);
    const resp = await this.fetcher(
      `${this.baseUrl}/v1/chunks/${encodeURIComponent(params.channel.chatId)}/${params.messageId}`,
      { method: "GET", headers },
    );

    if (resp.status === 429) {
      const retryAfter = Number(resp.headers.get("retry-after") || "5");
      throw new TelegramFloodWaitError(retryAfter, params.bot.id);
    }
    if (!resp.ok && resp.status !== 206) {
      throw new Error(`planefs-engine download failed (${resp.status}): ${await resp.text()}`);
    }
    return new Uint8Array(await resp.arrayBuffer());
  }

  /**
   * Streams an arbitrary number of Telegram chunks (e.g., 10 GB+ objects) in ONE single HTTP
   * subrequest to `planefs-engine` with bounded O(1) memory and on-the-fly PFENC1 decryption.
   * Critical for Cloudflare Free + External VPS Processor deployments (1 Worker subrequest!).
   */
  async streamObject(
    chunks: Array<{
      replicas: Array<{ bot_token: string; chat_id: string; message_id: number; file_id?: string }>;
      cipher_spec: string;
      dek_b64?: string;
      tenant_id: string;
      bucket_id: string;
      object_id: string;
      chunk_index: number;
      plaintext_size?: number;
      slice_start: number;
      slice_end_inclusive: number;
    }>,
    options?: { ephemeralLocalRead?: boolean; prefetchConcurrency?: number },
  ): Promise<ReadableStream<Uint8Array>> {
    const extraHeaders: Record<string, string> = {
      "content-type": "application/json",
    };
    if (options?.ephemeralLocalRead) {
      extraHeaders["x-planefs-ephemeral-read"] = "1";
    }
    const headers = await this.buildHeaders(extraHeaders);
    const bodyPayload: Record<string, unknown> = { chunks };
    if (options?.ephemeralLocalRead) bodyPayload.ephemeral_read = true;
    if (typeof options?.prefetchConcurrency === "number" && Number.isFinite(options.prefetchConcurrency)) {
      bodyPayload.prefetch_concurrency = Math.max(1, Math.min(3, Math.floor(options.prefetchConcurrency)));
    }
    const resp = await this.fetcher(`${this.baseUrl}/v1/stream-object`, {
      method: "POST",
      headers,
      body: JSON.stringify(bodyPayload),
    });
    if (resp.status === 429) {
      const retryAfter = Number(resp.headers.get("retry-after") || "5");
      throw new TelegramFloodWaitError(retryAfter);
    }
    if (!resp.ok || !resp.body) {
      throw new Error(`planefs-engine stream-object failed (${resp.status}): ${await resp.text()}`);
    }
    return resp.body as ReadableStream<Uint8Array>;
  }

  /**
   * Triggers a safe, size-capped media/temp cache prune on `planefs-engine` for `telegram-bot-api --local`.
   * Best-effort: returns zeros on older engines that do not yet expose `/v1/maintenance/prune-local-cache`.
   */
  async pruneLocalCache(opts?: {
    maxBytes?: number;
    minAgeSecs?: number;
  }): Promise<{ ok: boolean; deletedFiles: number; freedBytes: number; remainingBytes: number }> {
    try {
      const headers = await this.buildHeaders({ "content-type": "application/json" });
      const resp = await this.fetcher(`${this.baseUrl}/v1/maintenance/prune-local-cache`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          ...(typeof opts?.maxBytes === "number" ? { max_bytes: Math.max(0, Math.floor(opts.maxBytes)) } : {}),
          ...(typeof opts?.minAgeSecs === "number" ? { min_age_secs: Math.max(0, Math.floor(opts.minAgeSecs)) } : {}),
        }),
      });
      if (!resp.ok) {
        return { ok: false, deletedFiles: 0, freedBytes: 0, remainingBytes: 0 };
      }
      const data = (await resp.json()) as {
        ok?: boolean;
        deleted_files?: number;
        freed_bytes?: number;
        remaining_bytes?: number;
      };
      return {
        ok: Boolean(data.ok),
        deletedFiles: Number(data.deleted_files ?? 0),
        freedBytes: Number(data.freed_bytes ?? 0),
        remainingBytes: Number(data.remaining_bytes ?? 0),
      };
    } catch {
      return { ok: false, deletedFiles: 0, freedBytes: 0, remainingBytes: 0 };
    }
  }

  async generateThumbnail(params: {
    filename: string;
    contentType: string;
    width?: number;
    height?: number;
    format?: "png" | "svg";
    data?: Uint8Array;
  }): Promise<{ bytes: Uint8Array; contentType: string }> {
    const width = params.width ?? 320;
    const height = params.height ?? 180;
    const format = params.format ?? "png";

    let resp: Response;
    if (params.data && params.data.length > 0) {
      const qs = new URLSearchParams({
        filename: params.filename,
        content_type: params.contentType,
        width: String(width),
        height: String(height),
        format,
      });
      const headers = await this.buildHeaders({
        "content-type": "application/octet-stream",
        "x-planefs-content-type": params.contentType,
      });
      resp = await this.fetcher(`${this.baseUrl}/v1/thumbnails?${qs.toString()}`, {
        method: "POST",
        headers,
        body: params.data.slice().buffer as ArrayBuffer,
      });
    } else {
      const headers = await this.buildHeaders({ "content-type": "application/json" });
      resp = await this.fetcher(`${this.baseUrl}/v1/thumbnails`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          filename: params.filename,
          content_type: params.contentType,
          width,
          height,
          format,
        }),
      });
    }
    if (!resp.ok) {
      throw new Error(`planefs-engine thumbnail failed (${resp.status}): ${await resp.text()}`);
    }
    return {
      bytes: new Uint8Array(await resp.arrayBuffer()),
      contentType: resp.headers.get("content-type") ?? (format === "svg" ? "image/svg+xml" : "image/png"),
    };
  }

  async deleteMessage(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    messageId: number;
  }): Promise<boolean> {
    const headers = await this.buildHeaders({
      "x-planefs-bot-token": params.bot.token,
    });
    const resp = await this.fetcher(
      `${this.baseUrl}/v1/chunks/${encodeURIComponent(params.channel.chatId)}/${params.messageId}`,
      { method: "DELETE", headers },
    );
    return resp.ok;
  }

  async testBot(token: string): Promise<BotProbeResult> {
    const start = Date.now();
    const cleanToken = token.trim().replace(/^bot(?=\d+:)/i, "");
    const headers = await this.buildHeaders({ "x-planefs-bot-token": cleanToken });
    try {
      const resp = await this.fetcher(`${this.baseUrl}/v1/bots/test`, { method: "POST", headers });
      const latencyMs = Date.now() - start;
      if (!resp.ok) {
        let detail = `HTTP ${resp.status}`;
        try {
          const errJson = (await resp.json()) as { error?: string; message?: string };
          if (errJson.error || errJson.message) {
            detail = `${detail}: ${errJson.error || errJson.message}`;
          }
        } catch {
          // ignore non-json error body
        }
        return { ok: false, latencyMs, error: detail };
      }
      const data = (await resp.json()) as {
        ok: boolean;
        bot_id?: string;
        username?: string;
        first_name?: string;
        error?: string;
      };
      return {
        ok: data.ok,
        botId: data.bot_id,
        username: data.username,
        firstName: data.first_name,
        latencyMs,
        error: data.error,
      };
    } catch (err) {
      return { ok: false, latencyMs: Date.now() - start, error: err instanceof Error ? err.message : String(err) };
    }
  }

  async probeChannel(bot: DecryptedBot, channel: StorageChannelInfo): Promise<ChannelProbeResult> {
    const steps: ChannelProbeResult["steps"] = [];

    // 1. Verify Rust planefs-engine connectivity
    const h = await this.checkHealth();
    steps.push({
      name: "Check Rust planefs-engine Connectivity",
      ok: h.ok,
      latencyMs: h.latencyMs,
      detail: h.ok
        ? `Connected to planefs-engine v${h.version ?? "0.3"} at ${this.baseUrl}`
        : (h.error ?? "Unreachable"),
    });
    if (!h.ok) return { ok: false, steps };

    // 2. Verify bot credentials via planefs-engine
    const t0 = Date.now();
    const botCheck = await this.testBot(bot.token);
    steps.push({
      name: "Verify Bot Admin Credentials",
      ok: botCheck.ok,
      latencyMs: Date.now() - t0,
      detail: botCheck.ok ? `@${botCheck.username} authenticated` : (botCheck.error ?? "Bot check failed"),
    });
    if (!botCheck.ok) return { ok: false, steps };

    // 3. Upload 4 KiB round-trip probe chunk to the actual Telegram channel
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

    // 4. Download & verify SHA-256 integrity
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

    // 5. Delete probe message
    const t3 = Date.now();
    const deleted = await this.deleteMessage({ bot, channel, messageId: receipt.messageId });
    steps.push({
      name: "Delete Probe Message",
      ok: deleted,
      latencyMs: Date.now() - t3,
      detail: deleted
        ? `Cleaned up Message #${receipt.messageId}`
        : "Could not delete probe message (check can_delete_messages admin right)",
    });

    return { ok: steps.every((s) => s.ok), steps };
  }
}
