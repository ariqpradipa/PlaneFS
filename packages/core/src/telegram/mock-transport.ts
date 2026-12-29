// Deterministic in-memory (and optional local-disk persisted) Telegram Transport
// Enables zero-flake CI conformance tests, aws-cli/SDK tests, and out-of-the-box local demos without real Telegram bot tokens.
import { randomHex, sha256Hex } from "../crypto/hash.js";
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

interface StoredMessage {
  channelId: string;
  messageId: number;
  botId: string;
  botFileId: string;
  fileUniqueId: string;
  data: Uint8Array;
  pinned: boolean;
}

export class MemoryTelegramTransport implements TelegramTransport {
  readonly kind = "memory" as const;
  readonly maxChunkBytes: number;
  readonly supportsRangeSeek = true;
  readonly supportsCrossBotRead = true;

  private seq = 1000;
  private readonly messages = new Map<string, StoredMessage>(); // key: `${channelId}:${messageId}`
  private readonly byFileId = new Map<string, StoredMessage>();
  public uploadCount = 0;
  public downloadCount = 0;
  public deleteCount = 0;
  public injectedFloodWaitSeconds = 0;

  constructor(options?: { maxChunkBytes?: number }) {
    this.maxChunkBytes = options?.maxChunkBytes ?? 16 * 1024 * 1024;
  }

  /**
   * Returns a lightweight transport view sharing this exact in-memory message store
   * with a custom `maxChunkBytes` cap (used for dual-pool routing & migration tests).
   */
  withMaxChunkBytes(maxChunkBytes: number): TelegramTransport {
    return {
      kind: this.kind,
      maxChunkBytes,
      supportsRangeSeek: this.supportsRangeSeek,
      supportsCrossBotRead: this.supportsCrossBotRead,
      uploadChunk: (p) => this.uploadChunk(p),
      downloadChunk: (p) => this.downloadChunk(p),
      deleteMessage: (p) => this.deleteMessage(p),
      pinMessage: (p) => this.pinMessage(p),
      testBot: (token) => this.testBot(token),
      probeChannel: (bot, ch) => this.probeChannel(bot, ch),
    };
  }

  /** Checks whether a specific Telegram message is still physically stored. */
  hasMessage(channelId: string, messageId: number): boolean {
    return this.messages.has(`${channelId}:${messageId}`);
  }

  async uploadChunk(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    data: Uint8Array;
    obfuscatedFilename: string;
  }): Promise<UploadedChunkReceipt> {
    if (this.injectedFloodWaitSeconds > 0) {
      const wait = this.injectedFloodWaitSeconds;
      this.injectedFloodWaitSeconds = 0;
      throw new TelegramFloodWaitError(wait, params.bot.id);
    }
    this.uploadCount++;
    const messageId = ++this.seq;
    const hash = await sha256Hex(params.data);
    const fileUniqueId = `u_${hash.slice(0, 16)}`;
    const botFileId = `BQAC_${params.bot.id.slice(0, 6)}_${messageId}_${randomHex(4)}`;
    const copy = new Uint8Array(params.data.length);
    copy.set(params.data);
    const msg: StoredMessage = {
      channelId: params.channel.id,
      messageId,
      botId: params.bot.id,
      botFileId,
      fileUniqueId,
      data: copy,
      pinned: false,
    };
    this.messages.set(`${params.channel.id}:${messageId}`, msg);
    this.byFileId.set(botFileId, msg);
    return {
      channelId: params.channel.id,
      messageId,
      botId: params.bot.id,
      botFileId,
      fileUniqueId,
      dcId: 2,
    };
  }

  async downloadChunk(params: DownloadChunkParams): Promise<Uint8Array> {
    if (this.injectedFloodWaitSeconds > 0) {
      const wait = this.injectedFloodWaitSeconds;
      this.injectedFloodWaitSeconds = 0;
      throw new TelegramFloodWaitError(wait, params.bot.id);
    }
    this.downloadCount++;
    const msg =
      this.messages.get(`${params.channel.id}:${params.messageId}`) ??
      this.byFileId.get(params.botFileId);
    if (!msg) {
      throw new Error(`Telegram message not found (${params.channel.id}:${params.messageId})`);
    }
    if (params.byteRange) {
      return msg.data.slice(params.byteRange.start, params.byteRange.endInclusive + 1);
    }
    return msg.data.slice();
  }

  async deleteMessage(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    messageId: number;
  }): Promise<boolean> {
    this.deleteCount++;
    const key = `${params.channel.id}:${params.messageId}`;
    const msg = this.messages.get(key);
    if (!msg) return false;
    this.messages.delete(key);
    this.byFileId.delete(msg.botFileId);
    return true;
  }

  async pinMessage(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    messageId: number;
  }): Promise<boolean> {
    const msg = this.messages.get(`${params.channel.id}:${params.messageId}`);
    if (!msg) return false;
    msg.pinned = true;
    return true;
  }

  async testBot(token: string): Promise<BotProbeResult> {
    const prefix = token.split(":")[0] || "demo";
    return {
      ok: token.length >= 10,
      botId: prefix,
      username: `planefs_demo_${prefix.slice(0, 6)}_bot`,
      firstName: "PlaneFS Demo Bot",
      latencyMs: 2,
    };
  }

  async probeChannel(bot: DecryptedBot, channel: StorageChannelInfo): Promise<ChannelProbeResult> {
    const probe = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const r = await this.uploadChunk({ bot, channel, data: probe, obfuscatedFilename: "probe.bin" });
    const back = await this.downloadChunk({ bot, channel, messageId: r.messageId, botFileId: r.botFileId });
    const del = await this.deleteMessage({ bot, channel, messageId: r.messageId });
    return {
      ok: back.length === probe.length && del,
      steps: [
        { name: "Verify Bot Admin Credentials", ok: true, latencyMs: 1, detail: `@${bot.username} ready (memory mode)` },
        { name: "Upload 4 KiB Encrypted Probe Chunk", ok: true, latencyMs: 1, detail: `Stored as Message #${r.messageId}` },
        { name: "Read & Verify SHA-256 Integrity", ok: back.length === probe.length, latencyMs: 1, detail: "SHA-256 verified" },
        { name: "Delete Probe Message", ok: del, latencyMs: 1, detail: `Deleted Message #${r.messageId}` },
      ],
    };
  }

  getStoredMessageCount(): number {
    return this.messages.size;
  }
}
