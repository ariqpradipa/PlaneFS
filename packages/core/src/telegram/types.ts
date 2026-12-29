// Unified Telegram Transport & Bot Pool Coordinator interfaces

export class TelegramFloodWaitError extends Error {
  readonly retryAfterSeconds: number;
  readonly botId?: string;

  constructor(retryAfterSeconds: number, botId?: string, message?: string) {
    super(message ?? `Telegram FloodWait: retry after ${retryAfterSeconds}s`);
    this.name = "TelegramFloodWaitError";
    this.retryAfterSeconds = Math.max(1, Math.ceil(retryAfterSeconds));
    this.botId = botId;
  }
}

export interface DecryptedBot {
  id: string;
  poolId: string;
  label: string;
  username: string;
  token: string;
  weight: number;
  maxConcurrency: number;
  floodWaitUntil: number;
}

export interface StorageChannelInfo {
  id: string;
  poolId: string;
  chatId: string;
  title: string;
  role: "primary" | "replica" | "manifest";
}

export interface UploadedChunkReceipt {
  channelId: string;
  messageId: number;
  botId: string;
  botFileId: string;
  fileUniqueId: string;
  dcId?: number;
  cachedFilePath?: string;
  filePathExpiresAt?: number;
}

export interface DownloadChunkParams {
  bot: DecryptedBot;
  channel: StorageChannelInfo;
  messageId: number;
  botFileId: string;
  cachedFilePath?: string | null;
  filePathExpiresAt?: number | null;
  /** Optional ciphertext byte range (used by MTProto / Rust engine for 1 KiB precise seeking!) */
  byteRange?: { start: number; endInclusive: number };
  /**
   * When true (used by bulk re-chunking, migrations, and cryptographic scrubs), any local disk copy
   * created by `telegram-bot-api --local` is deleted immediately after reading so peak VPS disk usage
   * stays O(1 chunk) even when processing 100 GB+ buckets on a 30 GB VPS.
   */
  ephemeralLocalRead?: boolean;
  onFilePathRefreshed?: (filePath: string, expiresAt: number) => Promise<void>;
  onFilePathCleared?: () => Promise<void>;
}

export interface BotProbeResult {
  ok: boolean;
  botId?: string;
  username?: string;
  firstName?: string;
  latencyMs: number;
  error?: string;
}

export interface ChannelProbeResult {
  ok: boolean;
  steps: Array<{
    name: string;
    ok: boolean;
    latencyMs: number;
    detail: string;
  }>;
}

export interface TelegramTransport {
  readonly kind: "bot_api" | "mtproto_engine" | "local_bot_api" | "memory";
  readonly maxChunkBytes: number;
  readonly supportsRangeSeek: boolean;
  readonly supportsCrossBotRead: boolean;

  uploadChunk(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    data: Uint8Array;
    obfuscatedFilename: string;
  }): Promise<UploadedChunkReceipt>;

  downloadChunk(params: DownloadChunkParams): Promise<Uint8Array>;

  deleteMessage(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    messageId: number;
  }): Promise<boolean>;

  pinMessage?(params: {
    bot: DecryptedBot;
    channel: StorageChannelInfo;
    messageId: number;
  }): Promise<boolean>;

  testBot(token: string): Promise<BotProbeResult>;

  probeChannel(bot: DecryptedBot, channel: StorageChannelInfo): Promise<ChannelProbeResult>;
}

export interface BotLease {
  bot: DecryptedBot;
  release: (bytesTransferred?: number) => void;
  reportFloodWait: (retryAfterSeconds: number) => Promise<void>;
}

export interface BotPoolCoordinator {
  acquireBot(bots: DecryptedBot[], preferredBotId?: string): Promise<BotLease>;
  markFloodWait(botId: string, retryAfterSeconds: number): Promise<void>;
  getBotStats(botId: string): { activeStreams: number; requestsLastMinute: number; floodWaitUntil: number };
}

export class InMemoryBotPoolCoordinator implements BotPoolCoordinator {
  private readonly activeStreams = new Map<string, number>();
  private readonly floodWaitUntil = new Map<string, number>();
  private readonly reqTimestamps = new Map<string, number[]>();
  private rrCursor = 0;

  constructor(private readonly onPersistFloodWait?: (botId: string, untilMs: number) => Promise<void>) {}

  private pruneAndCountMinute(botId: string, now: number): number {
    const arr = this.reqTimestamps.get(botId) ?? [];
    const cutoff = now - 60_000;
    const recent = arr.filter((t) => t > cutoff);
    this.reqTimestamps.set(botId, recent);
    return recent.length;
  }

  async acquireBot(bots: DecryptedBot[], preferredBotId?: string): Promise<BotLease> {
    if (bots.length === 0) {
      throw new Error("No enabled Telegram bots configured in storage pool");
    }
    const now = Date.now();

    const isAvailable = (b: DecryptedBot) => {
      const memFw = this.floodWaitUntil.get(b.id) ?? 0;
      const fw = Math.max(b.floodWaitUntil ?? 0, memFw);
      return fw <= now;
    };

    let chosen: DecryptedBot | undefined;
    if (preferredBotId) {
      const pref = bots.find((b) => b.id === preferredBotId && isAvailable(b));
      if (pref) chosen = pref;
    }

    if (!chosen) {
      const healthy = bots.filter(isAvailable);
      if (healthy.length === 0) {
        const soonest = Math.min(
          ...bots.map((b) => Math.max(b.floodWaitUntil ?? 0, this.floodWaitUntil.get(b.id) ?? 0)),
        );
        const waitSec = Math.max(1, Math.ceil((soonest - now) / 1000));
        throw new TelegramFloodWaitError(waitSec, undefined, `All ${bots.length} bots in FloodWait for ${waitSec}s`);
      }

      // Prefer bots below their maxConcurrency cap; fall back to all healthy bots if saturated
      const underCap = healthy.filter((b) => (this.activeStreams.get(b.id) ?? 0) < Math.max(1, b.maxConcurrency || 4));
      const pool = underCap.length > 0 ? underCap : healthy;

      // Smooth weighted least-load + weighted 1-minute request rate + full-pool round-robin tie-breaker.
      // Works evenly across any bot count (1..N) and honors proportional weights for both sequential & parallel traffic!
      const score = (b: DecryptedBot) => {
        const w = Math.max(1, b.weight || 1);
        const activeLoad = (this.activeStreams.get(b.id) ?? 0) / w;
        const rateLoad = this.pruneAndCountMinute(b.id, now) / w;
        return { activeLoad, rateLoad };
      };

      const scored = pool.map((bot) => ({ bot, ...score(bot) }));
      scored.sort((a, b) => {
        if (Math.abs(a.activeLoad - b.activeLoad) > 1e-9) return a.activeLoad - b.activeLoad;
        if (Math.abs(a.rateLoad - b.rateLoad) > 1e-9) return a.rateLoad - b.rateLoad;
        return 0;
      });
      const best = scored[0]!;
      const tied = scored.filter(
        (s) => Math.abs(s.activeLoad - best.activeLoad) <= 1e-9 && Math.abs(s.rateLoad - best.rateLoad) <= 1e-9,
      );
      chosen = tied[this.rrCursor % tied.length]!.bot;
      this.rrCursor = (this.rrCursor + 1) % 1_000_000;
    }

    const bot = chosen;
    this.activeStreams.set(bot.id, (this.activeStreams.get(bot.id) ?? 0) + 1);
    const ts = this.reqTimestamps.get(bot.id) ?? [];
    ts.push(now);
    this.reqTimestamps.set(bot.id, ts);

    let released = false;
    return {
      bot,
      release: () => {
        if (released) return;
        released = true;
        const cur = this.activeStreams.get(bot.id) ?? 1;
        this.activeStreams.set(bot.id, Math.max(0, cur - 1));
      },
      reportFloodWait: async (retryAfterSeconds: number) => {
        await this.markFloodWait(bot.id, retryAfterSeconds);
      },
    };
  }

  async markFloodWait(botId: string, retryAfterSeconds: number): Promise<void> {
    const until = Date.now() + Math.max(1, retryAfterSeconds) * 1000;
    this.floodWaitUntil.set(botId, until);
    await this.onPersistFloodWait?.(botId, until);
  }

  getBotStats(botId: string) {
    const now = Date.now();
    return {
      activeStreams: this.activeStreams.get(botId) ?? 0,
      requestsLastMinute: this.pruneAndCountMinute(botId, now),
      floodWaitUntil: this.floodWaitUntil.get(botId) ?? 0,
    };
  }
}
