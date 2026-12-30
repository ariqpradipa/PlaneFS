// Cloudflare Workers Native Entrypoint (Free Zero-Card, Free + Micro-R2, Free + VPS Processor, AND Paid + Containers!)
// Utilizes runtime capability detection for D1, SQLite Durable Objects, KV, R2, Queues, Workflows, Containers, Assets & Cache API.

import type { DeploymentProfile } from "@planefs/contracts";
import {
  assertStrongRuntimeSecrets,
  type BetterAuthSecondaryStorage,
  BotApiTransport,
  type BotLease,
  type BotPoolCoordinator,
  createPlanefsApp,
  type DecryptedBot,
  type EdgeCacheAdapter,
  isPublicTelegramApiBase,
  MemoryTelegramTransport,
  type MicroR2Adapter,
  resolveTelegramMaxChunkBytes,
  RustEngineTransport,
  sqliteSchema,
  TelegramFloodWaitError,
  type TelegramTransport,
} from "@planefs/core";
import { drizzle } from "drizzle-orm/d1";

export interface CloudflareWorkerEnv {
  DB: D1Database;
  ASSETS?: Fetcher;
  BOT_COORDINATOR?: DurableObjectNamespace;
  AUTH_KV?: KVNamespace;
  R2_MICRO?: R2Bucket;
  GC_QUEUE?: Queue;
  PLANEFS_WORKFLOW?: unknown;
  PLANEFS_ENGINE_CONTAINER?: DurableObjectNamespace;
  ANALYTICS?: AnalyticsEngineDataset;

  // Required Secrets
  BETTER_AUTH_SECRET: string;
  BETTER_AUTH_URL?: string;
  MASTER_ENCRYPTION_KEY: string;

  // Optional Vars / Secrets
  PLANEFS_ALLOW_INSECURE_DEV?: string;
  S3_REGION?: string;
  S3_BASE_DOMAINS?: string;
  PLANEFS_PLAN?: "free" | "paid";
  PLANEFS_TRANSPORT_MODE?: "telegram" | "memory";
  PLANEFS_ENGINE_URL?: string;
  TELEGRAM_API_BASE?: string;
  PLANEFS_MAX_CHUNK_BYTES?: string;
  TURNSTILE_SECRET_KEY?: string;
  TELEGRAM_OIDC_CLIENT_ID?: string;
  TELEGRAM_OIDC_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_CLIENT_ID?: string;
  CF_ACCESS_CLIENT_SECRET?: string;
}

// ============================================================================
// SQLite-Backed Durable Object (Available on BOTH Cloudflare Free & Paid!)
// Coordinates Telegram Bot Pool FloodWait token buckets & hibernating live WebSockets.
// ============================================================================
export class BotCoordinatorDO implements DurableObject {
  private readonly state: DurableObjectState;
  private readonly sql: SqlStorage;

  constructor(state: DurableObjectState) {
    this.state = state;
    this.sql = state.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS bot_state (
        bot_id TEXT PRIMARY KEY,
        flood_wait_until INTEGER NOT NULL DEFAULT 0,
        active_streams INTEGER NOT NULL DEFAULT 0,
        req_count_window INTEGER NOT NULL DEFAULT 0,
        window_start INTEGER NOT NULL DEFAULT 0,
        last_used_at INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS rate_limits (
        key TEXT PRIMARY KEY,
        count INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL DEFAULT 0
      );
    `);
    try {
      this.sql.exec("ALTER TABLE bot_state ADD COLUMN last_used_at INTEGER NOT NULL DEFAULT 0");
    } catch {
      // Column already exists on newer Durable Objects
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // Hibernating WebSocket upgrade (0 idle GB-s duration cost!)
    if (url.pathname === "/ws" && request.headers.get("upgrade") === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
      this.state.acceptWebSocket(server);
      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname === "/acquire" && request.method === "POST") {
      const { bots, preferredBotId } = (await request.json()) as {
        bots: Array<{ id: string; weight: number; maxConcurrency?: number; floodWaitUntil: number }>;
        preferredBotId?: string;
      };
      const now = Date.now();
      const rows = this.sql.exec("SELECT * FROM bot_state").toArray() as Array<{
        bot_id: string;
        flood_wait_until: number;
        active_streams: number;
        req_count_window: number;
        window_start: number;
        last_used_at?: number;
      }>;
      const stateMap = new Map(rows.map((r) => [r.bot_id, r]));

      const isAvailable = (b: { id: string; floodWaitUntil: number }) => {
        const st = stateMap.get(b.id);
        return Math.max(b.floodWaitUntil || 0, Number(st?.flood_wait_until || 0)) <= now;
      };

      let chosen = preferredBotId ? bots.find((b) => b.id === preferredBotId && isAvailable(b)) : undefined;
      if (!chosen) {
        const healthy = bots.filter(isAvailable);
        if (healthy.length === 0) {
          const soonest = Math.min(
            ...bots.map((b) => Math.max(b.floodWaitUntil || 0, Number(stateMap.get(b.id)?.flood_wait_until || 0))),
          );
          const retryAfter = Math.max(1, Math.ceil((soonest - now) / 1000));
          return Response.json({ ok: false, retryAfter }, { status: 429 });
        }
        const underCap = healthy.filter((b) => {
          const st = stateMap.get(b.id);
          return Number(st?.active_streams || 0) < Math.max(1, b.maxConcurrency || 4);
        });
        const pool = underCap.length > 0 ? underCap : healthy;
        const effectiveReqs = (botId: string) => {
          const st = stateMap.get(botId);
          if (!st || now - Number(st.window_start || 0) > 60_000) return 0;
          return Number(st.req_count_window || 0);
        };
        pool.sort((a, b) => {
          const wa = Math.max(1, a.weight || 1);
          const wb = Math.max(1, b.weight || 1);
          const sa = stateMap.get(a.id);
          const sb = stateMap.get(b.id);
          const activeDiff = Number(sa?.active_streams || 0) / wa - Number(sb?.active_streams || 0) / wb;
          if (Math.abs(activeDiff) > 1e-9) return activeDiff;
          const rateDiff = effectiveReqs(a.id) / wa - effectiveReqs(b.id) / wb;
          if (Math.abs(rateDiff) > 1e-9) return rateDiff;
          return Number(sa?.last_used_at || 0) - Number(sb?.last_used_at || 0);
        });
        chosen = pool[0]!;
      }

      const st = stateMap.get(chosen.id);
      const resetWindow = !st || now - Number(st.window_start) > 60_000;
      const nextCount = resetWindow ? 1 : Number(st.req_count_window) + 1;
      const nextWindowStart = resetWindow ? now : Number(st.window_start);

      this.sql.exec(
        `INSERT INTO bot_state (bot_id, flood_wait_until, active_streams, req_count_window, window_start, last_used_at)
         VALUES (?, 0, 1, ?, ?, ?)
         ON CONFLICT(bot_id) DO UPDATE SET
           active_streams = active_streams + 1,
           req_count_window = ?,
           window_start = ?,
           last_used_at = ?`,
        chosen.id,
        nextCount,
        nextWindowStart,
        now,
        nextCount,
        nextWindowStart,
        now,
      );

      return Response.json({ ok: true, botId: chosen.id });
    }

    if (url.pathname === "/release" && request.method === "POST") {
      const { botId } = (await request.json()) as { botId: string };
      this.sql.exec(
        `UPDATE bot_state SET active_streams = MAX(0, active_streams - 1) WHERE bot_id = ?`,
        botId,
      );
      return Response.json({ ok: true });
    }

    if (url.pathname === "/floodwait" && request.method === "POST") {
      const { botId, retryAfterSeconds } = (await request.json()) as { botId: string; retryAfterSeconds: number };
      const until = Date.now() + Math.max(1, retryAfterSeconds) * 1000;
      this.sql.exec(
        `INSERT INTO bot_state (bot_id, flood_wait_until, active_streams, req_count_window, window_start)
         VALUES (?, ?, 0, 0, ?)
         ON CONFLICT(bot_id) DO UPDATE SET flood_wait_until = ?`,
        botId,
        until,
        Date.now(),
        until,
      );
      this.broadcast({ type: "bot.floodwait", botId, retryAfterSeconds, until });
      return Response.json({ ok: true });
    }

    // Strongly-consistent atomic rate-limit counter for Better Auth secondaryStorage.increment()
    if (url.pathname === "/rate-limit/increment" && request.method === "POST") {
      const { key, ttl } = (await request.json()) as { key: string; ttl?: number };
      const now = Date.now();
      const ttlMs = Math.max(1, Number(ttl || 60)) * 1000;
      const existing = this.sql
        .exec("SELECT count, expires_at FROM rate_limits WHERE key = ?", key)
        .toArray() as Array<{ count: number; expires_at: number }>;
      const row = existing[0];
      let nextCount: number;
      if (!row || Number(row.expires_at) <= now) {
        nextCount = 1;
        this.sql.exec(
          `INSERT INTO rate_limits (key, count, expires_at) VALUES (?, 1, ?)
           ON CONFLICT(key) DO UPDATE SET count = 1, expires_at = ?`,
          key,
          now + ttlMs,
          now + ttlMs,
        );
      } else {
        nextCount = Number(row.count) + 1;
        this.sql.exec(`UPDATE rate_limits SET count = ? WHERE key = ?`, nextCount, key);
      }
      // Best-effort opportunistic sweep of expired rate-limit keys (keeps DO SQLite tiny)
      if (nextCount === 1) {
        this.sql.exec(`DELETE FROM rate_limits WHERE expires_at <= ?`, now);
      }
      return Response.json({ count: nextCount });
    }

    return new Response("Not Found", { status: 404 });
  }

  private broadcast(event: Record<string, unknown>) {
    const msg = JSON.stringify(event);
    for (const ws of this.state.getWebSockets()) {
      try {
        ws.send(msg);
      } catch {
        // closed socket
      }
    }
  }

  webSocketMessage(ws: WebSocket, message: string | ArrayBuffer) {
    if (message === "ping") ws.send("pong");
  }
}

class DurableObjectBotCoordinator implements BotPoolCoordinator {
  constructor(private readonly stub: DurableObjectStub) {}

  async acquireBot(bots: DecryptedBot[], preferredBotId?: string): Promise<BotLease> {
    if (bots.length === 0) throw new Error("No enabled Telegram bots configured");
    const resp = await this.stub.fetch("https://do/acquire", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        bots: bots.map((b) => ({
          id: b.id,
          weight: b.weight,
          maxConcurrency: b.maxConcurrency,
          floodWaitUntil: b.floodWaitUntil,
        })),
        preferredBotId,
      }),
    });
    if (resp.status === 429) {
      const body = (await resp.json()) as { retryAfter?: number };
      throw new TelegramFloodWaitError(body.retryAfter ?? 5);
    }
    const { botId } = (await resp.json()) as { botId: string };
    const bot = bots.find((b) => b.id === botId) ?? bots[0]!;
    let released = false;
    return {
      bot,
      release: () => {
        if (released) return;
        released = true;
        void this.stub.fetch("https://do/release", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ botId: bot.id }),
        });
      },
      reportFloodWait: async (retryAfterSeconds: number) => {
        await this.markFloodWait(bot.id, retryAfterSeconds);
      },
    };
  }

  async markFloodWait(botId: string, retryAfterSeconds: number): Promise<void> {
    await this.stub.fetch("https://do/floodwait", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ botId, retryAfterSeconds }),
    });
  }

  getBotStats(_botId: string) {
    return { activeStreams: 0, requestsLastMinute: 0, floodWaitUntil: 0 };
  }
}

function createR2Adapter(bucket: R2Bucket): MicroR2Adapter {
  return {
    async get(key) {
      const obj = await bucket.get(key);
      if (!obj) return null;
      return new Uint8Array(await obj.arrayBuffer());
    },
    async put(key, value, customMetadata) {
      await bucket.put(key, value, { customMetadata });
    },
    async delete(keys) {
      await bucket.delete(keys);
    },
  };
}

function createEdgeCacheAdapter(origin: string): EdgeCacheAdapter {
  const cache = (caches as unknown as { default?: Cache }).default;
  return {
    async get(key) {
      if (!cache) return null;
      try {
        const res = await cache.match(new Request(`${origin}/__planefs_edge_cache__/${key}`));
        if (!res) return null;
        return new Uint8Array(await res.arrayBuffer());
      } catch {
        return null;
      }
    },
    async put(key, value) {
      if (!cache) return;
      try {
        await cache.put(
          new Request(`${origin}/__planefs_edge_cache__/${key}`),
          new Response(value.slice().buffer as ArrayBuffer, {
            headers: {
              "cache-control": "public, max-age=31536000, immutable",
              "content-type": "application/octet-stream",
            },
          }),
        );
      } catch {
        // caches.default silently no-ops on *.workers.dev
      }
    },
  };
}

function createKvSecondaryStorage(kv: KVNamespace, coordinatorStub?: DurableObjectStub): BetterAuthSecondaryStorage {
  return {
    async get(key) {
      return await kv.get(key);
    },
    async set(key, value, ttl) {
      await kv.put(key, value, ttl ? { expirationTtl: Math.max(60, Math.ceil(ttl)) } : undefined);
    },
    async delete(key) {
      await kv.delete(key);
    },
    async getAndDelete(key) {
      const existing = await kv.get(key);
      if (existing !== null) {
        await kv.delete(key);
      }
      return existing;
    },
    async increment(key, ttl) {
      // Prefer SQLite-backed BotCoordinatorDO for strongly consistent atomic increments (zero KV race)
      if (coordinatorStub) {
        try {
          const resp = await coordinatorStub.fetch("https://do/rate-limit/increment", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ key, ttl: ttl ?? 60 }),
          });
          if (resp.ok) {
            const data = (await resp.json()) as { count?: number };
            if (typeof data.count === "number") return data.count;
          }
        } catch {
          // Fall through cleanly to KV counter below if DO is temporarily unavailable
        }
      }
      const raw = await kv.get(key);
      const current = raw ? Number.parseInt(raw, 10) : 0;
      const next = Number.isFinite(current) && current > 0 ? current + 1 : 1;
      await kv.put(key, String(next), { expirationTtl: Math.max(60, Math.ceil(ttl ?? 60)) });
      return next;
    },
  };
}

function buildWorkerPlanefs(env: CloudflareWorkerEnv, reqOrigin: string, waitUntil?: (p: Promise<unknown>) => void) {
  const db = drizzle(env.DB, { schema: sqliteSchema.fullSchemaSqlite });
  const baseURL = (env.BETTER_AUTH_URL || reqOrigin).replace(/\/$/, "");
  const isPaid = env.PLANEFS_PLAN === "paid" || Boolean(env.PLANEFS_ENGINE_CONTAINER);
  const hasR2 = Boolean(env.R2_MICRO);
  const hasExternalProcessor = Boolean(env.PLANEFS_ENGINE_URL);

  const deploymentProfile: DeploymentProfile = isPaid
    ? "cloudflare-paid"
    : hasExternalProcessor
      ? "cloudflare-free-vps"
      : hasR2
        ? "cloudflare-free-r2"
        : "cloudflare-free";

  const telegramApiBase = (env.TELEGRAM_API_BASE || "https://api.telegram.org").trim().replace(/\/$/, "");
  const isLocalBotApi = !isPublicTelegramApiBase(telegramApiBase);
  const requestedMaxChunk = env.PLANEFS_MAX_CHUNK_BYTES ? Number(env.PLANEFS_MAX_CHUNK_BYTES) : null;
  // Cloudflare Workers enforce a 128 MiB isolate RAM limit and 100 MiB single-request body limit
  const safeWorkerChunkBytes = resolveTelegramMaxChunkBytes({
    apiBaseUrl: telegramApiBase,
    isLocalBotApi,
    requestedMaxChunkBytes: requestedMaxChunk,
    maxBodyBytes: 64 * 1024 * 1024,
  });

  let transport: TelegramTransport;
  if (env.PLANEFS_TRANSPORT_MODE === "memory") {
    transport = new MemoryTelegramTransport();
  } else if (env.PLANEFS_ENGINE_URL) {
    transport = new RustEngineTransport({
      baseUrl: env.PLANEFS_ENGINE_URL,
      cfAccessClientId: env.CF_ACCESS_CLIENT_ID ?? null,
      cfAccessClientSecret: env.CF_ACCESS_CLIENT_SECRET ?? null,
      maxChunkBytes: safeWorkerChunkBytes,
    });
  } else {
    transport = new BotApiTransport({
      apiBaseUrl: telegramApiBase,
      isLocalBotApi,
      maxChunkBytes: safeWorkerChunkBytes,
    });
  }

  const coordinatorStub = env.BOT_COORDINATOR
    ? env.BOT_COORDINATOR.get(env.BOT_COORDINATOR.idFromName("global"))
    : undefined;
  const coordinator = coordinatorStub ? new DurableObjectBotCoordinator(coordinatorStub) : undefined;

  // CRITICAL: Only attach KV secondaryStorage on Workers Paid (CF Free KV caps at 1,000 writes/day!)
  const secondaryStorage =
    isPaid && env.AUTH_KV ? createKvSecondaryStorage(env.AUTH_KV, coordinatorStub) : undefined;

  // Fail closed in production if BETTER_AUTH_SECRET or MASTER_ENCRYPTION_KEY is missing or weak!
  assertStrongRuntimeSecrets({
    authSecret: env.BETTER_AUTH_SECRET,
    masterEncryptionKey: env.MASTER_ENCRYPTION_KEY,
    allowInsecureDev: env.PLANEFS_ALLOW_INSECURE_DEV === "1",
  });

  const created = createPlanefsApp({
    db,
    dialect: "sqlite",
    authSchema: sqliteSchema.authSchemaSqlite,
    baseURL,
    authSecret: env.BETTER_AUTH_SECRET,
    masterEncryptionKey: env.MASTER_ENCRYPTION_KEY,
    s3Region: env.S3_REGION || "us-east-1",
    s3BaseDomains: (env.S3_BASE_DOMAINS || "").split(",").map((s) => s.trim()).filter(Boolean),
    deploymentProfile,
    capabilities: {
      hasD1: true,
      hasDurableObjects: Boolean(env.BOT_COORDINATOR),
      hasKv: Boolean(env.AUTH_KV),
      hasR2,
      hasQueues: Boolean(env.GC_QUEUE),
      hasWorkflows: Boolean(env.PLANEFS_WORKFLOW),
      hasContainers: Boolean(env.PLANEFS_ENGINE_CONTAINER),
      hasExternalProcessor,
      hasTurnstile: Boolean(env.TURNSTILE_SECRET_KEY),
      hasTelegramOidc: Boolean(env.TELEGRAM_OIDC_CLIENT_ID),
      hasCfAccess: Boolean(env.CF_ACCESS_TEAM_DOMAIN),
      maxSingleRequestBytes: 100 * 1024 * 1024, // Cloudflare Free/Pro 100 MB request cap (larger files use S3 Multipart!)
      recommendedPartSizeBytes: Math.min(64 * 1024 * 1024, transport.maxChunkBytes),
      databaseDialect: "sqlite",
      transportMode: env.PLANEFS_TRANSPORT_MODE === "memory" ? "memory" : "telegram",
    },
    transport,
    preferTransportChunkSize: isLocalBotApi || Boolean(requestedMaxChunk),
    coordinator,
    microR2: env.R2_MICRO ? createR2Adapter(env.R2_MICRO) : undefined,
    edgeCache: createEdgeCacheAdapter(baseURL),
    secondaryStorage,
    passwordAlgorithm: "pbkdf2", // Guaranteed <= 100k iterations in workerd C++ (< 5ms CPU on Free!)
    waitUntil,
    turnstileSecretKey: env.TURNSTILE_SECRET_KEY,
    telegramOidc:
      env.TELEGRAM_OIDC_CLIENT_ID && env.TELEGRAM_OIDC_CLIENT_SECRET
        ? { clientId: env.TELEGRAM_OIDC_CLIENT_ID, clientSecret: env.TELEGRAM_OIDC_CLIENT_SECRET }
        : undefined,
    githubOAuth:
      env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET
        ? { clientId: env.GITHUB_CLIENT_ID, clientSecret: env.GITHUB_CLIENT_SECRET }
        : undefined,
    googleOAuth:
      env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET
        ? { clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET }
        : undefined,
    cfAccessOidc:
      env.CF_ACCESS_TEAM_DOMAIN && env.CF_ACCESS_CLIENT_ID && env.CF_ACCESS_CLIENT_SECRET
        ? {
            teamDomain: env.CF_ACCESS_TEAM_DOMAIN,
            clientId: env.CF_ACCESS_CLIENT_ID,
            clientSecret: env.CF_ACCESS_CLIENT_SECRET,
          }
        : undefined,
    serveConsoleSpa: async (req) => {
      if (!env.ASSETS) {
        return new Response("Static assets binding missing. Run `pnpm build:web` before deploying.", { status: 404 });
      }
      const url = new URL(req.url);
      // Assets are built with Vite `base: "/_planefs/"` -> strip /_planefs prefix to match dist/ root
      let assetPath = url.pathname.replace(/^\/_planefs\/?/, "/");
      if (!assetPath || assetPath === "/") assetPath = "/index.html";
      const fetchAsset = async (pathName: string): Promise<Response> => {
        const targetReq = new Request(new URL(pathName, url.origin), {
          method: req.method === "HEAD" ? "HEAD" : "GET",
          headers: req.headers,
        });
        return await env.ASSETS!.fetch(targetReq);
      };

      let res = await fetchAsset(assetPath);
      if (res.status === 404 || res.status === 307 || res.status === 308) {
        // SPA client-side route fallback to /index.html (never leak 307 Location: / redirects to S3 root!)
        res = await fetchAsset("/index.html");
      }

      // Clone into a mutable Response so outer Hono security-header middleware never throws on workerd immutable Headers!
      const headers = new Headers(res.headers);
      if (!headers.has("cache-control")) {
        headers.set(
          "cache-control",
          assetPath.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
        );
      }
      return new Response(res.body, {
        status: res.status,
        statusText: res.statusText,
        headers,
      });
    },
  });

  // Immediately kick off background execution on Cloudflare Workers when a job is created/resumed/retried:
  // - Paid with GC_QUEUE: pushes a self-chaining Queue message so it runs unattended to 100% completion.
  // - Free without Queue: runs an immediate bounded step via ctx.waitUntil; Cron Trigger drains the rest.
  created.migrations.setOnJobQueued((jobId) => {
    if (env.GC_QUEUE) {
      const p = env.GC_QUEUE.send({ kind: "storage_migration", jobId, maxItems: 3 }).catch((err) =>
        console.error("[PlaneFS Worker Migration Queue Enqueue Error]", err),
      );
      if (waitUntil) waitUntil(p);
      else void p;
    } else if (waitUntil) {
      waitUntil(
        created.migrations.stepJob(jobId, 2).catch((err) =>
          console.error("[PlaneFS Worker Migration Background Step Error]", err),
        ),
      );
    }
  });

  return created;
}

export default {
  async fetch(request: Request, env: CloudflareWorkerEnv, ctx: ExecutionContext): Promise<Response> {
    const reqOrigin = new URL(request.url).origin;
    const { app } = buildWorkerPlanefs(env, reqOrigin, (p) => ctx.waitUntil(p));
    return await app.fetch(request, env, ctx);
  },

  async scheduled(_event: ScheduledEvent, env: CloudflareWorkerEnv, ctx: ExecutionContext): Promise<void> {
    const { engine, migrations } = buildWorkerPlanefs(
      env,
      env.BETTER_AUTH_URL || "https://planefs.workers.dev",
      (p) => ctx.waitUntil(p),
    );
    ctx.waitUntil(
      (async () => {
        await engine.runGcSweep(false);
        await migrations.tickActiveJobs(2, 4);
      })(),
    );
  },

  async queue(batch: MessageBatch<{ kind: string; jobId?: string; maxItems?: number }>, env: CloudflareWorkerEnv, ctx: ExecutionContext): Promise<void> {
    const { engine, migrations } = buildWorkerPlanefs(
      env,
      env.BETTER_AUTH_URL || "https://planefs.workers.dev",
      (p) => ctx.waitUntil(p),
    );
    for (const msg of batch.messages) {
      try {
        if (msg.body?.kind === "gc_chunks") {
          await engine.runGcSweep(false);
        } else if (msg.body?.kind === "manifest_snapshot") {
          await engine.createAndPinTelegramManifestSnapshot();
        } else if (msg.body?.kind === "storage_migration") {
          if (msg.body.jobId) {
            const res = await migrations.stepJob(msg.body.jobId, msg.body.maxItems ?? 3);
            // Self-chain seamlessly until 100% finished even with browser closed!
            if (res.hasMore && env.GC_QUEUE) {
              await env.GC_QUEUE.send({
                kind: "storage_migration",
                jobId: msg.body.jobId,
                maxItems: msg.body.maxItems ?? 3,
              });
            }
          } else {
            await migrations.tickActiveJobs(2, msg.body.maxItems ?? 3);
          }
        }
        msg.ack();
      } catch {
        msg.retry();
      }
    }
  },
};
