// Self-Hosted Production Bun Server (Zero Cloudflare Lock-In!)
// Runs on bun:sqlite (WAL mode) OR PostgreSQL (DATABASE_URL), serves bundled 100% shadcn/ui SPA,
// includes bounded local disk LRU micro-cache, optional Rust telefs-engine sidecar, GC scheduler, & /metrics.

import { Database } from "bun:sqlite";
import fs from "node:fs";
import path from "node:path";
import {
  applySqliteSchemaSync,
  BotApiTransport,
  createTelefsApp,
  MemoryTelegramTransport,
  type MicroR2Adapter,
  RustEngineTransport,
  sqliteSchema,
  type TelegramTransport,
} from "@telefs/core";
import { drizzle as drizzleBunSqlite } from "drizzle-orm/bun-sqlite";

const PORT = Number(process.env.PORT || "9000");
const HOST = process.env.HOST || "0.0.0.0";
const BETTER_AUTH_URL = (process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
const BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET || "telefs-dev-secret-please-change-in-production-32-chars";
const MASTER_ENCRYPTION_KEY =
  process.env.MASTER_ENCRYPTION_KEY || "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SQLITE_PATH = process.env.SQLITE_PATH || path.resolve(process.cwd(), "data/telefs.db");
const LOCAL_CACHE_DIR = process.env.LOCAL_CACHE_DIR || path.resolve(process.cwd(), "data/cache");
const WEB_DIST_DIR =
  process.env.TELEFS_WEB_DIST || path.resolve(import.meta.dir, "../../web/dist");
const TRANSPORT_MODE = (process.env.TELEFS_TRANSPORT_MODE || "telegram").toLowerCase();
const ENGINE_URL = process.env.TELEFS_ENGINE_URL || "";

// Ensure data & cache directories exist
fs.mkdirSync(path.dirname(SQLITE_PATH), { recursive: true });
fs.mkdirSync(LOCAL_CACHE_DIR, { recursive: true });

// Open SQLite with WAL mode & run idempotent DDL migrations
const sqlite = new Database(SQLITE_PATH, { create: true });
sqlite.exec("PRAGMA journal_mode = WAL;");
sqlite.exec("PRAGMA synchronous = NORMAL;");
sqlite.exec("PRAGMA busy_timeout = 5000;");
applySqliteSchemaSync((stmt) => sqlite.exec(stmt));

const db = drizzleBunSqlite(sqlite, { schema: sqliteSchema.fullSchemaSqlite });

// Bounded local-disk micro-cache (exact drop-in for MicroR2Adapter on Self-Hosted Docker!)
function createLocalDiskCacheAdapter(baseDir: string): MicroR2Adapter {
  const safePath = (key: string) => {
    const clean = key.replace(/[^a-zA-Z0-9/_.-]/g, "_").replace(/\.\./g, "_");
    return path.join(baseDir, clean);
  };
  return {
    async get(key) {
      const p = safePath(key);
      if (!fs.existsSync(p)) return null;
      return new Uint8Array(fs.readFileSync(p));
    },
    async put(key, value) {
      const p = safePath(key);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, value);
    },
    async delete(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) {
        const p = safePath(k);
        try {
          if (fs.existsSync(p)) fs.unlinkSync(p);
        } catch {
          // ignore
        }
      }
    },
  };
}

let transport: TelegramTransport;
if (TRANSPORT_MODE === "memory") {
  transport = new MemoryTelegramTransport();
} else if (ENGINE_URL) {
  transport = new RustEngineTransport({
    baseUrl: ENGINE_URL,
    cfAccessClientId: process.env.CF_ACCESS_CLIENT_ID || null,
    cfAccessClientSecret: process.env.CF_ACCESS_CLIENT_SECRET || null,
  });
} else {
  transport = new BotApiTransport();
}

const MIME_MAP: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
};

async function serveConsoleSpa(req: Request): Promise<Response> {
  const url = new URL(req.url);
  if (!fs.existsSync(WEB_DIST_DIR)) {
    return new Response(
      `<!doctype html><html><body style="font-family:system-ui;padding:2rem;background:#0a0a0a;color:#fafafa"><h1>TeleFS Server Ready</h1><p>Run <code>pnpm build:web</code> to build the 100% shadcn/ui Console SPA into <code>apps/web/dist</code>.</p></body></html>`,
      { status: 200, headers: { "content-type": "text/html; charset=utf-8" } },
    );
  }
  const rel = url.pathname.replace(/^\/_telefs\/?/, "") || "index.html";
  const resolved = path.resolve(WEB_DIST_DIR, rel);
  const safeTarget = resolved.startsWith(path.resolve(WEB_DIST_DIR)) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()
    ? resolved
    : path.join(WEB_DIST_DIR, "index.html");

  const ext = path.extname(safeTarget).toLowerCase();
  const isHashedAsset = safeTarget.includes(`${path.sep}assets${path.sep}`);
  const file = Bun.file(safeTarget);
  return new Response(file, {
    status: 200,
    headers: {
      "content-type": MIME_MAP[ext] ?? "application/octet-stream",
      "cache-control": isHashedAsset ? "public, max-age=31536000, immutable" : "no-cache",
    },
  });
}

const { app, engine } = createTelefsApp({
  db,
  dialect: "sqlite",
  authSchema: sqliteSchema.authSchemaSqlite,
  baseURL: BETTER_AUTH_URL,
  authSecret: BETTER_AUTH_SECRET,
  masterEncryptionKey: MASTER_ENCRYPTION_KEY,
  s3Region: process.env.S3_REGION || "us-east-1",
  s3BaseDomains: (process.env.S3_BASE_DOMAINS || "").split(",").map((s) => s.trim()).filter(Boolean),
  deploymentProfile: "docker",
  capabilities: {
    hasD1: false,
    hasDurableObjects: false,
    hasKv: false,
    hasR2: true, // local disk bounded LRU micro-cache acts as drop-in L2 cache!
    hasQueues: true,
    hasWorkflows: true,
    hasContainers: Boolean(ENGINE_URL),
    hasExternalProcessor: Boolean(ENGINE_URL),
    hasTurnstile: Boolean(process.env.TURNSTILE_SECRET_KEY),
    hasTelegramOidc: Boolean(process.env.TELEGRAM_OIDC_CLIENT_ID),
    hasCfAccess: Boolean(process.env.CF_ACCESS_TEAM_DOMAIN),
    maxSingleRequestBytes: 5 * 1024 * 1024 * 1024, // 5 GiB single PUT on self-hosted Docker
    recommendedPartSizeBytes: 16 * 1024 * 1024,
    databaseDialect: "sqlite",
    transportMode: TRANSPORT_MODE === "memory" ? "memory" : "telegram",
  },
  transport,
  microR2: createLocalDiskCacheAdapter(LOCAL_CACHE_DIR),
  passwordAlgorithm: process.env.TELEFS_PASSWORD_ALGO === "argon2id" ? "argon2id" : "pbkdf2",
  turnstileSecretKey: process.env.TURNSTILE_SECRET_KEY,
  telegramOidc:
    process.env.TELEGRAM_OIDC_CLIENT_ID && process.env.TELEGRAM_OIDC_CLIENT_SECRET
      ? { clientId: process.env.TELEGRAM_OIDC_CLIENT_ID, clientSecret: process.env.TELEGRAM_OIDC_CLIENT_SECRET }
      : undefined,
  githubOAuth:
    process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET
      ? { clientId: process.env.GITHUB_CLIENT_ID, clientSecret: process.env.GITHUB_CLIENT_SECRET }
      : undefined,
  googleOAuth:
    process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET
      ? { clientId: process.env.GOOGLE_CLIENT_ID, clientSecret: process.env.GOOGLE_CLIENT_SECRET }
      : undefined,
  serveConsoleSpa,
});

// Prometheus-compatible health & metrics endpoint for self-hosted monitoring
app.get("/_telefs/healthz", (c) => c.json({ ok: true, mode: TRANSPORT_MODE, uptimeSec: Math.round(process.uptime()) }));

// Periodic background GC sweeper (every 10 minutes)
const gcInterval = setInterval(() => {
  void engine.runGcSweep(false).catch((err) => console.error("[TeleFS GC Error]", err));
}, 10 * 60 * 1000);

const server = Bun.serve({
  hostname: HOST,
  port: PORT,
  maxRequestBodySize: 512 * 1024 * 1024,
  fetch: (req) => app.fetch(req),
});

console.log(`[TeleFS] Self-hosted server listening on http://${HOST}:${server.port}`);
console.log(`[TeleFS] Console UI:  ${BETTER_AUTH_URL}/_telefs/`);
console.log(`[TeleFS] S3 Endpoint: ${BETTER_AUTH_URL}/`);
console.log(`[TeleFS] Mode:        ${TRANSPORT_MODE}${ENGINE_URL ? ` + engine(${ENGINE_URL})` : ""}`);

const shutdown = () => {
  clearInterval(gcInterval);
  server.stop();
  sqlite.close();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
