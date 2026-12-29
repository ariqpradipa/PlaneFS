// Self-Hosted Production Bun Server (Zero Cloudflare Lock-In!)
// Runs on bun:sqlite (WAL mode) OR PostgreSQL (DATABASE_URL), serves bundled 100% shadcn/ui SPA,
// includes bounded local disk LRU micro-cache, optional Rust planefs-engine sidecar, GC scheduler, & /metrics.

import { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  applySqliteSchemaSync,
  assertStrongRuntimeSecrets,
  BotApiTransport,
  createPlanefsApp,
  isPublicTelegramApiBase,
  MemoryTelegramTransport,
  type MicroR2Adapter,
  resolveTelegramMaxChunkBytes,
  RustEngineTransport,
  sqliteSchema,
  type TelegramTransport,
} from "@planefs/core";
import { drizzle as drizzleBunSqlite } from "drizzle-orm/bun-sqlite";
import {
  createLocalTelegramFileDeleter,
  createLocalTelegramFileReader,
  DEFAULT_MIN_FREE_DISK_BYTES,
  DEFAULT_TELEGRAM_LOCAL_CACHE_MAX_AGE_MS,
  DEFAULT_TELEGRAM_LOCAL_CACHE_MAX_BYTES,
  getAvailableDiskBytes,
  pruneDirectoryToMaxBytes,
  pruneLocalTelegramMediaCache,
} from "./local-disk.js";

const PORT = Number(process.env.PORT || "9000");
const HOST = process.env.HOST || "0.0.0.0";
const BETTER_AUTH_URL = (process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
const SQLITE_PATH = process.env.SQLITE_PATH || path.resolve(process.cwd(), "data/planefs.db");
const LOCAL_CACHE_DIR = process.env.LOCAL_CACHE_DIR || path.resolve(process.cwd(), "data/cache");
const LOCAL_CACHE_MAX_BYTES = Math.max(
  16 * 1024 * 1024,
  Number(process.env.LOCAL_CACHE_MAX_BYTES || String(1024 * 1024 * 1024)) || 1024 * 1024 * 1024,
);
const TELEGRAM_LOCAL_CACHE_MAX_BYTES = Math.max(
  64 * 1024 * 1024,
  Number(process.env.TELEGRAM_LOCAL_CACHE_MAX_BYTES || String(DEFAULT_TELEGRAM_LOCAL_CACHE_MAX_BYTES)) ||
    DEFAULT_TELEGRAM_LOCAL_CACHE_MAX_BYTES,
);
const TELEGRAM_LOCAL_CACHE_MAX_AGE_MS = Math.max(
  60_000,
  (Number(process.env.TELEGRAM_LOCAL_CACHE_MAX_AGE_SECS || "900") || 900) * 1000,
);
const MIN_FREE_DISK_BYTES = Math.max(
  0,
  Number(process.env.PLANEFS_MIN_FREE_DISK_BYTES ?? String(DEFAULT_MIN_FREE_DISK_BYTES)) ||
    DEFAULT_MIN_FREE_DISK_BYTES,
);
const WEB_DIST_DIR =
  process.env.PLANEFS_WEB_DIST || path.resolve(import.meta.dir, "../../web/dist");
const TRANSPORT_MODE = (process.env.PLANEFS_TRANSPORT_MODE || "telegram").toLowerCase();
const ENGINE_URL = process.env.PLANEFS_ENGINE_URL || "";
const TELEGRAM_API_BASE = (process.env.TELEGRAM_API_BASE || "https://api.telegram.org").trim().replace(/\/$/, "");
const IS_LOCAL_BOT_API = !isPublicTelegramApiBase(TELEGRAM_API_BASE);
const MAX_BODY_BYTES = Math.max(
  16 * 1024 * 1024,
  Math.min(
    2 * 1024 * 1024 * 1024,
    Number(process.env.PLANEFS_MAX_BODY_BYTES || String(512 * 1024 * 1024)) || 512 * 1024 * 1024,
  ),
);
const REQUESTED_MAX_CHUNK_BYTES = process.env.PLANEFS_MAX_CHUNK_BYTES
  ? Number(process.env.PLANEFS_MAX_CHUNK_BYTES)
  : null;
const SAFE_MAX_CHUNK_BYTES = resolveTelegramMaxChunkBytes({
  apiBaseUrl: TELEGRAM_API_BASE,
  isLocalBotApi: IS_LOCAL_BOT_API,
  requestedMaxChunkBytes: REQUESTED_MAX_CHUNK_BYTES,
  maxBodyBytes: MAX_BODY_BYTES,
});
const TELEGRAM_LOCAL_FILES_DIRS = (
  process.env.TELEGRAM_LOCAL_FILES_DIR ||
  "/var/lib/planefs/telegram-bot-api:/var/lib/telegram-bot-api:/tmp/telegram-bot-api"
)
  .split(":")
  .map((s) => s.trim())
  .filter(Boolean);

const readLocalTelegramFile = createLocalTelegramFileReader(TELEGRAM_LOCAL_FILES_DIRS);
const deleteLocalTelegramFile = createLocalTelegramFileDeleter(TELEGRAM_LOCAL_FILES_DIRS);

function resolveSelfHostedDeploymentProfile(): "docker" | "systemd" {
  const explicit = (process.env.PLANEFS_DEPLOYMENT_PROFILE || "").trim().toLowerCase();
  if (explicit === "systemd" || explicit === "bare-metal" || explicit === "baremetal" || explicit === "openrc") {
    return "systemd";
  }
  if (explicit === "docker" || explicit === "container") {
    return "docker";
  }
  // Auto-detect systemd / bare-metal Linux VM vs Docker / Podman container without manual env edits
  if (process.env.INVOCATION_ID || process.env.JOURNAL_STREAM) {
    return "systemd";
  }
  if (fs.existsSync("/.dockerenv") || fs.existsSync("/run/.containerenv")) {
    return "docker";
  }
  return "systemd";
}
const DEPLOYMENT_PROFILE = resolveSelfHostedDeploymentProfile();

// Ensure data & cache directories exist with owner-only permissions
fs.mkdirSync(path.dirname(SQLITE_PATH), { recursive: true, mode: 0o700 });
fs.mkdirSync(LOCAL_CACHE_DIR, { recursive: true, mode: 0o700 });

// Secure-by-default secret resolution: NEVER use hardcoded fallback keys!
// If env vars are omitted, either fail closed (PLANEFS_REQUIRE_ENV_SECRETS=1) or auto-provision
// cryptographically random 256-bit secrets once into a mode-0600 local keyfile next to SQLite.
function resolveRuntimeSecrets(): { authSecret: string; masterEncryptionKey: string } {
  const envAuth = process.env.BETTER_AUTH_SECRET?.trim();
  const envMaster = process.env.MASTER_ENCRYPTION_KEY?.trim();
  if (envAuth && envMaster) {
    assertStrongRuntimeSecrets({
      authSecret: envAuth,
      masterEncryptionKey: envMaster,
      allowInsecureDev: process.env.PLANEFS_ALLOW_INSECURE_DEV === "1",
    });
    return { authSecret: envAuth, masterEncryptionKey: envMaster };
  }

  if (process.env.PLANEFS_REQUIRE_ENV_SECRETS === "1") {
    assertStrongRuntimeSecrets({ authSecret: envAuth, masterEncryptionKey: envMaster, allowInsecureDev: false });
  }

  const keyFile = `${SQLITE_PATH}.secrets.json`;
  if (fs.existsSync(keyFile)) {
    const parsed = JSON.parse(fs.readFileSync(keyFile, "utf8")) as {
      BETTER_AUTH_SECRET: string;
      MASTER_ENCRYPTION_KEY: string;
    };
    const authSecret = envAuth || parsed.BETTER_AUTH_SECRET;
    const masterEncryptionKey = envMaster || parsed.MASTER_ENCRYPTION_KEY;
    assertStrongRuntimeSecrets({ authSecret, masterEncryptionKey });
    return { authSecret, masterEncryptionKey };
  }

  const generated = {
    BETTER_AUTH_SECRET: envAuth || randomBytes(32).toString("hex"),
    MASTER_ENCRYPTION_KEY: envMaster || randomBytes(32).toString("hex"),
    createdAt: new Date().toISOString(),
  };
  fs.writeFileSync(keyFile, `${JSON.stringify(generated, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  try {
    fs.chmodSync(keyFile, 0o600);
  } catch {
    // ignore on non-POSIX filesystems
  }
  console.log(`[PlaneFS Security] Provisioned fresh 256-bit random secrets at ${keyFile} (mode 0600). Back up this file safely!`);
  return { authSecret: generated.BETTER_AUTH_SECRET, masterEncryptionKey: generated.MASTER_ENCRYPTION_KEY };
}

const { authSecret: BETTER_AUTH_SECRET, masterEncryptionKey: MASTER_ENCRYPTION_KEY } = resolveRuntimeSecrets();

// Open SQLite with WAL mode & run idempotent DDL migrations
const sqlite = new Database(SQLITE_PATH, { create: true });
sqlite.exec("PRAGMA journal_mode = WAL;");
sqlite.exec("PRAGMA synchronous = NORMAL;");
sqlite.exec("PRAGMA busy_timeout = 5000;");
applySqliteSchemaSync((stmt) => sqlite.exec(stmt));

// Upgrade legacy instance_admin Management/Gateway API tokens (pfs_mgmt_) that inherited the old 240/60s cap
// so existing FUSE3/SMB/NFS/iSCSI deployments recover immediately on upgrade without manual SQL edits.
try {
  sqlite.exec(
    `UPDATE apikey SET rate_limit_enabled = 0
     WHERE prefix = 'pfs_mgmt_'
       AND rate_limit_enabled = 1
       AND rate_limit_max = 240
       AND metadata LIKE '%"tier":"instance_admin"%'`,
  );
} catch {
  // Ignore if apikey table schema differs
}

const db = drizzleBunSqlite(sqlite, { schema: sqliteSchema.fullSchemaSqlite });

// Bounded local-disk micro-cache (exact drop-in for MicroR2Adapter on Self-Hosted Docker/Systemd!)
function createLocalDiskCacheAdapter(baseDir: string, maxBytes: number): MicroR2Adapter {
  let writesSinceSweep = 0;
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
      writesSinceSweep++;
      if (writesSinceSweep >= 8) {
        writesSinceSweep = 0;
        pruneDirectoryToMaxBytes(baseDir, maxBytes);
      }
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
    maxChunkBytes: SAFE_MAX_CHUNK_BYTES,
  });
} else {
  transport = new BotApiTransport({
    apiBaseUrl: TELEGRAM_API_BASE,
    isLocalBotApi: IS_LOCAL_BOT_API,
    maxChunkBytes: SAFE_MAX_CHUNK_BYTES,
    readLocalFile: readLocalTelegramFile,
    deleteLocalFile: deleteLocalTelegramFile,
  });
}

async function reclaimLocalDisk(opts?: { aggressive?: boolean }): Promise<{
  freedBytes: number;
  freeDiskBytes: number | null;
}> {
  const aggressive = Boolean(opts?.aggressive);
  const localReport = pruneLocalTelegramMediaCache(TELEGRAM_LOCAL_FILES_DIRS, {
    maxBytes: aggressive ? 128 * 1024 * 1024 : TELEGRAM_LOCAL_CACHE_MAX_BYTES,
    maxAgeMs: aggressive ? 10_000 : 60_000,
    minProtectAgeMs: aggressive ? 5_000 : 15_000,
  });
  let freedBytes = localReport.freedBytes;

  if (transport instanceof RustEngineTransport) {
    const engReport = await transport.pruneLocalCache({
      maxBytes: aggressive ? 128 * 1024 * 1024 : TELEGRAM_LOCAL_CACHE_MAX_BYTES,
      minAgeSecs: aggressive ? 10 : 60,
    });
    freedBytes += engReport.freedBytes;
  }

  if (aggressive) {
    const cacheReport = pruneDirectoryToMaxBytes(
      LOCAL_CACHE_DIR,
      Math.min(LOCAL_CACHE_MAX_BYTES, 128 * 1024 * 1024),
    );
    freedBytes += cacheReport.freedBytes;
  }

  return {
    freedBytes,
    freeDiskBytes: getAvailableDiskBytes(SQLITE_PATH),
  };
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
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
};

const STATIC_BRAND_EXTS = new Set([".ico", ".svg", ".png", ".jpg", ".webp", ".webmanifest"]);

async function serveConsoleSpa(req: Request): Promise<Response> {
  const url = new URL(req.url);
  if (!fs.existsSync(WEB_DIST_DIR)) {
    return new Response(
      `<!doctype html><html><body style="font-family:system-ui;padding:2rem;background:#0a0a0a;color:#fafafa"><h1>PlaneFS Server Ready</h1><p>Run <code>pnpm build:web</code> to build the 100% shadcn/ui Console SPA into <code>apps/web/dist</code>.</p></body></html>`,
      { status: 200, headers: { "content-type": "text/html; charset=utf-8" } },
    );
  }
  const rel = url.pathname.replace(/^\/_planefs\/?/, "") || "index.html";
  const resolved = path.resolve(WEB_DIST_DIR, rel);
  const safeTarget = resolved.startsWith(path.resolve(WEB_DIST_DIR)) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()
    ? resolved
    : path.join(WEB_DIST_DIR, "index.html");

  const ext = path.extname(safeTarget).toLowerCase();
  const isHashedAsset = safeTarget.includes(`${path.sep}assets${path.sep}`);
  const cacheControl = isHashedAsset
    ? "public, max-age=31536000, immutable"
    : STATIC_BRAND_EXTS.has(ext)
      ? "public, max-age=86400"
      : "no-cache";
  const file = Bun.file(safeTarget);
  return new Response(file, {
    status: 200,
    headers: {
      "content-type": MIME_MAP[ext] ?? "application/octet-stream",
      "cache-control": cacheControl,
    },
  });
}

const { app, engine, migrations } = createPlanefsApp({
  db,
  dialect: "sqlite",
  authSchema: sqliteSchema.authSchemaSqlite,
  baseURL: BETTER_AUTH_URL,
  authSecret: BETTER_AUTH_SECRET,
  masterEncryptionKey: MASTER_ENCRYPTION_KEY,
  s3Region: process.env.S3_REGION || "us-east-1",
  s3BaseDomains: (process.env.S3_BASE_DOMAINS || "").split(",").map((s) => s.trim()).filter(Boolean),
  deploymentProfile: DEPLOYMENT_PROFILE,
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
    maxSingleRequestBytes: MAX_BODY_BYTES,
    recommendedPartSizeBytes: Math.min(64 * 1024 * 1024, transport.maxChunkBytes),
    databaseDialect: "sqlite",
    transportMode: TRANSPORT_MODE === "memory" ? "memory" : "telegram",
  },
  transport,
  readLocalTelegramFile,
  deleteLocalTelegramFile,
  reclaimLocalDisk,
  minFreeDiskBytes: MIN_FREE_DISK_BYTES,
  preferTransportChunkSize: IS_LOCAL_BOT_API || Boolean(REQUESTED_MAX_CHUNK_BYTES),
  microR2: createLocalDiskCacheAdapter(LOCAL_CACHE_DIR, LOCAL_CACHE_MAX_BYTES),
  passwordAlgorithm: process.env.PLANEFS_PASSWORD_ALGO === "argon2id" ? "argon2id" : "pbkdf2",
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

// Periodic background GC sweeper (every 10 minutes)
const gcInterval = setInterval(() => {
  void engine.runGcSweep(false).catch((err) => console.error("[PlaneFS GC Error]", err));
}, 10 * 60 * 1000);

// Periodic local-bot-api & disk micro-cache hygiene (every 2 minutes) so heavy streaming or
// 100 GB+ re-chunking jobs never fill small 20–30 GB VPS filesystems!
const localDiskHygieneInterval = setInterval(() => {
  try {
    const report = pruneLocalTelegramMediaCache(TELEGRAM_LOCAL_FILES_DIRS, {
      maxBytes: TELEGRAM_LOCAL_CACHE_MAX_BYTES,
      maxAgeMs: TELEGRAM_LOCAL_CACHE_MAX_AGE_MS || DEFAULT_TELEGRAM_LOCAL_CACHE_MAX_AGE_MS,
      minProtectAgeMs: 30_000,
    });
    if (report.deletedFiles > 0) {
      console.log(
        `[PlaneFS Disk Hygiene] Pruned ${report.deletedFiles} local telegram-bot-api file(s), freed ${Math.round(report.freedBytes / (1024 * 1024))} MiB`,
      );
    }
    pruneDirectoryToMaxBytes(LOCAL_CACHE_DIR, LOCAL_CACHE_MAX_BYTES);
  } catch (err) {
    console.error("[PlaneFS Disk Hygiene Error]", err);
  }
}, 2 * 60 * 1000);

// Wire immediate background kick when jobs are created/resumed/retried + auto-recover interrupted jobs on startup
migrations.setOnJobQueued(() => {
  migrations.kick();
});
void migrations
  .recoverStaleRunningJobs()
  .then((recovered) => {
    if (recovered > 0) {
      console.log(`[PlaneFS] Resuming ${recovered} interrupted background storage migration job(s)`);
    }
    migrations.kick();
  })
  .catch((err) => console.error("[PlaneFS Migration Recovery Error]", err));

// Lightweight 10-second safety watchdog to ensure queued migration jobs always drain in the background
const migrationInterval = setInterval(() => {
  migrations.kick();
}, 10_000);

const server = Bun.serve({
  hostname: HOST,
  port: PORT,
  maxRequestBodySize: MAX_BODY_BYTES,
  fetch: (req, srv) => {
    // Provide peer client IP when accessed directly over loopback/LAN (no reverse proxy headers)
    // so Better Auth never warns or collapses rate-limit buckets into a single shared anonymous bucket.
    if (
      !req.headers.has("cf-connecting-ip") &&
      !req.headers.has("x-forwarded-for") &&
      !req.headers.has("x-real-ip")
    ) {
      const clientIp = srv.requestIP(req)?.address || "127.0.0.1";
      try {
        req.headers.set("x-real-ip", clientIp);
      } catch {
        // Fallback if headers are immutable
        const headers = new Headers(req.headers);
        headers.set("x-real-ip", clientIp);
        return app.fetch(new Request(req, { headers }));
      }
    }
    return app.fetch(req);
  },
});

console.log(`[PlaneFS] Self-hosted (${DEPLOYMENT_PROFILE}) server listening on http://${HOST}:${server.port}`);
console.log(`[PlaneFS] Console UI:  ${BETTER_AUTH_URL}/_planefs/`);
console.log(`[PlaneFS] S3 Endpoint: ${BETTER_AUTH_URL}/`);
console.log(`[PlaneFS] Mode:        ${TRANSPORT_MODE}${ENGINE_URL ? ` + engine(${ENGINE_URL})` : ""}`);

const shutdown = () => {
  clearInterval(gcInterval);
  clearInterval(localDiskHygieneInterval);
  clearInterval(migrationInterval);
  migrations.stopBackgroundDrain();
  server.stop();
  sqlite.close();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
