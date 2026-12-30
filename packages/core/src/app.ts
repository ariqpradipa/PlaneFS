// Unified Zero-Collision Hono Application Factory for BOTH Cloudflare Workers and Self-Hosted Bun Docker
// Guarantees 0% collision between S3 buckets (RFC 1123 forbids underscores) and Console/Auth/API (/_planefs/*).

import type { DeploymentProfile, SystemStatusDTO } from "@planefs/contracts";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { createLiveTelemetryTracker, createManagementApi } from "./api/management.js";
import { type BetterAuthSecondaryStorage, createPlanefsAuth } from "./auth/create-auth.js";
import { normalizeMasterKey } from "./crypto/pfenc.js";
import * as sqliteSchema from "./db/schema.sqlite.js";
import { createPlanefsMcpRouter } from "./mcp/server.js";
import { createMediaStreamRouter } from "./media/stream-router.js";
import { createS3Handler } from "./s3/router.js";
import {
  appendSignedAuditLog,
  applyHttpSecurityHeaders,
  isTrustedCsrfOrigin,
  resolvePublicRequestOrigin,
} from "./security/hardening.js";
import { type EdgeCacheAdapter, type MicroR2Adapter, PlanefsStorageEngine } from "./storage/engine.js";
import { StorageMigrationManager, type StorageMigrationManagerOptions } from "./storage/migrations.js";
import { type LocalTelegramFileDeleter, type LocalTelegramFileReader } from "./telegram/bot-api.js";
import { RustEngineTransport } from "./telegram/engine-client.js";
import type { BotPoolCoordinator, TelegramTransport } from "./telegram/types.js";
import { createWebDavRouter, DAV_MOUNT_PREFIX } from "./webdav/router.js";
import { authenticateWebDavRequest, WEBDAV_WWW_AUTHENTICATE } from "./webdav/auth.js";
import { buildMultistatusXml, DAV_NS } from "./webdav/xml.js";

export interface PlanefsAppOptions {
  db: any;
  dialect: "sqlite" | "pg";
  authSchema?: Record<string, any>;
  baseURL: string;
  authSecret: string;
  masterEncryptionKey: string;
  s3Region?: string;
  s3BaseDomains?: string[];
  deploymentProfile: DeploymentProfile;
  capabilities: SystemStatusDTO["capabilities"];
  transport: TelegramTransport;
  coordinator?: BotPoolCoordinator;
  microR2?: MicroR2Adapter;
  edgeCache?: EdgeCacheAdapter;
  secondaryStorage?: BetterAuthSecondaryStorage;
  passwordAlgorithm?: "pbkdf2" | "argon2id";
  waitUntil?: (p: Promise<unknown>) => void;
  turnstileSecretKey?: string;
  telegramOidc?: { clientId: string; clientSecret: string };
  githubOAuth?: { clientId: string; clientSecret: string };
  googleOAuth?: { clientId: string; clientSecret: string };
  cfAccessOidc?: { teamDomain: string; clientId: string; clientSecret: string };
  /** Serves /_planefs/* static SPA files & /_planefs/index.html fallback */
  serveConsoleSpa?: (req: Request) => Promise<Response>;
  /** Allow HTTP Basic Auth on WebDAV over plain non-loopback HTTP (default: false -> 426 Upgrade Required) */
  allowInsecureWebDavHttp?: boolean;
  /** Optional safe local-disk reader for `telegram-bot-api --local` absolute `file_path` downloads (self-hosted only) */
  readLocalTelegramFile?: LocalTelegramFileReader;
  /** Optional safe local-disk deleter for immediate post-read ephemeral cleanup during migrations/scrubs */
  deleteLocalTelegramFile?: LocalTelegramFileDeleter;
  /** Optional local-disk reclaim & headroom guard hook for self-hosted background storage migrations */
  reclaimLocalDisk?: StorageMigrationManagerOptions["reclaimLocalDisk"];
  /** Minimum free disk bytes before background migrations auto-pause to prevent ENOSPC (default: 512 MiB) */
  minFreeDiskBytes?: number;
  /** When true, untouched 16 MiB default pools auto-scale up to transport.maxChunkBytes (e.g. Local Bot API / PLANEFS_MAX_CHUNK_BYTES) */
  preferTransportChunkSize?: boolean;
  /** Optional hook invoked immediately when a storage migration job is created, resumed, or retried with pending work */
  onMigrationQueued?: (jobId: string) => void;
}

function isVirtualHostedS3(req: Request, baseDomains: string[]): boolean {
  if (baseDomains.length === 0) return false;
  const url = new URL(req.url);
  const hostNoPort = (req.headers.get("host") || url.host).toLowerCase().split(":")[0]!;
  for (const base of baseDomains) {
    const clean = base.toLowerCase().split(":")[0]!;
    if (clean && hostNoPort.endsWith(`.${clean}`)) return true;
  }
  return false;
}

function isBrowserNavigation(req: Request): boolean {
  if (req.method !== "GET") return false;
  const accept = req.headers.get("accept") ?? "";
  const mode = req.headers.get("sec-fetch-mode") ?? "";
  return mode === "navigate" || accept.includes("text/html");
}

function hasS3Auth(req: Request): boolean {
  if (req.headers.get("authorization")?.startsWith("AWS")) return true;
  const url = new URL(req.url);
  return url.searchParams.has("X-Amz-Algorithm") || url.searchParams.has("AWSAccessKeyId");
}

export function createPlanefsApp(opts: PlanefsAppOptions) {
  const masterKeyPromise = normalizeMasterKey(opts.masterEncryptionKey);

  const writeSignedAudit = async (ev: {
    action: string;
    target: string;
    actorUserId?: string | null;
    actorEmail?: string | null;
    organizationId?: string | null;
    status?: "ok" | "warn" | "error";
    details?: Record<string, unknown>;
  }) => {
    try {
      const mk = await masterKeyPromise;
      await appendSignedAuditLog({
        db: opts.db,
        masterKey: mk,
        actorUserId: ev.actorUserId ?? null,
        actorEmail: ev.actorEmail ?? "system",
        organizationId: ev.organizationId ?? null,
        action: ev.action,
        target: ev.target,
        status: ev.status ?? "ok",
        details: ev.details,
      });
    } catch {
      // non-fatal
    }
  };

  const auth = createPlanefsAuth({
    db: opts.db,
    dialect: opts.dialect,
    authSchema: opts.authSchema ?? sqliteSchema.authSchemaSqlite,
    baseURL: opts.baseURL,
    authSecret: opts.authSecret,
    masterEncryptionKey: opts.masterEncryptionKey,
    passwordAlgorithm: opts.passwordAlgorithm ?? "pbkdf2",
    secondaryStorage: opts.secondaryStorage,
    waitUntil: opts.waitUntil,
    turnstileSecretKey: opts.turnstileSecretKey,
    telegramOidc: opts.telegramOidc,
    githubOAuth: opts.githubOAuth,
    googleOAuth: opts.googleOAuth,
    cfAccessOidc: opts.cfAccessOidc,
    onAuditEvent: writeSignedAudit,
  });

  // Mint & cache short-lived Better Auth EdDSA JWKS JWTs for authenticating against Rust `planefs-engine`
  // (Docker Compose, Bare-Metal Fullstack, Cloudflare Paid Containers, and External VPS Processors).
  let cachedEngineJwt: { token: string; expiresAt: number } | null = null;
  const getEngineJwt = async (): Promise<string | null> => {
    const now = Date.now();
    if (cachedEngineJwt && cachedEngineJwt.expiresAt > now + 30_000) {
      return cachedEngineJwt.token;
    }
    try {
      const res = await (auth.api as any).signJWT({
        body: {
          payload: {
            sub: "planefs-core",
            role: "service",
            iss: opts.baseURL,
          },
        },
      });
      const token = typeof res?.token === "string" ? res.token : null;
      if (token) {
        // Better Auth jwt() plugin issues 5-minute EdDSA JWTs; cache for 3.5 minutes
        cachedEngineJwt = { token, expiresAt: now + 210_000 };
        return token;
      }
    } catch (err) {
      console.error("[PlaneFS Engine JWT Error]", err);
    }
    return null;
  };

  if (opts.transport instanceof RustEngineTransport && !opts.transport.hasAuthTokenProvider()) {
    opts.transport.setAuthTokenProvider(getEngineJwt);
  }

  const telemetry = createLiveTelemetryTracker();

  const engine = new PlanefsStorageEngine({
    db: opts.db,
    masterEncryptionKey: opts.masterEncryptionKey,
    defaultTransport: opts.transport,
    coordinator: opts.coordinator,
    microR2: opts.microR2,
    edgeCache: opts.edgeCache,
    getEngineJwt,
    readLocalTelegramFile: opts.readLocalTelegramFile,
    deleteLocalTelegramFile: opts.deleteLocalTelegramFile,
    preferTransportChunkSize: opts.preferTransportChunkSize,
    onMetricsEvent: (ev) => telemetry.recordEngineEvent(ev),
  });
  const migrations = new StorageMigrationManager(engine, {
    onJobQueued: opts.onMigrationQueued,
    reclaimLocalDisk: opts.reclaimLocalDisk,
    minFreeDiskBytes: opts.minFreeDiskBytes,
  });

  const s3BaseDomains = opts.s3BaseDomains ?? [];
  const rawS3Handler = createS3Handler({
    engine,
    masterEncryptionKey: opts.masterEncryptionKey,
    region: opts.s3Region ?? "us-east-1",
    baseDomains: s3BaseDomains,
    deploymentProfile: opts.deploymentProfile,
    onAudit: (ev) => {
      const p = writeSignedAudit({
        action: ev.action,
        target: ev.target,
        actorUserId: ev.actorUserId,
        actorEmail: ev.actorUserId ? `s3:${ev.actorUserId}` : "s3:anonymous",
        status: ev.status ?? "ok",
      });
      if (opts.waitUntil) opts.waitUntil(p);
      else void p;
    },
  });
  const s3Handler: typeof rawS3Handler = async (c) => {
    telemetry.recordS3Op();
    return await rawS3Handler(c);
  };

  const mgmtApi = createManagementApi({
    db: opts.db,
    auth,
    engine,
    migrations,
    masterEncryptionKey: opts.masterEncryptionKey,
    baseURL: opts.baseURL,
    s3Region: opts.s3Region ?? "us-east-1",
    deploymentProfile: opts.deploymentProfile,
    capabilities: opts.capabilities,
    telemetry,
  });

  const mediaStreamRouter = createMediaStreamRouter({
    db: opts.db,
    auth,
    engine,
    masterEncryptionKey: opts.masterEncryptionKey,
    deploymentProfile: opts.deploymentProfile,
  });

  const mcpRouter = createPlanefsMcpRouter({
    db: opts.db,
    auth,
    engine,
    migrations,
    masterEncryptionKey: opts.masterEncryptionKey,
    baseURL: opts.baseURL,
    s3Region: opts.s3Region ?? "us-east-1",
    deploymentProfile: opts.deploymentProfile,
    capabilities: opts.capabilities,
  });

  const webdavRouter = createWebDavRouter({
    db: opts.db,
    auth,
    engine,
    masterEncryptionKey: opts.masterEncryptionKey,
    baseURL: opts.baseURL,
    deploymentProfile: opts.deploymentProfile,
    allowInsecureHttp: opts.allowInsecureWebDavHttp,
  });

  const app = new Hono();

  // Global Defense-in-Depth HTTP Security Headers (HSTS, CSP, nosniff, X-Frame-Options, Referrer-Policy, no-store on API)
  app.use("*", async (c, next) => {
    await next();
    if (c.res) {
      applyHttpSecurityHeaders(c.res, c.req.raw);
    }
  });

  // Strict CSRF Origin verification on all state-changing Management API requests authenticated via session cookie
  app.use("/_planefs/api/v1/*", async (c, next) => {
    if (!isTrustedCsrfOrigin(c.req.raw, opts.baseURL)) {
      return c.json({ error: "CSRF origin validation failed" }, 403);
    }
    await next();
  });

  // CORS for Management API & Better Auth (supports separate Vite dev origin during local dev)
  app.use(
    "/_planefs/api/*",
    cors({
      origin: (origin, c) => {
        if (!origin) return "";
        try {
          const reqOrigin = resolvePublicRequestOrigin(c.req.raw, opts.baseURL);
          const allowed = new Set([
            new URL(opts.baseURL).origin,
            reqOrigin,
            "http://localhost:5173",
            "http://localhost:9000",
            "http://localhost:8787",
          ]);
          return allowed.has(origin) ? origin : "";
        } catch {
          return origin;
        }
      },
      allowHeaders: ["Content-Type", "Authorization", "x-api-key", "x-captcha-response"],
      allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      credentials: true,
    }),
  );

  // Virtual-hosted S3 subdomains ALWAYS dispatch to S3 handler first
  app.use("*", async (c, next) => {
    if (isVirtualHostedS3(c.req.raw, s3BaseDomains)) {
      return await s3Handler(c);
    }
    await next();
  });

  // 0. Health check endpoint (registered before /_planefs/* SPA catch-all for Docker & Cloudflare monitors!)
  app.get("/_planefs/healthz", (c) =>
    c.json({
      ok: true,
      service: "planefs",
      profile: opts.deploymentProfile,
      transportMode: opts.capabilities.transportMode,
      ts: Date.now(),
    }),
  );

  // 1. Better Auth routes (/_planefs/api/auth/*)
  app.on(["GET", "POST", "OPTIONS"], "/_planefs/api/auth/*", (c) => {
    return auth.handler(c.req.raw);
  });

  // 2. PlaneFS Management REST API (/_planefs/api/v1/*)
  app.route("/_planefs/api/v1", mgmtApi);

  // 2.1 Terminal JSON 404 for unknown /_planefs/api/* routes (prevents fallthrough to SPA HTML 200 or S3 XML!)
  app.all("/_planefs/api/*", (c) =>
    c.json({ error: "API endpoint not found", path: new URL(c.req.url).pathname }, 404),
  );

  // 2.5 High-Speed Media Streaming Gateway (/_planefs/stream/:bucket/* — Video, Audio, HLS, DASH, VLC/MPV)
  app.route("/_planefs/stream", mediaStreamRouter);

  // 2.6 Enterprise Scoped Streamable HTTP MCP Server (/_planefs/mcp)
  app.route("/_planefs/mcp", mcpRouter);

  // 2.7 Native RFC 4918 Class 2 + RFC 4331 WebDAV Server (/_planefs/dav & /_planefs/dav/* — works on CF Free $0/mo!)
  // Handle exact /_planefs/dav directly without any auth-stripping 302 redirect!
  app.route("/_planefs/dav", webdavRouter);

  // 2.8 Windows Explorer WebClient (MiniRedir) root probe compatibility hooks BEFORE SPA & S3 handlers:
  // MiniRedir probes `OPTIONS /`, `PROPFIND /`, and `OPTIONS /_planefs/` when mapping `/_planefs/dav/`.
  // S3 CORS preflights (Access-Control-Request-Method) and authenticated S3 requests remain 100% untouched!
  const buildMiniRedirOptionsResponse = () =>
    new Response(null, {
      status: 200,
      headers: {
        DAV: "1, 2",
        "MS-Author-Via": "DAV",
        Allow: "OPTIONS, PROPFIND",
        "Accept-Ranges": "bytes",
        "Content-Length": "0",
      },
    });

  app.on("OPTIONS", ["/_planefs", "/_planefs/"], (c) => {
    if (!c.req.raw.headers.get("access-control-request-method")) {
      return buildMiniRedirOptionsResponse();
    }
    return new Response(null, { status: 204 });
  });

  app.on("OPTIONS", "/", async (c) => {
    if (!hasS3Auth(c.req.raw) && !c.req.raw.headers.get("access-control-request-method")) {
      return buildMiniRedirOptionsResponse();
    }
    return await s3Handler(c);
  });

  app.on("PROPFIND", "/", async (c) => {
    if (!hasS3Auth(c.req.raw)) {
      const authRes = await authenticateWebDavRequest({
        req: c.req.raw,
        db: opts.db,
        auth,
        masterEncryptionKey: opts.masterEncryptionKey,
        allowInsecureHttp: opts.allowInsecureWebDavHttp,
      });
      if (!authRes.ok) {
        if (authRes.status === 426) {
          return new Response(authRes.reason, {
            status: 426,
            headers: { Upgrade: "TLS/1.2, HTTP/1.1", Connection: "Upgrade" },
          });
        }
        return new Response(authRes.reason, {
          status: authRes.status,
          headers: authRes.status === 401 ? { "WWW-Authenticate": WEBDAV_WWW_AUTHENTICATE } : undefined,
        });
      }
      const xml = buildMultistatusXml([
        {
          href: "/",
          propstats: [
            {
              status: "HTTP/1.1 200 OK",
              props: [
                { ns: DAV_NS, name: "resourcetype", rawXml: "<D:collection/>" },
                { ns: DAV_NS, name: "displayname", text: "PlaneFS" },
              ],
            },
          ],
        },
        {
          href: `${DAV_MOUNT_PREFIX}/`,
          propstats: [
            {
              status: "HTTP/1.1 200 OK",
              props: [
                { ns: DAV_NS, name: "resourcetype", rawXml: "<D:collection/>" },
                { ns: DAV_NS, name: "displayname", text: "dav" },
              ],
            },
          ],
        },
      ]);
      return new Response(xml, {
        status: 207,
        headers: {
          "content-type": "application/xml; charset=utf-8",
          DAV: authRes.principal.readOnly ? "1" : "1, 2",
          "MS-Author-Via": "DAV",
        },
      });
    }
    return await s3Handler(c);
  });

  // 3. Console SPA (/_planefs & /_planefs/*)
  app.get("/_planefs", async (c) => {
    if (opts.serveConsoleSpa) {
      return await opts.serveConsoleSpa(c.req.raw);
    }
    return c.redirect("/_planefs/", 302);
  });
  app.get("/_planefs/*", async (c) => {
    if (opts.serveConsoleSpa) {
      return await opts.serveConsoleSpa(c.req.raw);
    }
    return c.html(
      `<!doctype html><html><body style="font-family:system-ui;padding:2rem;background:#0a0a0a;color:#fafafa"><h1>PlaneFS API Running</h1><p>Build the Console UI with <code>pnpm build:web</code> to serve the shadcn/ui dashboard at <code>/_planefs/</code>.</p></body></html>`,
    );
  });

  // 4. Root browser icon probes (/favicon.ico, /favicon.svg, /apple-touch-icon.png) without S3 auth -> serve Console icon
  const ROOT_ICON_MAP: Record<string, string> = {
    "/favicon.ico": "/_planefs/favicon.ico",
    "/favicon.svg": "/_planefs/favicon.svg",
    "/apple-touch-icon.png": "/_planefs/apple-touch-icon.png",
    "/apple-touch-icon-precomposed.png": "/_planefs/apple-touch-icon.png",
  };
  for (const [rootPath, consoleAssetPath] of Object.entries(ROOT_ICON_MAP)) {
    app.get(rootPath, async (c) => {
      const url = new URL(c.req.url);
      if (opts.serveConsoleSpa && !hasS3Auth(c.req.raw) && url.search === "") {
        const assetUrl = new URL(consoleAssetPath, url.origin);
        return await opts.serveConsoleSpa(new Request(assetUrl, { method: "GET", headers: c.req.raw.headers }));
      }
      return await s3Handler(c);
    });
  }

  // 5. Plain browser visit to "/" without S3 auth -> redirect smoothly to Console UI!
  app.get("/", async (c) => {
    if (isBrowserNavigation(c.req.raw) && !hasS3Auth(c.req.raw)) {
      return c.redirect("/_planefs/", 302);
    }
    return await s3Handler(c);
  });

  // 6. Everything else -> Full S3-Compatible Data Plane!
  app.all("*", (c) => s3Handler(c));

  return { app, auth, engine, migrations };
}
