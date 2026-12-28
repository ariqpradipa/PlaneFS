// Unified Zero-Collision Hono Application Factory for BOTH Cloudflare Workers and Self-Hosted Bun Docker
// Guarantees 0% collision between S3 buckets (RFC 1123 forbids underscores) and Console/Auth/API (/_planefs/*).

import type { DeploymentProfile, SystemStatusDTO } from "@planefs/contracts";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { createManagementApi } from "./api/management.js";
import { type BetterAuthSecondaryStorage, createPlanefsAuth } from "./auth/create-auth.js";
import { normalizeMasterKey } from "./crypto/pfenc.js";
import * as sqliteSchema from "./db/schema.sqlite.js";
import { createPlanefsMcpRouter } from "./mcp/server.js";
import { createMediaStreamRouter } from "./media/stream-router.js";
import { createS3Handler } from "./s3/router.js";
import { appendSignedAuditLog, applyHttpSecurityHeaders, isTrustedCsrfOrigin } from "./security/hardening.js";
import { type EdgeCacheAdapter, type MicroR2Adapter, PlanefsStorageEngine } from "./storage/engine.js";
import type { BotPoolCoordinator, TelegramTransport } from "./telegram/types.js";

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

  const engine = new PlanefsStorageEngine({
    db: opts.db,
    masterEncryptionKey: opts.masterEncryptionKey,
    defaultTransport: opts.transport,
    coordinator: opts.coordinator,
    microR2: opts.microR2,
    edgeCache: opts.edgeCache,
  });

  const s3BaseDomains = opts.s3BaseDomains ?? [];
  const s3Handler = createS3Handler({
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

  const mgmtApi = createManagementApi({
    db: opts.db,
    auth,
    engine,
    masterEncryptionKey: opts.masterEncryptionKey,
    baseURL: opts.baseURL,
    s3Region: opts.s3Region ?? "us-east-1",
    deploymentProfile: opts.deploymentProfile,
    capabilities: opts.capabilities,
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
    masterEncryptionKey: opts.masterEncryptionKey,
    baseURL: opts.baseURL,
    s3Region: opts.s3Region ?? "us-east-1",
    deploymentProfile: opts.deploymentProfile,
    capabilities: opts.capabilities,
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
          const reqOrigin = new URL(c.req.url).origin;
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

  // 2.5 High-Speed Media Streaming Gateway (/_planefs/stream/:bucket/* — Video, Audio, HLS, DASH, VLC/MPV)
  app.route("/_planefs/stream", mediaStreamRouter);

  // 2.6 Enterprise Scoped Streamable HTTP MCP Server (/_planefs/mcp)
  app.route("/_planefs/mcp", mcpRouter);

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

  return { app, auth, engine };
}
