// High-Speed Media Streaming Gateway (`/_telefs/stream/:bucket/*`)
// Built for Video, Audio, Movies, Music, HLS (.m3u8), DASH (.mpd), Subtitles (.vtt/.srt),
// and external players (VLC, MPV, IINA, Infuse, Kodi, Jellyfin, Safari AVPlayer, Chrome, Firefox):
// - Instant timestamp seeking via RFC 9110 Range + If-Range + TFENC1 64 KiB frame decryption
// - Bounded 2-chunk parallel read-ahead prefetch for smooth 2x–3x playback speed & high-bitrate 4K
// - Adaptive 16 MiB sliding-window HTTP 206 on Cloudflare Free (unlimited movie length in $0 plan!)
// - Prefix-scoped HMAC-SHA-256 streaming tokens with automatic HLS (.m3u8) segment rewriting

import type { DeploymentProfile } from "@telefs/contracts";
import { and, eq } from "drizzle-orm";
import { Hono } from "hono";
import type { TelefsAuth } from "../auth/create-auth.js";
import { normalizeMasterKey } from "../crypto/tfenc.js";
import * as schema from "../db/schema.sqlite.js";
import {
  evaluateBucketPolicy,
  evaluateIfRange,
  evaluateReadConditionals,
  parseHttpRangeHeader,
} from "../s3/conditionals.js";
import { formatHttpDate, quoteEtag } from "../s3/xml.js";
import { S3DomainError, type TelefsStorageEngine } from "../storage/engine.js";
import {
  detectMediaKind,
  isHlsPlaylistKey,
  isWebRenderableImage,
  resolveStreamingContentType,
  rewriteHlsPlaylistWithToken,
  verifyStreamToken,
} from "./mime.js";
import { RustEngineTransport } from "../telegram/engine-client.js";

export interface MediaStreamRouterDeps {
  db: any;
  auth: TelefsAuth;
  engine: TelefsStorageEngine;
  masterEncryptionKey: string;
  deploymentProfile: DeploymentProfile;
  /** Optional explicit open-range window override (default: 16 MiB on CF Free without VPS, unlimited otherwise) */
  openRangeWindowBytes?: number;
}

const CF_FREE_OPEN_RANGE_WINDOW_BYTES = 16 * 1024 * 1024; // 16 MiB (1-2 Telegram chunks = 2-4 subrequests on CF Free!)
const MAX_HLS_REWRITE_BYTES = 4 * 1024 * 1024; // 4 MiB safety cap for in-memory .m3u8 text rewriting

function decodeKeyPath(raw: string): string {
  return raw
    .split("/")
    .map((seg) => {
      try {
        return decodeURIComponent(seg);
      } catch {
        return seg;
      }
    })
    .join("/");
}

function applyStreamCorsHeaders(h: Headers, req: Request) {
  const origin = req.headers.get("origin");
  h.set("Access-Control-Allow-Origin", origin || "*");
  h.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
  h.set("Access-Control-Allow-Headers", "Range, If-Range, If-None-Match, If-Modified-Since, Authorization, x-api-key");
  h.set("Access-Control-Expose-Headers", "Accept-Ranges, Content-Range, Content-Length, Content-Type, ETag, Last-Modified");
  if (origin) {
    h.set("Access-Control-Allow-Credentials", "true");
    h.set("Vary", "Origin");
  }
}

export function createMediaStreamRouter(deps: MediaStreamRouterDeps) {
  const router = new Hono();
  const db = deps.db;
  const masterKeyPromise = normalizeMasterKey(deps.masterEncryptionKey);

  router.options("/:bucket/*", (c) => {
    const h = new Headers();
    applyStreamCorsHeaders(h, c.req.raw);
    h.set("Access-Control-Max-Age", "86400");
    return new Response(null, { status: 204, headers: h });
  });

  router.on(["GET", "HEAD"], "/:bucket/*", async (c) => {
    const req = c.req.raw;
    const method = req.method.toUpperCase();
    const url = new URL(req.url);
    const bucketName = decodeURIComponent(c.req.param("bucket") ?? "");
    const prefixBase = `/_telefs/stream/${encodeURIComponent(bucketName)}/`;
    const rawPrefixBase = `/_telefs/stream/${bucketName}/`;
    const rawKey = url.pathname.startsWith(prefixBase)
      ? url.pathname.slice(prefixBase.length)
      : url.pathname.startsWith(rawPrefixBase)
        ? url.pathname.slice(rawPrefixBase.length)
        : "";
    const key = decodeKeyPath(rawKey.replace(/^\/+/, ""));

    if (!bucketName || !key) {
      return c.json({ error: "Missing bucket or media object key" }, 400);
    }

    const [bucket] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, bucketName)).limit(1);
    if (!bucket) {
      return c.json({ error: "Bucket not found" }, 404);
    }

    // Authorize via: (1) ?token= signed stream token, (2) Better Auth session cookie/Bearer, or (3) public Bucket Policy
    const tokenParam = url.searchParams.get("token");
    let authorized = false;

    if (tokenParam) {
      const masterKey = await masterKeyPromise;
      const check = await verifyStreamToken({
        masterKey,
        token: tokenParam,
        bucket: bucket.name,
        key,
      });
      if (!check.valid) {
        return c.json({ error: check.reason }, 403);
      }
      // Verify issuing user is not banned (instant revocation!)
      const [u] = await db
        .select({ banned: schema.user.banned })
        .from(schema.user)
        .where(eq(schema.user.id, check.claims.u))
        .limit(1);
      if (u?.banned) {
        return c.json({ error: "Stream token revoked" }, 403);
      }
      authorized = true;
    }

    const userCanReadBucket = async (userId: string, role: string): Promise<boolean> => {
      if (role === "admin" || bucket.ownerUserId === userId) return true;
      if (bucket.ownerType === "organization" && bucket.ownerOrgId) {
        const [m] = await db
          .select()
          .from(schema.member)
          .where(and(eq(schema.member.organizationId, bucket.ownerOrgId), eq(schema.member.userId, userId)))
          .limit(1);
        return Boolean(m);
      }
      return false;
    };

    // (2) Direct REST Management API Key (`x-api-key: tfs_mgmt_...`)
    if (!authorized) {
      const rawApiKey = req.headers.get("x-api-key");
      if (rawApiKey) {
        try {
          const verified = await (deps.auth.api as any).verifyApiKey({ body: { key: rawApiKey } });
          if (verified?.valid && verified?.key?.referenceId) {
            const [u] = await db
              .select()
              .from(schema.user)
              .where(eq(schema.user.id, verified.key.referenceId))
              .limit(1);
            if (u && !u.banned && (await userCanReadBucket(u.id, u.role ?? "user"))) {
              authorized = true;
            }
          }
        } catch {
          // fall through
        }
      }
    }

    // (3) Better Auth session cookie OR `Authorization: Bearer <token>`
    if (!authorized) {
      try {
        const session = await deps.auth.api.getSession({ headers: req.headers });
        if (session?.user && !(session.user as any).banned) {
          if (await userCanReadBucket(session.user.id, (session.user as any).role ?? "user")) {
            authorized = true;
          }
        }
      } catch {
        // fall through to public bucket policy
      }
    }

    if (!authorized) {
      const policyDecision = evaluateBucketPolicy({
        policyJson: bucket.policyJson,
        principal: "*",
        action: "s3:GetObject",
        bucketName: bucket.name,
        key,
      });
      if (policyDecision === "allow") authorized = true;
    }

    if (!authorized) {
      return c.json({ error: "Authentication or valid streaming token required" }, 401);
    }

    const version = await deps.engine.getObjectVersion(bucket.id, key, url.searchParams.get("versionId"));
    if (!version || version.isDeleteMarker) {
      return c.json({ error: "Media object not found" }, 404);
    }

    // Conditional caching (304 Not Modified / 412 Precondition Failed)
    const cond = evaluateReadConditionals(req.headers, version.etag, version.createdAt);
    if (cond.status === 412) return new Response(null, { status: 412 });
    if (cond.status === 304) {
      const h = new Headers();
      applyStreamCorsHeaders(h, req);
      h.set("etag", quoteEtag(version.etag));
      h.set("last-modified", formatHttpDate(version.createdAt));
      return new Response(null, { status: 304, headers: h });
    }

    const contentType = resolveStreamingContentType(key, version.contentType);
    const mediaKind = detectMediaKind(key, contentType);
    const filename = key.split("/").pop() || "file";
    const wantDownload = url.searchParams.get("download") === "1" || url.searchParams.get("download") === "true";
    const wantThumb = url.searchParams.get("thumb") === "1" || url.searchParams.get("thumb") === "true";

    const h = new Headers();
    applyStreamCorsHeaders(h, req);
    h.set("accept-ranges", "bytes");
    h.set("content-type", contentType);
    h.set("etag", quoteEtag(version.etag));
    h.set("last-modified", formatHttpDate(version.createdAt));
    h.set("x-telefs-media-kind", mediaKind);
    h.set(
      "content-disposition",
      wantDownload
        ? `attachment; filename="${filename.replace(/["\\\r\n]/g, "_")}"`
        : `inline; filename="${filename.replace(/["\\\r\n]/g, "_")}"`,
    );
    const defaultCacheControl =
      mediaKind === "image" || mediaKind === "font" || mediaKind === "model"
        ? "private, max-age=86400"
        : "private, max-age=3600";
    h.set("cache-control", version.cacheControl || defaultCacheControl);

    // Optional Thumbnail Mode (`?thumb=1&w=320&h=240&fmt=png|svg`) for Galleries, Photo Grids & Apps!
    if (wantThumb && !wantDownload) {
      const thumbW = Math.max(32, Math.min(1280, Number(url.searchParams.get("w") ?? "320") || 320));
      const thumbH = Math.max(32, Math.min(1280, Number(url.searchParams.get("h") ?? "240") || 240));
      const thumbFmt = url.searchParams.get("fmt") === "svg" ? "svg" : "png";

      // If object is already a browser-renderable image (<= 20 MiB), serve it directly with long cache!
      if (isWebRenderableImage(key, contentType) && version.size <= 20 * 1024 * 1024) {
        if (method === "HEAD") {
          h.set("content-length", String(version.size));
          return new Response(null, { status: 200, headers: h });
        }
        const read = await deps.engine.readObjectStream({ bucket, version, prefetchChunks: 2 });
        h.set("content-length", String(read.contentLength));
        h.set("cache-control", "private, max-age=86400");
        return new Response(read.stream, { status: 200, headers: h });
      }

      // Otherwise delegate to Rust `telefs-engine` if available (ffmpeg frame/image extraction or PNG/SVG fallback)
      try {
        const poolCtx = await deps.engine.resolvePoolContext(bucket);
        if (poolCtx.transport instanceof RustEngineTransport) {
          let mediaPrefix: Uint8Array | undefined;
          if ((mediaKind === "video" || mediaKind === "image") && version.size > 0) {
            const sampleEnd = Math.min(version.size - 1, 4 * 1024 * 1024 - 1);
            const head = await deps.engine.readObjectData({
              bucket,
              version,
              range: { start: 0, endInclusive: sampleEnd },
            });
            mediaPrefix = head.body;
          }
          const thumb = await poolCtx.transport.generateThumbnail({
            filename,
            contentType,
            width: thumbW,
            height: thumbH,
            format: thumbFmt,
            data: mediaPrefix,
          });
          h.set("content-type", thumb.contentType);
          h.set("content-length", String(thumb.bytes.length));
          h.set("cache-control", "private, max-age=86400");
          return new Response(method === "HEAD" ? null : (thumb.bytes.slice().buffer as ArrayBuffer), {
            status: 200,
            headers: h,
          });
        }
      } catch {
        // fall through to lightweight zero-cost SVG placeholder
      }

      const safeLabel = filename.slice(0, 28).replace(/[<>&"']/g, "");
      const safeKind = mediaKind.toUpperCase();
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${thumbW}" height="${thumbH}" viewBox="0 0 ${thumbW} ${thumbH}"><rect width="100%" height="100%" fill="#0f172a"/><rect x="12" y="12" width="${thumbW - 24}" height="${thumbH - 24}" rx="12" fill="#1e293b" stroke="#334155"/><text x="50%" y="46%" text-anchor="middle" fill="#38bdf8" font-family="ui-monospace,monospace" font-size="14" font-weight="600">${safeKind}</text><text x="50%" y="60%" text-anchor="middle" fill="#cbd5e1" font-family="system-ui,sans-serif" font-size="12">${safeLabel}</text></svg>`;
      const svgBytes = new TextEncoder().encode(svg);
      h.set("content-type", "image/svg+xml; charset=utf-8");
      h.set("content-length", String(svgBytes.length));
      h.set("cache-control", "private, max-age=3600");
      return new Response(method === "HEAD" ? null : svgBytes, { status: 200, headers: h });
    }

    // HLS (.m3u8) Playlist Rewriting when using ?token= so relative segments/subtitles work in VLC/MPV/Safari/HLS.js!
    if (tokenParam && isHlsPlaylistKey(key, contentType) && version.size <= MAX_HLS_REWRITE_BYTES) {
      if (method === "HEAD") {
        h.delete("etag");
        return new Response(null, { status: 200, headers: h });
      }
      const { body } = await deps.engine.readObjectData({ bucket, version });
      const rawText = new TextDecoder().decode(body);
      const rewritten = rewriteHlsPlaylistWithToken(rawText, tokenParam);
      const encoded = new TextEncoder().encode(rewritten);
      h.set("content-length", String(encoded.length));
      h.set("cache-control", "no-store");
      h.delete("etag");
      return new Response(encoded, { status: 200, headers: h });
    }

    // RFC 9110 Range + If-Range handling
    const rawRangeHeader = req.headers.get("range");
    const ifRangeOk = evaluateIfRange(req.headers, version.etag, version.createdAt);
    const rangeRes = ifRangeOk
      ? parseHttpRangeHeader(rawRangeHeader, version.size)
      : ({ kind: "none" } as const);

    if (rangeRes.kind === "unsatisfiable") {
      h.set("content-range", `bytes */${version.size}`);
      return new Response(null, { status: 416, headers: h });
    }

    // Determine adaptive sliding-window size for open-ended `Range: bytes=N-` requests
    // On Cloudflare Free without an external VPS processor, capping open-ended media ranges to 16 MiB
    // keeps EVERY player request within 2-4 subrequests (well under CF Free's 50-subrequest limit!),
    // allowing browsers/VLC/MPV to stream 10–50 GB movies seamlessly at $0/mo!
    let effectiveWindow = deps.openRangeWindowBytes;
    if (effectiveWindow === undefined) {
      const isCfFreeOnly =
        deps.deploymentProfile === "cloudflare-free" || deps.deploymentProfile === "cloudflare-free-r2";
      if (isCfFreeOnly) {
        const activeNodes = await db
          .select({ id: schema.processorNodes.id })
          .from(schema.processorNodes)
          .where(eq(schema.processorNodes.enabled, true))
          .limit(1);
        if (activeNodes.length === 0) {
          effectiveWindow = CF_FREE_OPEN_RANGE_WINDOW_BYTES;
        }
      }
    }

    // Explicit `?window=<bytes>` query hint (clamped 1 MiB..64 MiB) also supported for player tuning
    const windowQuery = Number(url.searchParams.get("window") ?? "0");
    if (Number.isFinite(windowQuery) && windowQuery >= 1024 * 1024) {
      effectiveWindow = Math.min(64 * 1024 * 1024, Math.floor(windowQuery));
    }

    let rangeToRead: { start: number; endInclusive: number } | null = null;
    if (rangeRes.kind === "range") {
      const isOpenEnded = Boolean(rawRangeHeader && /bytes=\d+-\s*$/i.test(rawRangeHeader.trim()));
      let endInclusive = rangeRes.endInclusive;
      if (isOpenEnded && effectiveWindow && endInclusive - rangeRes.start + 1 > effectiveWindow) {
        endInclusive = Math.min(version.size - 1, rangeRes.start + effectiveWindow - 1);
      }
      rangeToRead = { start: rangeRes.start, endInclusive };
    }

    if (method === "HEAD") {
      if (rangeToRead) {
        h.set("content-length", String(rangeToRead.endInclusive - rangeToRead.start + 1));
        h.set("content-range", `bytes ${rangeToRead.start}-${rangeToRead.endInclusive}/${version.size}`);
        return new Response(null, { status: 206, headers: h });
      }
      h.set("content-length", String(version.size));
      return new Response(null, { status: 200, headers: h });
    }

    try {
      const read = await deps.engine.readObjectStream({
        bucket,
        version,
        range: rangeToRead,
        prefetchChunks: 2,
      });

      h.set("content-length", String(read.contentLength));
      if (read.contentRange) {
        h.set("content-range", `bytes ${read.contentRange.start}-${read.contentRange.end}/${read.contentRange.total}`);
        return new Response(read.stream, { status: 206, headers: h });
      }
      return new Response(read.stream, { status: 200, headers: h });
    } catch (err) {
      if (err instanceof S3DomainError) {
        if (err.retryAfter) h.set("retry-after", String(err.retryAfter));
        return c.json({ error: err.message, code: err.code }, err.status as any);
      }
      throw err;
    }
  });

  return router;
}
