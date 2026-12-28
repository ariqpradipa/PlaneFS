// Universal High-Speed Media Streaming Utilities (Video, Audio, Images, PDFs, 3D Models, HLS/DASH, Subtitles)
// - Comprehensive RFC MIME registry covering 75+ media extensions
// - Prefix-scoped HMAC-SHA-256 streaming tokens (Browsers, Apps, CDN/Img tags, VLC, MPV, Infuse, Kodi)
// - Automatic HLS (.m3u8) relative URI & tag attribute rewriting for private encrypted buckets

import { base64ToBytes, bytesToBase64, hmacSha256Bytes, timingSafeEqualBytes } from "../crypto/hash.js";
import { deriveHkdfSha512 } from "../crypto/pqc.js";

export type MediaKind = "image" | "video" | "audio" | "pdf" | "subtitle" | "model" | "font" | "document" | "other";

const MEDIA_MIME_BY_EXT: Record<string, string> = {
  // Images (web-native, modern HDR/next-gen, vector, & camera RAW)
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  jpe: "image/jpeg",
  jfif: "image/jpeg",
  png: "image/png",
  apng: "image/apng",
  webp: "image/webp",
  avif: "image/avif",
  gif: "image/gif",
  svg: "image/svg+xml",
  svgz: "image/svg+xml",
  ico: "image/x-icon",
  bmp: "image/bmp",
  tif: "image/tiff",
  tiff: "image/tiff",
  heic: "image/heic",
  heif: "image/heif",
  jxl: "image/jxl",
  psd: "image/vnd.adobe.photoshop",
  dng: "image/x-adobe-dng",
  cr2: "image/x-canon-cr2",
  cr3: "image/x-canon-cr3",
  nef: "image/x-nikon-nef",
  arw: "image/x-sony-arw",
  raf: "image/x-fuji-raf",
  orf: "image/x-olympus-orf",
  // Video containers & codecs
  mp4: "video/mp4",
  m4v: "video/mp4",
  mov: "video/quicktime",
  webm: "video/webm",
  mkv: "video/x-matroska",
  avi: "video/x-msvideo",
  wmv: "video/x-ms-wmv",
  flv: "video/x-flv",
  ogv: "video/ogg",
  "3gp": "video/3gpp",
  "3g2": "video/3gpp2",
  mpg: "video/mpeg",
  mpeg: "video/mpeg",
  ts: "video/mp2t",
  m2ts: "video/mp2t",
  mts: "video/mp2t",
  m4s: "video/iso.segment",
  // Adaptive streaming manifests
  m3u8: "application/vnd.apple.mpegurl",
  m3u: "application/vnd.apple.mpegurl",
  mpd: "application/dash+xml",
  // Audio formats (lossless & lossy)
  mp3: "audio/mpeg",
  flac: "audio/flac",
  m4a: "audio/mp4",
  aac: "audio/aac",
  opus: "audio/opus",
  ogg: "audio/ogg",
  oga: "audio/ogg",
  wav: "audio/wav",
  aif: "audio/aiff",
  aiff: "audio/aiff",
  weba: "audio/webm",
  wma: "audio/x-ms-wma",
  alac: "audio/mp4",
  ac3: "audio/ac3",
  mid: "audio/midi",
  midi: "audio/midi",
  amr: "audio/amr",
  // Subtitles & captions
  vtt: "text/vtt; charset=utf-8",
  srt: "application/x-subrip; charset=utf-8",
  ass: "text/x-ssa; charset=utf-8",
  ssa: "text/x-ssa; charset=utf-8",
  // Documents & ebooks
  pdf: "application/pdf",
  epub: "application/epub+zip",
  txt: "text/plain; charset=utf-8",
  md: "text/markdown; charset=utf-8",
  json: "application/json; charset=utf-8",
  csv: "text/csv; charset=utf-8",
  xml: "application/xml; charset=utf-8",
  // 3D / AR models
  glb: "model/gltf-binary",
  gltf: "model/gltf+json",
  usdz: "model/vnd.usdz+zip",
  obj: "model/obj",
  stl: "model/stl",
  // Web fonts
  woff2: "font/woff2",
  woff: "font/woff",
  ttf: "font/ttf",
  otf: "font/otf",
};

const GENERIC_BINARY_TYPES = new Set([
  "",
  "application/octet-stream",
  "binary/octet-stream",
  "application/x-binary",
]);

export function getExtensionLower(key: string): string {
  const clean = key.split("?")[0] ?? key;
  const slash = clean.lastIndexOf("/");
  const base = slash >= 0 ? clean.slice(slash + 1) : clean;
  const dot = base.lastIndexOf(".");
  if (dot < 0 || dot === base.length - 1) return "";
  return base.slice(dot + 1).toLowerCase();
}

/**
 * Resolves the accurate streaming MIME type for a media/subtitle key.
 * If stored Content-Type is missing or generic `application/octet-stream`, infers from file extension
 * so browsers, Safari AVPlayer, VLC, MPV, and HLS.js decode and seek reliably.
 */
export function resolveStreamingContentType(key: string, storedContentType?: string | null): string {
  const normalized = (storedContentType ?? "").trim().toLowerCase();
  const ext = getExtensionLower(key);
  const inferred = MEDIA_MIME_BY_EXT[ext];
  if (inferred && GENERIC_BINARY_TYPES.has(normalized)) {
    return inferred;
  }
  if (storedContentType && storedContentType.trim().length > 0) {
    return storedContentType.trim();
  }
  return inferred ?? "application/octet-stream";
}

export function detectMediaKind(key: string, contentType?: string | null): MediaKind {
  const ct = resolveStreamingContentType(key, contentType).toLowerCase();
  if (ct.startsWith("image/")) return "image";
  if (ct.startsWith("video/") || ct.includes("mpegurl") || ct.includes("dash+xml")) return "video";
  if (ct.startsWith("audio/")) return "audio";
  if (ct === "application/pdf") return "pdf";
  if (ct.startsWith("text/vtt") || ct.includes("subrip") || ct.includes("x-ssa")) return "subtitle";
  if (ct.startsWith("model/")) return "model";
  if (ct.startsWith("font/")) return "font";
  if (ct.startsWith("text/") || ct.includes("epub") || ct.includes("json") || ct.includes("xml")) return "document";
  return "other";
}

export function isWebRenderableImage(key: string, contentType?: string | null): boolean {
  const ct = resolveStreamingContentType(key, contentType).toLowerCase();
  return (
    ct === "image/jpeg" ||
    ct === "image/png" ||
    ct === "image/apng" ||
    ct === "image/webp" ||
    ct === "image/avif" ||
    ct === "image/gif" ||
    ct === "image/svg+xml" ||
    ct === "image/bmp" ||
    ct === "image/x-icon"
  );
}

export function isStreamableMediaKey(key: string, contentType?: string | null): boolean {
  const kind = detectMediaKind(key, contentType);
  return kind === "video" || kind === "audio" || kind === "image" || kind === "pdf" || kind === "model";
}

export function isHlsPlaylistKey(key: string, contentType?: string | null): boolean {
  const ext = getExtensionLower(key);
  if (ext === "m3u8" || ext === "m3u") return true;
  const ct = (contentType ?? "").toLowerCase();
  return ct.includes("mpegurl");
}

function appendTokenQuery(rawUri: string, token: string): string {
  const trimmed = rawUri.trim();
  if (!trimmed) return trimmed;
  // Never rewrite absolute external URLs or data URIs
  if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed) || trimmed.startsWith("//")) {
    return trimmed;
  }
  const sep = trimmed.includes("?") ? "&" : "?";
  return `${trimmed}${sep}token=${encodeURIComponent(token)}`;
}

/**
 * Rewrites relative URIs inside an HLS (.m3u8) master or media playlist so that
 * relative segments (.ts / .m4s), sub-playlists, init maps (#EXT-X-MAP), audio/subtitle tracks
 * (#EXT-X-MEDIA), and encryption keys (#EXT-X-KEY) inherit the prefix-scoped PlaneFS streaming token.
 */
export function rewriteHlsPlaylistWithToken(playlistText: string, token: string): string {
  const lines = playlistText.split(/\r?\n/);
  const rewritten = lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return line;
    if (trimmed.startsWith("#")) {
      // Rewrite URI="..." attributes inside #EXT-X-MAP, #EXT-X-MEDIA, #EXT-X-KEY, #EXT-X-I-FRAME-STREAM-INF, etc.
      return line.replace(/URI="([^"]+)"/g, (_match, uri: string) => `URI="${appendTokenQuery(uri, token)}"`);
    }
    return appendTokenQuery(trimmed, token);
  });
  return rewritten.join("\n");
}

// ============================================================================
// Prefix-Scoped HMAC-SHA-256 Streaming Tokens (VLC / MPV / Infuse / HLS / DASH)
// ============================================================================

export interface StreamTokenClaims {
  /** Bucket name */
  b: string;
  /** Authorized key or directory prefix (trailing slash authorizes all child segments/subtitles!) */
  p: string;
  /** Expiration UNIX timestamp in seconds */
  e: number;
  /** Issuing user ID (for audit & revocation checks) */
  u: string;
  /** Token schema version */
  v: 1;
}

function toBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(str: string): Uint8Array {
  const padLen = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  return base64ToBytes(b64);
}

async function deriveStreamSigningKey(masterKey: Uint8Array): Promise<Uint8Array> {
  return await deriveHkdfSha512(masterKey, "planefs-stream-token-salt-v1", "PLANEFS-STREAM-HMAC-V1", 32);
}

export async function signStreamToken(params: {
  masterKey: Uint8Array;
  bucket: string;
  keyOrPrefix: string;
  userId: string;
  expiresSeconds: number;
}): Promise<string> {
  const claims: StreamTokenClaims = {
    b: params.bucket,
    p: params.keyOrPrefix,
    e: Math.floor(Date.now() / 1000) + Math.max(60, Math.min(7 * 86400, Math.floor(params.expiresSeconds))),
    u: params.userId,
    v: 1,
  };
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
  const signingKey = await deriveStreamSigningKey(params.masterKey);
  const sigBytes = await hmacSha256Bytes(signingKey, payloadB64);
  return `${payloadB64}.${toBase64Url(sigBytes)}`;
}

export async function verifyStreamToken(params: {
  masterKey: Uint8Array;
  token: string;
  bucket: string;
  key: string;
}): Promise<{ valid: true; claims: StreamTokenClaims } | { valid: false; reason: string }> {
  const dotIdx = params.token.indexOf(".");
  if (dotIdx <= 0 || dotIdx === params.token.length - 1) {
    return { valid: false, reason: "Malformed streaming token" };
  }
  const payloadB64 = params.token.slice(0, dotIdx);
  const sigB64 = params.token.slice(dotIdx + 1);

  try {
    const signingKey = await deriveStreamSigningKey(params.masterKey);
    const expectedSig = await hmacSha256Bytes(signingKey, payloadB64);
    const providedSig = fromBase64Url(sigB64);
    if (!timingSafeEqualBytes(expectedSig, providedSig)) {
      return { valid: false, reason: "Invalid streaming token signature" };
    }

    const claims = JSON.parse(new TextDecoder().decode(fromBase64Url(payloadB64))) as StreamTokenClaims;
    if (claims.v !== 1 || typeof claims.b !== "string" || typeof claims.p !== "string" || typeof claims.e !== "number") {
      return { valid: false, reason: "Invalid streaming token claims" };
    }
    if (claims.e < Math.floor(Date.now() / 1000)) {
      return { valid: false, reason: "Streaming token expired" };
    }
    if (claims.b !== params.bucket) {
      return { valid: false, reason: "Streaming token bucket mismatch" };
    }

    // Exact key match OR directory-prefix match (enables HLS/DASH segments & sibling .vtt subtitles!)
    const allowed = claims.p.endsWith("/")
      ? params.key.startsWith(claims.p)
      : params.key === claims.p;
    if (!allowed) {
      return { valid: false, reason: "Streaming token scope does not authorize this object key" };
    }

    return { valid: true, claims };
  } catch {
    return { valid: false, reason: "Corrupted streaming token" };
  }
}
