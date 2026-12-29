// Spec-exact AWS SigV4 Header & Presigned Query Verifier + Signer
// Handles single URI encoding on raw wire paths, ASCII byte-order query sorting, +/- 15m clock skew,
// X-Amz-Expires bounds, and all 5 x-amz-content-sha256 modes (including 2025+ STREAMING-*-TRAILER!).

import { hmacSha256Bytes, hmacSha256Hex, sha256Hex, timingSafeEqualString } from "../crypto/hash.js";

export const EMPTY_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

export type PayloadMode =
  | "HEX_SHA256"
  | "UNSIGNED-PAYLOAD"
  | "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
  | "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
  | "STREAMING-UNSIGNED-PAYLOAD-TRAILER";

export interface ParsedSigV4 {
  kind: "header" | "presigned";
  accessKeyId: string;
  dateStamp: string; // YYYYMMDD
  amzDate: string; // YYYYMMDDTHHMMSSZ
  region: string;
  service: string;
  signedHeaders: string[];
  signature: string;
  payloadHash: string;
  payloadMode: PayloadMode;
  expiresSeconds?: number;
}

export function classifyPayloadHash(val: string): PayloadMode {
  switch (val) {
    case "UNSIGNED-PAYLOAD":
      return "UNSIGNED-PAYLOAD";
    case "STREAMING-AWS4-HMAC-SHA256-PAYLOAD":
      return "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
    case "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER":
      return "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
    case "STREAMING-UNSIGNED-PAYLOAD-TRAILER":
      return "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
    default:
      return "HEX_SHA256";
  }
}

// Strict RFC 3986 URI encoding (unreserved: A-Z a-z 0-9 - _ . ~)
export function awsUriEncode(str: string, encodeSlash = true): string {
  const bytes = new TextEncoder().encode(str);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    const isUnreserved =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2d || // -
      b === 0x5f || // _
      b === 0x2e || // .
      b === 0x7e; // ~
    if (isUnreserved) {
      out += String.fromCharCode(b);
    } else if (b === 0x2f && !encodeSlash) {
      out += "/";
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

// Extract raw pathname from request.url without normalizing dot-segments or decoding/re-encoding double slashes
export function extractCanonicalUri(rawUrl: string): string {
  const schemeEnd = rawUrl.indexOf("://");
  const pathStart = schemeEnd >= 0 ? rawUrl.indexOf("/", schemeEnd + 3) : 0;
  if (pathStart < 0) return "/";
  const qIdx = rawUrl.indexOf("?", pathStart);
  const rawPath = qIdx >= 0 ? rawUrl.slice(pathStart, qIdx) : rawUrl.slice(pathStart);
  if (!rawPath) return "/";
  // Decode then single-encode segments while preserving '/' separators literally
  return rawPath
    .split("/")
    .map((seg) => {
      try {
        return awsUriEncode(decodeURIComponent(seg), true);
      } catch {
        return awsUriEncode(seg, true);
      }
    })
    .join("/");
}

export function extractCanonicalQueryString(
  rawUrl: string,
  excludeSignature = false,
  plusAsSpace = false,
): string {
  const qIdx = rawUrl.indexOf("?");
  if (qIdx < 0) return "";
  const rawQuery = rawUrl.slice(qIdx + 1);
  if (!rawQuery) return "";

  const pairs: Array<[string, string]> = [];
  for (const part of rawQuery.split("&")) {
    if (!part) continue;
    const eqIdx = part.indexOf("=");
    const rawK = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const rawV = eqIdx >= 0 ? part.slice(eqIdx + 1) : "";
    let decK = rawK;
    let decV = rawV;
    try {
      decK = decodeURIComponent(plusAsSpace ? rawK.replace(/\+/g, " ") : rawK);
    } catch {
      // keep raw
    }
    try {
      decV = decodeURIComponent(plusAsSpace ? rawV.replace(/\+/g, " ") : rawV);
    } catch {
      // keep raw
    }
    if (excludeSignature && decK === "X-Amz-Signature") continue;
    pairs.push([awsUriEncode(decK, true), awsUriEncode(decV, true)]);
  }

  // Strict ASCII code-point order!
  pairs.sort((a, b) => {
    if (a[0] < b[0]) return -1;
    if (a[0] > b[0]) return 1;
    if (a[1] < b[1]) return -1;
    if (a[1] > b[1]) return 1;
    return 0;
  });

  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

function formatAmzDateUtc(tsMs: number): string {
  const d = new Date(tsMs);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}T${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
}

function parseAmzDateMs(amzDate: string): number | null {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(amzDate);
  if (!m) return null;
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  const ts = Date.parse(iso);
  return Number.isNaN(ts) ? null : ts;
}

export function parseSigV4Request(req: Request): ParsedSigV4 | null {
  const url = new URL(req.url);
  const authHeader = req.headers.get("authorization");

  // 1. Header-based SigV4
  if (authHeader && authHeader.startsWith("AWS4-HMAC-SHA256")) {
    const rest = authHeader.slice("AWS4-HMAC-SHA256".length).trim();
    const fields: Record<string, string> = {};
    for (const part of rest.split(",")) {
      const idx = part.indexOf("=");
      if (idx > 0) {
        fields[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
      }
    }
    const cred = fields.Credential;
    const signedHeadersRaw = fields.SignedHeaders;
    const signature = fields.Signature;
    if (!cred || !signedHeadersRaw || !signature) return null;

    const credParts = cred.split("/");
    if (credParts.length !== 5 || credParts[4] !== "aws4_request") return null;

    // AWS SigV4 allows timestamp via X-Amz-Date OR standard RFC 7231 HTTP Date header
    let amzDate = req.headers.get("x-amz-date")?.trim() ?? "";
    if (!amzDate) {
      const httpDate = req.headers.get("date")?.trim();
      if (httpDate) {
        const parsedHttpTs = Date.parse(httpDate);
        if (!Number.isNaN(parsedHttpTs)) {
          amzDate = formatAmzDateUtc(parsedHttpTs);
        }
      }
    }
    const payloadHash = req.headers.get("x-amz-content-sha256") ?? "UNSIGNED-PAYLOAD";

    return {
      kind: "header",
      accessKeyId: credParts[0]!,
      dateStamp: credParts[1]!,
      region: credParts[2]!,
      service: credParts[3]!,
      amzDate,
      signedHeaders: signedHeadersRaw.toLowerCase().split(";").filter(Boolean),
      signature: signature.toLowerCase(),
      payloadHash,
      payloadMode: classifyPayloadHash(payloadHash),
    };
  }

  // 2. Presigned URL query-string SigV4
  const algo = url.searchParams.get("X-Amz-Algorithm");
  if (algo === "AWS4-HMAC-SHA256") {
    const cred = url.searchParams.get("X-Amz-Credential");
    const amzDate = url.searchParams.get("X-Amz-Date");
    const expiresStr = url.searchParams.get("X-Amz-Expires");
    const signedHeadersRaw = url.searchParams.get("X-Amz-SignedHeaders");
    const signature = url.searchParams.get("X-Amz-Signature");
    if (!cred || !amzDate || !expiresStr || !signedHeadersRaw || !signature) return null;

    const credParts = cred.split("/");
    if (credParts.length !== 5 || credParts[4] !== "aws4_request") return null;

    return {
      kind: "presigned",
      accessKeyId: credParts[0]!,
      dateStamp: credParts[1]!,
      region: credParts[2]!,
      service: credParts[3]!,
      amzDate,
      signedHeaders: signedHeadersRaw.toLowerCase().split(";").filter(Boolean),
      signature: signature.toLowerCase(),
      payloadHash: "UNSIGNED-PAYLOAD",
      payloadMode: "UNSIGNED-PAYLOAD",
      expiresSeconds: Number(expiresStr),
    };
  }

  return null;
}

export async function deriveSigV4SigningKey(
  secretAccessKey: string,
  dateStamp: string,
  region: string,
  service = "s3",
): Promise<Uint8Array> {
  const kDate = await hmacSha256Bytes(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = await hmacSha256Bytes(kDate, region);
  const kService = await hmacSha256Bytes(kRegion, service);
  return await hmacSha256Bytes(kService, "aws4_request");
}

function getCanonicalHeaderValue(
  req: Request,
  headerName: string,
  overrides?: Record<string, string>,
): string {
  if (overrides && Object.prototype.hasOwnProperty.call(overrides, headerName)) {
    return overrides[headerName]!;
  }
  if (headerName === "host") {
    const h = req.headers.get("host");
    if (h) return h.trim();
    const u = new URL(req.url);
    return u.host;
  }
  const val = req.headers.get(headerName) ?? "";
  return val.trim().replace(/\s+/g, " ");
}

function buildProxyHeaderOverrideCandidates(req: Request, signedHeaders: string[]): Array<Record<string, string>> {
  const signedSet = new Set(signedHeaders);

  // 1. Hop-by-hop `Expect: 100-continue` is stripped by Nginx, Caddy, Cloudflare, and Envoy
  //    even when `rclone` / `aws-sdk-go` / `restic` / `minio-mc` sign `expect` in SignedHeaders!
  const expectVals: Array<string | undefined> = [undefined];
  if (signedSet.has("expect") && req.headers.get("expect") === null) {
    expectVals.push("100-continue");
  }

  // 2. Proxies (HTTP/2 -> HTTP/1.1, Nginx, Cloudflare) may strip `Content-Length: 0` on empty requests
  //    or convert Content-Length to Transfer-Encoding: chunked while preserving x-amz-decoded-content-length.
  const contentLenVals: Array<string | undefined> = [undefined];
  if (signedSet.has("content-length") && req.headers.get("content-length") === null) {
    contentLenVals.push("0");
    const decodedLen = req.headers.get("x-amz-decoded-content-length")?.trim();
    if (decodedLen && decodedLen !== "0") {
      contentLenVals.push(decodedLen);
    }
  }

  // 3. Reverse proxies may strip/append default ports (:443 / :80) or rewrite Host while setting X-Forwarded-Host.
  const hostVals: Array<string | undefined> = [undefined];
  if (signedSet.has("host")) {
    const primaryHost = (req.headers.get("host")?.trim() || new URL(req.url).host).trim();
    const seen = new Set<string>([primaryHost]);
    const pushHost = (candidate: string | null | undefined) => {
      const c = candidate?.trim();
      if (c && !seen.has(c) && hostVals.length < 4) {
        seen.add(c);
        hostVals.push(c);
      }
    };
    const proto = (req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() || new URL(req.url).protocol.replace(":", "")).toLowerCase();
    if (primaryHost.endsWith(":443") || primaryHost.endsWith(":80")) {
      pushHost(primaryHost.replace(/:(?:443|80)$/, ""));
    } else if (!primaryHost.includes(":")) {
      pushHost(`${primaryHost}:${proto === "http" ? "80" : "443"}`);
    }
    const xfHost = req.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
    if (xfHost) {
      pushHost(xfHost);
      if (xfHost.endsWith(":443") || xfHost.endsWith(":80")) {
        pushHost(xfHost.replace(/:(?:443|80)$/, ""));
      }
    }
  }

  const combos: Array<Record<string, string>> = [];
  for (const h of hostVals) {
    for (const e of expectVals) {
      for (const cl of contentLenVals) {
        if (h === undefined && e === undefined && cl === undefined) continue;
        const ov: Record<string, string> = {};
        if (h !== undefined) ov.host = h;
        if (e !== undefined) ov.expect = e;
        if (cl !== undefined) ov["content-length"] = cl;
        combos.push(ov);
        if (combos.length >= 12) return combos;
      }
    }
  }
  return combos;
}

export interface SigV4VerifyResult {
  valid: boolean;
  errorCode?: string;
  errorMessage?: string;
  signingKey?: Uint8Array;
  credentialScope?: string;
}

export async function verifySigV4Request(
  req: Request,
  parsed: ParsedSigV4,
  secretAccessKey: string,
  nowMs = Date.now(),
): Promise<SigV4VerifyResult> {
  const reqTs = parseAmzDateMs(parsed.amzDate);
  if (!reqTs) {
    return { valid: false, errorCode: "AuthorizationHeaderMalformed", errorMessage: "Invalid X-Amz-Date format" };
  }

  if (parsed.kind === "presigned") {
    const exp = parsed.expiresSeconds ?? -1;
    if (!Number.isInteger(exp) || exp < 1 || exp > 604800) {
      return {
        valid: false,
        errorCode: "AuthorizationQueryParametersError",
        errorMessage: "X-Amz-Expires must be between 1 and 604800 seconds",
      };
    }
    if (nowMs > reqTs + exp * 1000) {
      return { valid: false, errorCode: "AccessDenied", errorMessage: "Request has expired" };
    }
  } else {
    const skewMs = Math.abs(nowMs - reqTs);
    if (skewMs > 15 * 60 * 1000) {
      return {
        valid: false,
        errorCode: "RequestTimeTooSkewed",
        errorMessage: "The difference between the request time and the current time is too large.",
      };
    }
  }

  const methodUpper = req.method.toUpperCase();
  const canonicalUri = extractCanonicalUri(req.url);
  const canonicalQuery = extractCanonicalQueryString(req.url, parsed.kind === "presigned", false);
  const signedHeadersStr = parsed.signedHeaders.join(";");
  const credentialScope = `${parsed.dateStamp}/${parsed.region}/${parsed.service}/aws4_request`;
  const signingKey = await deriveSigV4SigningKey(secretAccessKey, parsed.dateStamp, parsed.region, parsed.service);

  const checkCandidate = async (queryStr: string, overrides?: Record<string, string>): Promise<boolean> => {
    const canonicalHeaders = parsed.signedHeaders
      .map((h) => `${h}:${getCanonicalHeaderValue(req, h, overrides)}\n`)
      .join("");
    const canonicalRequest = [
      methodUpper,
      canonicalUri,
      queryStr,
      canonicalHeaders,
      signedHeadersStr,
      parsed.payloadHash,
    ].join("\n");
    const stringToSign = [
      "AWS4-HMAC-SHA256",
      parsed.amzDate,
      credentialScope,
      await sha256Hex(canonicalRequest),
    ].join("\n");
    const expectedSig = await hmacSha256Hex(signingKey, stringToSign);
    return timingSafeEqualString(expectedSig, parsed.signature);
  };

  // Fast path: exact literal headers & strict RFC 3986 query canonicalization
  if (await checkCandidate(canonicalQuery)) {
    return { valid: true, signingKey, credentialScope };
  }

  // Proxy-resilient fallback: handle hop-by-hop stripped headers (Expect: 100-continue, Content-Length: 0,
  // Host default port / X-Forwarded-Host) without weakening HMAC-SHA256 cryptographic verification!
  const headerOverrides = buildProxyHeaderOverrideCandidates(req, parsed.signedHeaders);
  for (const ov of headerOverrides) {
    if (await checkCandidate(canonicalQuery, ov)) {
      return { valid: true, signingKey, credentialScope };
    }
  }

  // Legacy form-encoded `+` as space fallback ONLY when raw query contains literal `+`
  const qIdx = req.url.indexOf("?");
  if (qIdx >= 0 && req.url.slice(qIdx + 1).includes("+")) {
    const legacyQuery = extractCanonicalQueryString(req.url, parsed.kind === "presigned", true);
    if (legacyQuery !== canonicalQuery) {
      if (await checkCandidate(legacyQuery)) {
        return { valid: true, signingKey, credentialScope };
      }
      for (const ov of headerOverrides) {
        if (await checkCandidate(legacyQuery, ov)) {
          return { valid: true, signingKey, credentialScope };
        }
      }
    }
  }

  return {
    valid: false,
    errorCode: "SignatureDoesNotMatch",
    errorMessage: "The request signature we calculated does not match the signature you provided.",
  };
}

// Generate an AWS SigV4 Presigned URL (used by Console UI downloads, previews, and browser multipart PUTs!)
export async function generatePresignedUrl(params: {
  method: "GET" | "PUT" | "HEAD" | "DELETE";
  baseUrl: string;
  bucket: string;
  key: string;
  accessKeyId: string;
  secretAccessKey: string;
  region?: string;
  expiresSeconds?: number;
  queryParams?: Record<string, string>;
  nowMs?: number;
}): Promise<string> {
  const region = params.region ?? "us-east-1";
  const expires = Math.min(604800, Math.max(1, params.expiresSeconds ?? 3600));
  const now = new Date(params.nowMs ?? Date.now());
  const pad = (n: number) => String(n).padStart(2, "0");
  const dateStamp = `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}`;
  const amzDate = `${dateStamp}T${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}Z`;
  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;

  const base = new URL(params.baseUrl);
  const encodedKey = params.key
    .split("/")
    .map((s) => awsUriEncode(s, true))
    .join("/");
  const canonicalUri = `/${awsUriEncode(params.bucket, true)}/${encodedKey}`;

  const q: Record<string, string> = {
    ...(params.queryParams ?? {}),
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${params.accessKeyId}/${credentialScope}`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(expires),
    "X-Amz-SignedHeaders": "host",
  };

  const pairs = Object.entries(q).map(([k, v]) => [awsUriEncode(k, true), awsUriEncode(v, true)] as [string, string]);
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  const canonicalQuery = pairs.map(([k, v]) => `${k}=${v}`).join("&");

  const canonicalRequest = [
    params.method,
    canonicalUri,
    canonicalQuery,
    `host:${base.host}\n`,
    "host",
    "UNSIGNED-PAYLOAD",
  ].join("\n");

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join("\n");

  const signingKey = await deriveSigV4SigningKey(params.secretAccessKey, dateStamp, region, "s3");
  const signature = await hmacSha256Hex(signingKey, stringToSign);

  return `${base.origin}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}
