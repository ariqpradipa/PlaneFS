// Full Tier 1 + Tier 2 + Tier 3 S3-Compatible HTTP Gateway (Hono Web Standards)
// Supports Path-Style & Virtual-Hosted-Style, AWS SigV4 & Presigned URLs, ALL 5 x-amz-content-sha256 modes
// (including 2025+ STREAMING-*-TRAILER + CRC32/CRC32C/CRC64NVME), Zero-Copy Multipart & Copy, Versioning, CORS,
// Tagging, Lifecycle, Bucket Policies, Object Lock WORM, SSE-S3/SSE-C, and Telegram FloodWait -> 503 SlowDown.

import {
  type BucketCorsRule,
  CorsConfigError,
  type DeploymentProfile,
  findMatchingCorsRule,
  normalizeCorsRules,
  parseRequestedHeaders,
  parseStoredCorsRules,
} from "@planefs/contracts";
import { and, asc, desc, eq, gt, sql } from "drizzle-orm";
import type { Context } from "hono";
import {
  isS3ActionAllowedByScopes,
  type ResolvedS3Credential,
  resolveS3Credential,
  type S3ActionKind,
  generateRequestId,
} from "../auth/s3-keys.js";
import {
  base64ToBytes,
  bytesToBase64,
  computeS3Checksum,
  hmacSha256Hex,
  md5Base64,
  md5Hex,
  randomHex,
  type S3ChecksumAlgorithm,
  sha256Hex,
  timingSafeEqualString,
} from "../crypto/hash.js";
import { sqlPrefixMatch } from "../db/prefix-match.js";
import * as schema from "../db/schema.sqlite.js";
import { resolvePublicRequestOrigin } from "../security/hardening.js";
import { S3DomainError, type PlanefsStorageEngine } from "../storage/engine.js";
import { TelegramFloodWaitError } from "../telegram/types.js";
import { isStreamableMediaKey, resolveStreamingContentType } from "../media/mime.js";
import { decodeAwsChunkedPayload, stripAwsChunkedEncoding } from "./aws-chunked.js";
import { evaluateBucketPolicy, evaluateIfRange, evaluateReadConditionals, parseHttpRangeHeader } from "./conditionals.js";
import { awsUriEncode, deriveSigV4SigningKey, parseSigV4Request, verifySigV4Request } from "./sigv4.js";
import {
  buildAclShimXml,
  buildCompleteMultipartXml,
  buildCopyObjectResultXml,
  buildCopyPartResultXml,
  buildDeleteResultXml,
  buildErrorXml,
  buildInitiateMultipartXml,
  buildListBucketsXml,
  buildListMultipartUploadsXml,
  buildListObjectVersionsXml,
  buildListObjectsV1Xml,
  buildListObjectsV2Xml,
  buildListPartsXml,
  buildLocationXml,
  buildTaggingXml,
  buildVersioningXml,
  formatHttpDate,
  formatIsoDate,
  parseS3Xml,
  quoteEtag,
  S3_XMLNS,
  xmlEscape,
} from "./xml.js";

export interface S3GatewayOptions {
  engine: PlanefsStorageEngine;
  masterEncryptionKey: string;
  region?: string;
  baseDomains?: string[];
  deploymentProfile?: DeploymentProfile;
  /** Optional open-ended Range window cap override for media streaming (default: 16 MiB on CF Free without VPS) */
  openRangeWindowBytes?: number;
  onAudit?: (ev: { action: string; target: string; actorUserId?: string; status?: "ok" | "warn" | "error" }) => void;
}

const S3_CF_FREE_MEDIA_RANGE_WINDOW_BYTES = 16 * 1024 * 1024; // 16 MiB (2-4 subrequests on CF Free!)

function isValidBucketName(name: string): boolean {
  if (name.length < 3 || name.length > 63) return false;
  if (!/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(name)) return false;
  if (name.includes("..")) return false;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(name)) return false;
  return true;
}

function extractBucketAndKey(
  req: Request,
  baseDomains: string[],
): { bucket: string | null; key: string | null; isVirtualHosted: boolean } {
  const url = new URL(req.url);
  const hostNoPort = (req.headers.get("host") || url.host).toLowerCase().split(":")[0]!;

  // Check Virtual-Hosted-Style: <bucket>.<baseDomain>
  for (const base of baseDomains) {
    const cleanBase = base.toLowerCase().split(":")[0]!;
    if (cleanBase && hostNoPort.endsWith(`.${cleanBase}`)) {
      const sub = hostNoPort.slice(0, -(cleanBase.length + 1));
      if (sub && !sub.includes("/")) {
        const rawKey = url.pathname.replace(/^\/+/, "");
        const decodedKey = rawKey ? decodePathPreservingSlashes(rawKey) : null;
        return { bucket: sub, key: decodedKey, isVirtualHosted: true };
      }
    }
  }

  // Path-Style: /<bucket>/<key>
  const trimmed = url.pathname.replace(/^\/+/, "");
  if (!trimmed) return { bucket: null, key: null, isVirtualHosted: false };
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx < 0) {
    return { bucket: decodeURIComponent(trimmed), key: null, isVirtualHosted: false };
  }
  const bucket = decodeURIComponent(trimmed.slice(0, slashIdx));
  const rawKey = trimmed.slice(slashIdx + 1);
  return {
    bucket,
    key: rawKey ? decodePathPreservingSlashes(rawKey) : null,
    isVirtualHosted: false,
  };
}

function decodePathPreservingSlashes(raw: string): string {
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

function extractUserMetadata(headers: Headers): Record<string, string> {
  const meta: Record<string, string> = {};
  headers.forEach((val, key) => {
    const lower = key.toLowerCase();
    if (lower.startsWith("x-amz-meta-")) {
      meta[lower.slice("x-amz-meta-".length)] = val.trim();
    }
  });
  return meta;
}

function parseTagHeader(headerVal: string | null): Record<string, string> {
  if (!headerVal) return {};
  const tags: Record<string, string> = {};
  const sp = new URLSearchParams(headerVal);
  sp.forEach((v, k) => {
    if (k) tags[k] = v;
  });
  return tags;
}

function detectChecksumFromHeaders(
  headers: Headers,
  trailers?: Record<string, string>,
): { algorithm?: S3ChecksumAlgorithm; expected?: string } {
  const get = (name: string) => headers.get(name) ?? trailers?.[name] ?? null;
  const checks: Array<[S3ChecksumAlgorithm, string]> = [
    ["CRC32", "x-amz-checksum-crc32"],
    ["CRC32C", "x-amz-checksum-crc32c"],
    ["CRC64NVME", "x-amz-checksum-crc64nvme"],
    ["SHA1", "x-amz-checksum-sha1"],
    ["SHA256", "x-amz-checksum-sha256"],
  ];
  for (const [algo, hdr] of checks) {
    const val = get(hdr);
    if (val) return { algorithm: algo, expected: val };
  }
  const sdkAlgo = (headers.get("x-amz-sdk-checksum-algorithm") || headers.get("x-amz-checksum-algorithm") || "").toUpperCase();
  if (sdkAlgo === "CRC32" || sdkAlgo === "CRC32C" || sdkAlgo === "CRC64NVME" || sdkAlgo === "SHA1" || sdkAlgo === "SHA256") {
    return { algorithm: sdkAlgo };
  }
  return {};
}

function parseSseCustomerHeaders(headers: Headers): { key: Uint8Array; md5: string } | null {
  const algo = headers.get("x-amz-server-side-encryption-customer-algorithm");
  const keyB64 = headers.get("x-amz-server-side-encryption-customer-key");
  const keyMd5 = headers.get("x-amz-server-side-encryption-customer-key-md5");
  if (!algo && !keyB64) return null;
  if (algo !== "AES256" || !keyB64) {
    throw new S3DomainError("InvalidArgument", "SSE-C requires AES256 algorithm and base64 256-bit key", 400);
  }
  const keyBytes = base64ToBytes(keyB64);
  if (keyBytes.length !== 32) {
    throw new S3DomainError("InvalidArgument", "SSE-C customer key must be exactly 256 bits (32 bytes)", 400);
  }
  return { key: keyBytes, md5: keyMd5 ?? "" };
}

const DEFAULT_CORS_EXPOSE_HEADERS = [
  "ETag",
  "Accept-Ranges",
  "Content-Range",
  "Content-Length",
  "Content-Type",
  "Last-Modified",
  "Cache-Control",
  "x-amz-request-id",
  "x-amz-id-2",
  "x-amz-version-id",
];

function appendVary(headers: Headers, ...names: string[]) {
  const current = (headers.get("Vary") ?? "")
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
  for (const n of names) {
    if (!current.some((c) => c.toLowerCase() === n.toLowerCase())) current.push(n);
  }
  headers.set("Vary", current.join(", "));
}

function setCorsRuleHeaders(respHeaders: Headers, origin: string, rule: BucketCorsRule, requestedHeaders?: string[]) {
  // Same as AWS S3: a rule whose origins include "*" answers "*", otherwise the exact request origin.
  respHeaders.set("Access-Control-Allow-Origin", rule.AllowedOrigins.includes("*") ? "*" : origin);
  respHeaders.set("Access-Control-Allow-Methods", rule.AllowedMethods.join(", "));
  // Echo the requested headers (all of them matched the rule). A literal "*" would not cover
  // Authorization, which SigV4 header-signed browser uploads send.
  if (requestedHeaders?.length) respHeaders.set("Access-Control-Allow-Headers", requestedHeaders.join(", "));
  const expose = new Map<string, string>();
  for (const h of [...DEFAULT_CORS_EXPOSE_HEADERS, ...(rule.ExposeHeaders ?? [])]) expose.set(h.toLowerCase(), h);
  respHeaders.set("Access-Control-Expose-Headers", Array.from(expose.values()).join(", "));
  if (rule.MaxAgeSeconds !== undefined) respHeaders.set("Access-Control-Max-Age", String(rule.MaxAgeSeconds));
}

function applyBucketCorsHeaders(
  respHeaders: Headers,
  req: Request,
  corsJson: string | null | undefined,
  allowDefaultReadCors = false,
) {
  const origin = req.headers.get("origin");
  if (!origin) return;
  const rules = parseStoredCorsRules(corsJson);
  if (!rules?.length) {
    if (allowDefaultReadCors) {
      // Safe non-credentialed read CORS for S3 Presigned URLs & public media (<img>/<video>/<audio>/PDF.js/HLS.js)
      respHeaders.set("Access-Control-Allow-Origin", "*");
      respHeaders.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
      respHeaders.set("Access-Control-Expose-Headers", DEFAULT_CORS_EXPOSE_HEADERS.join(", "));
    }
    return;
  }
  appendVary(respHeaders, "Origin");
  const rule = findMatchingCorsRule(rules, { origin, method: req.method });
  if (rule) setCorsRuleHeaders(respHeaders, origin, rule);
}

/** Evaluates a CORS preflight against the bucket rules. Returns false when no rule allows it. */
function applyBucketCorsPreflight(respHeaders: Headers, req: Request, rules: BucketCorsRule[]): boolean {
  appendVary(respHeaders, "Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers");
  const origin = req.headers.get("origin");
  const method = req.headers.get("access-control-request-method");
  if (!origin || !method) return false;
  const requestHeaders = parseRequestedHeaders(req.headers.get("access-control-request-headers"));
  const rule = findMatchingCorsRule(rules, { origin, method, requestHeaders });
  if (!rule) return false;
  setCorsRuleHeaders(respHeaders, origin, rule, requestHeaders);
  return true;
}

export function createS3Handler(opts: S3GatewayOptions) {
  const region = opts.region ?? "us-east-1";
  const baseDomains = opts.baseDomains ?? [];
  const db = opts.engine.db;

  return async function handleS3Request(c: Context): Promise<Response> {
    const req = c.req.raw;
    const method = req.method.toUpperCase();
    const url = new URL(req.url);
    const requestId = generateRequestId();
    const hostId = bytesToBase64(new TextEncoder().encode(`planefs-${requestId}`));

    const baseHeaders = () => {
      const h = new Headers();
      h.set("x-amz-request-id", requestId);
      h.set("x-amz-id-2", hostId);
      h.set("server", "PlaneFS");
      h.set("date", formatHttpDate(Date.now()));
      return h;
    };

    const xmlResp = (xml: string, status = 200, extraHeaders?: Headers) => {
      const h = extraHeaders ?? baseHeaders();
      h.set("content-type", "application/xml; charset=utf-8");
      return new Response(method === "HEAD" ? null : xml, { status, headers: h });
    };

    const errorResp = (
      code: string,
      message: string,
      status: number,
      meta?: {
        bucket?: string;
        key?: string;
        extra?: Record<string, string>;
        retryAfter?: number;
        extraHeaders?: Record<string, string>;
        corsJson?: string | null;
      },
    ) => {
      const h = baseHeaders();
      if (meta?.retryAfter) h.set("retry-after", String(meta.retryAfter));
      if (meta?.extraHeaders) {
        for (const [k, v] of Object.entries(meta.extraHeaders)) h.set(k, v);
      }
      if (meta?.corsJson !== undefined) {
        applyBucketCorsHeaders(h, req, meta.corsJson, true);
      }
      if (method === "HEAD") {
        // S3 MUST NEVER return a body on HEAD error responses!
        return new Response(null, { status, headers: h });
      }
      h.set("content-type", "application/xml; charset=utf-8");
      const xml = buildErrorXml({
        code,
        message,
        bucketName: meta?.bucket,
        key: meta?.key,
        resource: url.pathname,
        requestId,
        hostId,
        extra: meta?.extra,
      });
      return new Response(xml, { status, headers: h });
    };

    const { bucket: bucketName, key } = extractBucketAndKey(req, baseDomains);

    try {
      // Handle CORS OPTIONS Preflight
      if (method === "OPTIONS" && bucketName) {
        const [bucket] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, bucketName)).limit(1);
        const h = baseHeaders();
        const rules = parseStoredCorsRules(bucket?.corsJson);
        if (rules?.length) {
          if (!applyBucketCorsPreflight(h, req, rules)) {
            return errorResp(
              "AccessForbidden",
              "CORSResponse: This CORS request is not allowed. The Origin, Access-Control-Request-Method or Access-Control-Request-Headers are not allowed by this bucket's CORS rules.",
              403,
              {
                bucket: bucketName,
                extraHeaders: {
                  Vary: h.get("Vary") || "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
                },
              },
            );
          }
        } else {
          const reqOrigin = req.headers.get("origin");
          h.set("Access-Control-Allow-Origin", reqOrigin || "*");
          if (reqOrigin) appendVary(h, "Origin");
          h.set("Access-Control-Allow-Methods", "GET, PUT, POST, DELETE, HEAD, OPTIONS");
          h.set("Access-Control-Allow-Headers", req.headers.get("access-control-request-headers") || "*");
          h.set("Access-Control-Expose-Headers", "ETag, Accept-Ranges, Content-Range, Content-Length, Content-Type, x-amz-request-id, x-amz-version-id");
        }
        return new Response(null, { status: 204, headers: h });
      }

      // Authenticate via AWS SigV4 (Header or Presigned URL)
      const parsedAuth = parseSigV4Request(req);
      let cred: ResolvedS3Credential | null = null;
      let verifiedSig: Awaited<ReturnType<typeof verifySigV4Request>> | null = null;

      if (parsedAuth) {
        cred = await resolveS3Credential({
          db,
          masterEncryptionKey: opts.masterEncryptionKey,
          accessKeyId: parsedAuth.accessKeyId,
        });
        if (!cred) {
          opts.onAudit?.({ action: "s3:auth_invalid_key", target: parsedAuth.accessKeyId, status: "warn" });
          return errorResp("InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records.", 403);
        }
        verifiedSig = await verifySigV4Request(req, parsedAuth, cred.secretAccessKey);
        if (!verifiedSig.valid) {
          opts.onAudit?.({
            action: "s3:auth_signature_failed",
            target: `${bucketName ?? "/"}${key ? `/${key}` : ""}`,
            actorUserId: cred.userId,
            status: "warn",
          });
          return errorResp(
            verifiedSig.errorCode ?? "SignatureDoesNotMatch",
            verifiedSig.errorMessage ?? "Signature mismatch",
            403,
          );
        }
        // Async update lastUsedAt (best effort)
        await db
          .update(schema.s3AccessKeys)
          .set({ lastUsedAt: Date.now() })
          .where(eq(schema.s3AccessKeys.accessKeyId, cred.accessKeyId));
      }

      // Helper: read & decode request body (handles aws-chunked + signed/unsigned trailers + single-chunk SHA256!)
      const readDecodedBody = async (): Promise<{
        body: Uint8Array;
        trailers: Record<string, string>;
        cleanContentEncoding: string | null;
      }> => {
        const rawBytes = new Uint8Array(await req.arrayBuffer());
        const ce = req.headers.get("content-encoding");
        const isChunked =
          parsedAuth?.payloadMode === "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" ||
          parsedAuth?.payloadMode === "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" ||
          parsedAuth?.payloadMode === "STREAMING-UNSIGNED-PAYLOAD-TRAILER" ||
          Boolean(ce && ce.toLowerCase().includes("aws-chunked"));

        if (isChunked) {
          try {
            const decoded = await decodeAwsChunkedPayload(
              rawBytes,
              parsedAuth && verifiedSig?.signingKey && verifiedSig?.credentialScope
                ? {
                    mode: parsedAuth.payloadMode,
                    amzDate: parsedAuth.amzDate,
                    credentialScope: verifiedSig.credentialScope,
                    seedSignature: parsedAuth.signature,
                    signingKey: verifiedSig.signingKey,
                  }
                : undefined,
            );
            return {
              body: decoded.body,
              trailers: decoded.trailers,
              cleanContentEncoding: stripAwsChunkedEncoding(ce),
            };
          } catch (err) {
            throw new S3DomainError(
              "SignatureDoesNotMatch",
              err instanceof Error ? err.message : "Invalid aws-chunked payload",
              403,
            );
          }
        }

        // Verify SHA-256 content hash when client signed explicit hex hash
        if (parsedAuth && parsedAuth.payloadMode === "HEX_SHA256" && /^[0-9a-f]{64}$/i.test(parsedAuth.payloadHash)) {
          const actualSha = await sha256Hex(rawBytes);
          if (actualSha !== parsedAuth.payloadHash.toLowerCase()) {
            throw new S3DomainError(
              "XAmzContentSHA256Mismatch",
              "The provided 'x-amz-content-sha256' header does not match what was computed.",
              400,
            );
          }
        }

        return { body: rawBytes, trailers: {}, cleanContentEncoding: ce };
      };

      // Helper: authorize bucket access for authenticated credential or anonymous bucket policy
      const authorizeBucket = (
        bucket: typeof schema.buckets.$inferSelect,
        action: S3ActionKind,
        s3ActionName: string,
        objectKey = "",
      ): boolean => {
        const policyDecision = evaluateBucketPolicy({
          policyJson: bucket.policyJson,
          principal: cred ? cred.accessKeyId : "*",
          action: s3ActionName,
          bucketName: bucket.name,
          key: objectKey || undefined,
        });
        if (policyDecision === "deny") return false;
        if (!cred) return policyDecision === "allow";

        if (!isS3ActionAllowedByScopes(cred.scopes, bucket.name, objectKey, action)) {
          return policyDecision === "allow";
        }

        // Super admin key can access all buckets within its scopes
        if (cred.userRole === "admin" && cred.ownerType === "user") return true;

        // Tenant ownership isolation
        if (cred.ownerType === "organization") {
          return bucket.ownerType === "organization" && bucket.ownerOrgId === cred.organizationId;
        }
        return bucket.ownerType === "user" && bucket.ownerUserId === cred.userId;
      };

      // ======================================================================
      // SERVICE LEVEL: GET / -> ListBuckets
      // ======================================================================
      if (!bucketName) {
        if (method !== "GET") {
          return errorResp("MethodNotAllowed", "The specified method is not allowed against this resource.", 405);
        }
        if (!cred) {
          return errorResp("AccessDenied", "Access Denied", 403);
        }

        const allBuckets =
          cred.userRole === "admin" && cred.ownerType === "user"
            ? await db.select().from(schema.buckets).orderBy(asc(schema.buckets.name))
            : cred.ownerType === "organization" && cred.organizationId
              ? await db
                  .select()
                  .from(schema.buckets)
                  .where(and(eq(schema.buckets.ownerType, "organization"), eq(schema.buckets.ownerOrgId, cred.organizationId)))
                  .orderBy(asc(schema.buckets.name))
              : await db
                  .select()
                  .from(schema.buckets)
                  .where(and(eq(schema.buckets.ownerType, "user"), eq(schema.buckets.ownerUserId, cred.userId)))
                  .orderBy(asc(schema.buckets.name));

        const visible = allBuckets.filter((b: any) => isS3ActionAllowedByScopes(cred!.scopes, b.name, "", "list"));
        return xmlResp(
          buildListBucketsXml({
            ownerId: cred.organizationId ?? cred.userId,
            ownerDisplayName: cred.label,
            buckets: visible.map((b: any) => ({ name: b.name, createdAt: b.createdAt })),
          }),
        );
      }

      // ======================================================================
      // BUCKET LEVEL (key === null)
      // ======================================================================
      if (!key) {
        const sp = url.searchParams;

        // CreateBucket: PUT /{bucket} (without subresource)
        if (
          method === "PUT" &&
          !sp.has("cors") &&
          !sp.has("versioning") &&
          !sp.has("tagging") &&
          !sp.has("lifecycle") &&
          !sp.has("policy") &&
          !sp.has("acl") &&
          !sp.has("encryption") &&
          !sp.has("publicAccessBlock") &&
          !sp.has("object-lock") &&
          !sp.has("notification")
        ) {
          if (!cred) return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          if (!isValidBucketName(bucketName)) {
            return errorResp("InvalidBucketName", "The specified bucket is not valid.", 400, { bucket: bucketName });
          }
          if (!isS3ActionAllowedByScopes(cred.scopes, bucketName, "", "write")) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          }

          const [existing] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, bucketName)).limit(1);
          if (existing) {
            const owned =
              cred.ownerType === "organization"
                ? existing.ownerOrgId === cred.organizationId
                : existing.ownerUserId === cred.userId;
            return errorResp(
              owned ? "BucketAlreadyOwnedByYou" : "BucketAlreadyExists",
              "Your previous request to create the named bucket succeeded and you already own it.",
              409,
              { bucket: bucketName },
            );
          }

          const { body } = await readDecodedBody();
          let bucketRegion = region;
          if (body.length > 0) {
            try {
              const parsed = parseS3Xml(new TextDecoder().decode(body));
              const loc = parsed?.CreateBucketConfiguration?.LocationConstraint;
              if (typeof loc === "string" && loc.trim()) bucketRegion = loc.trim();
            } catch {
              // ignore empty/malformed optional config
            }
          }

          const settings = await opts.engine.getSystemSettings();
          const objectLockEnabled = req.headers.get("x-amz-bucket-object-lock-enabled")?.toLowerCase() === "true";
          await db.insert(schema.buckets).values({
            id: `bkt_${randomHex(10)}`,
            name: bucketName,
            region: bucketRegion,
            ownerType: cred.ownerType,
            ownerUserId: cred.userId,
            ownerOrgId: cred.organizationId,
            versioningStatus: objectLockEnabled ? "enabled" : "disabled",
            encryptionEnabled: settings.defaultEncryptionEnabled,
            inlineThresholdBytes: settings.defaultInlineThresholdBytes,
            objectLockEnabled,
            createdAt: Date.now(),
          });

          const h = baseHeaders();
          h.set("location", `/${bucketName}`);
          opts.onAudit?.({ action: "s3:bucket_created", target: bucketName, actorUserId: cred.userId, status: "ok" });
          return new Response(null, { status: 200, headers: h });
        }

        // Load existing bucket for all other bucket operations
        const [bucket] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, bucketName)).limit(1);
        if (!bucket) {
          return errorResp("NoSuchBucket", "The specified bucket does not exist", 404, { bucket: bucketName });
        }

        // HeadBucket
        if (method === "HEAD") {
          if (!authorizeBucket(bucket, "list", "s3:ListBucket")) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          }
          const h = baseHeaders();
          h.set("x-amz-bucket-region", bucket.region || region);
          return new Response(null, { status: 200, headers: h });
        }

        // DeleteBucket
        if (method === "DELETE" && !sp.has("cors") && !sp.has("tagging") && !sp.has("lifecycle") && !sp.has("policy") && !sp.has("publicAccessBlock")) {
          if (!authorizeBucket(bucket, "delete", "s3:DeleteBucket")) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          }
          const [objCount] = await db
            .select({ total: sql<number>`COUNT(*)` })
            .from(schema.objectVersions)
            .where(eq(schema.objectVersions.bucketId, bucket.id));
          const [mpCount] = await db
            .select({ total: sql<number>`COUNT(*)` })
            .from(schema.multipartUploads)
            .where(and(eq(schema.multipartUploads.bucketId, bucket.id), eq(schema.multipartUploads.status, "active")));
          if (Number(objCount?.total ?? 0) > 0 || Number(mpCount?.total ?? 0) > 0) {
            return errorResp("BucketNotEmpty", "The bucket you tried to delete is not empty", 409, { bucket: bucketName });
          }
          await db.delete(schema.buckets).where(eq(schema.buckets.id, bucket.id));
          opts.onAudit?.({ action: "s3:bucket_deleted", target: bucketName, actorUserId: cred?.userId, status: "ok" });
          return new Response(null, { status: 204, headers: baseHeaders() });
        }

        // Bucket Subresources
        if (sp.has("location")) {
          if (!authorizeBucket(bucket, "read", "s3:GetBucketLocation")) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          }
          return xmlResp(buildLocationXml(bucket.region || region));
        }

        if (sp.has("versioning")) {
          if (method === "GET") {
            if (!authorizeBucket(bucket, "read", "s3:GetBucketVersioning")) return errorResp("AccessDenied", "Access Denied", 403);
            return xmlResp(buildVersioningXml(bucket.versioningStatus));
          }
          if (method === "PUT") {
            if (!authorizeBucket(bucket, "admin", "s3:PutBucketVersioning")) return errorResp("AccessDenied", "Access Denied", 403);
            const { body } = await readDecodedBody();
            const parsed = parseS3Xml(new TextDecoder().decode(body));
            const statusRaw = String(parsed?.VersioningConfiguration?.Status ?? "").toLowerCase();
            const next = statusRaw === "enabled" ? "enabled" : statusRaw === "suspended" ? "suspended" : "disabled";
            await db.update(schema.buckets).set({ versioningStatus: next }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 200, headers: baseHeaders() });
          }
        }

        if (sp.has("cors")) {
          if (method === "GET") {
            if (!authorizeBucket(bucket, "read", "s3:GetBucketCORS")) return errorResp("AccessDenied", "Access Denied", 403);
            const rules = parseStoredCorsRules(bucket.corsJson);
            if (!rules?.length) return errorResp("NoSuchCORSConfiguration", "The CORS configuration does not exist", 404);
            const xmlRules = rules
              .map(
                (r) =>
                  `<CORSRule>${r.ID ? `<ID>${xmlEscape(r.ID)}</ID>` : ""}${r.AllowedOrigins.map((o) => `<AllowedOrigin>${xmlEscape(o)}</AllowedOrigin>`).join("")}${r.AllowedMethods.map((m) => `<AllowedMethod>${xmlEscape(m)}</AllowedMethod>`).join("")}${(r.AllowedHeaders ?? []).map((hd) => `<AllowedHeader>${xmlEscape(hd)}</AllowedHeader>`).join("")}${(r.ExposeHeaders ?? []).map((hd) => `<ExposeHeader>${xmlEscape(hd)}</ExposeHeader>`).join("")}${r.MaxAgeSeconds !== undefined ? `<MaxAgeSeconds>${r.MaxAgeSeconds}</MaxAgeSeconds>` : ""}</CORSRule>`,
              )
              .join("");
            return xmlResp(`<?xml version="1.0" encoding="UTF-8"?><CORSConfiguration xmlns="${S3_XMLNS}">${xmlRules}</CORSConfiguration>`);
          }
          if (method === "PUT") {
            if (!authorizeBucket(bucket, "admin", "s3:PutBucketCORS")) return errorResp("AccessDenied", "Access Denied", 403);
            const { body } = await readDecodedBody();
            let normalized: BucketCorsRule[];
            try {
              const parsed = parseS3Xml(new TextDecoder().decode(body));
              if (!parsed || typeof parsed !== "object" || !parsed.CORSConfiguration) {
                return errorResp("MalformedXML", "The XML you provided was not well-formed", 400);
              }
              const rawRules = parsed.CORSConfiguration.CORSRule;
              const list = Array.isArray(rawRules) ? rawRules : rawRules ? [rawRules] : [];
              normalized = normalizeCorsRules(
                list.map((r: any) => ({
                  ...(r?.ID != null ? { ID: String(r.ID) } : {}),
                  AllowedOrigins: r?.AllowedOrigin,
                  AllowedMethods: r?.AllowedMethod,
                  ...(r?.AllowedHeader != null ? { AllowedHeaders: r.AllowedHeader } : {}),
                  ...(r?.ExposeHeader != null ? { ExposeHeaders: r.ExposeHeader } : {}),
                  ...(r?.MaxAgeSeconds != null ? { MaxAgeSeconds: String(r.MaxAgeSeconds) } : {}),
                })),
              );
            } catch (err) {
              if (err instanceof CorsConfigError) return errorResp("InvalidRequest", err.message, 400);
              return errorResp("MalformedXML", "The XML you provided was not well-formed", 400);
            }
            await db.update(schema.buckets).set({ corsJson: JSON.stringify(normalized) }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 200, headers: baseHeaders() });
          }
          if (method === "DELETE") {
            if (!authorizeBucket(bucket, "admin", "s3:PutBucketCORS")) return errorResp("AccessDenied", "Access Denied", 403);
            await db.update(schema.buckets).set({ corsJson: null }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 204, headers: baseHeaders() });
          }
        }

        if (sp.has("tagging")) {
          if (method === "GET") {
            if (!authorizeBucket(bucket, "read", "s3:GetBucketTagging")) return errorResp("AccessDenied", "Access Denied", 403);
            if (!bucket.tagsJson) return errorResp("NoSuchTagSet", "The TagSet does not exist", 404);
            return xmlResp(buildTaggingXml(JSON.parse(bucket.tagsJson)));
          }
          if (method === "PUT") {
            if (!authorizeBucket(bucket, "write", "s3:PutBucketTagging")) return errorResp("AccessDenied", "Access Denied", 403);
            const { body } = await readDecodedBody();
            const parsed = parseS3Xml(new TextDecoder().decode(body));
            const rawTags = parsed?.Tagging?.TagSet?.Tag;
            const arr = Array.isArray(rawTags) ? rawTags : rawTags ? [rawTags] : [];
            const tags: Record<string, string> = {};
            for (const t of arr) {
              if (t?.Key) tags[String(t.Key)] = String(t.Value ?? "");
            }
            await db.update(schema.buckets).set({ tagsJson: JSON.stringify(tags) }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 204, headers: baseHeaders() });
          }
          if (method === "DELETE") {
            if (!authorizeBucket(bucket, "delete", "s3:PutBucketTagging")) return errorResp("AccessDenied", "Access Denied", 403);
            await db.update(schema.buckets).set({ tagsJson: null }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 204, headers: baseHeaders() });
          }
        }

        if (sp.has("lifecycle")) {
          if (method === "GET") {
            if (!authorizeBucket(bucket, "read", "s3:GetLifecycleConfiguration")) return errorResp("AccessDenied", "Access Denied", 403);
            if (!bucket.lifecycleJson) {
              return errorResp("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist", 404);
            }
            return xmlResp(bucket.lifecycleJson);
          }
          if (method === "PUT") {
            if (!authorizeBucket(bucket, "admin", "s3:PutLifecycleConfiguration")) return errorResp("AccessDenied", "Access Denied", 403);
            const { body } = await readDecodedBody();
            const xml = new TextDecoder().decode(body);
            await db.update(schema.buckets).set({ lifecycleJson: xml }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 200, headers: baseHeaders() });
          }
          if (method === "DELETE") {
            if (!authorizeBucket(bucket, "admin", "s3:PutLifecycleConfiguration")) return errorResp("AccessDenied", "Access Denied", 403);
            await db.update(schema.buckets).set({ lifecycleJson: null }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 204, headers: baseHeaders() });
          }
        }

        if (sp.has("policy")) {
          if (method === "GET") {
            if (!authorizeBucket(bucket, "read", "s3:GetBucketPolicy")) return errorResp("AccessDenied", "Access Denied", 403);
            if (!bucket.policyJson) return errorResp("NoSuchBucketPolicy", "The bucket policy does not exist", 404);
            const h = baseHeaders();
            h.set("content-type", "application/json");
            return new Response(bucket.policyJson, { status: 200, headers: h });
          }
          if (method === "PUT") {
            if (!authorizeBucket(bucket, "admin", "s3:PutBucketPolicy")) return errorResp("AccessDenied", "Access Denied", 403);
            const { body } = await readDecodedBody();
            const policyText = new TextDecoder().decode(body);
            try {
              JSON.parse(policyText);
            } catch {
              return errorResp("MalformedPolicy", "Policy document is not valid JSON", 400);
            }
            await db.update(schema.buckets).set({ policyJson: policyText }).where(eq(schema.buckets.id, bucket.id));
            opts.onAudit?.({ action: "s3:bucket_policy_updated", target: bucketName, actorUserId: cred?.userId, status: "ok" });
            return new Response(null, { status: 204, headers: baseHeaders() });
          }
          if (method === "DELETE") {
            if (!authorizeBucket(bucket, "admin", "s3:DeleteBucketPolicy")) return errorResp("AccessDenied", "Access Denied", 403);
            await db.update(schema.buckets).set({ policyJson: null }).where(eq(schema.buckets.id, bucket.id));
            opts.onAudit?.({ action: "s3:bucket_policy_deleted", target: bucketName, actorUserId: cred?.userId, status: "ok" });
            return new Response(null, { status: 204, headers: baseHeaders() });
          }
        }

        if (sp.has("acl")) {
          if (!authorizeBucket(bucket, "read", "s3:GetBucketAcl")) return errorResp("AccessDenied", "Access Denied", 403);
          if (method === "PUT") return new Response(null, { status: 200, headers: baseHeaders() });
          return xmlResp(buildAclShimXml(bucket.ownerOrgId ?? bucket.ownerUserId, "planefs-owner"));
        }

        if (sp.has("encryption")) {
          if (!authorizeBucket(bucket, "read", "s3:GetEncryptionConfiguration")) return errorResp("AccessDenied", "Access Denied", 403);
          if (method === "PUT") {
            const { body } = await readDecodedBody();
            await db.update(schema.buckets).set({ encryptionConfigJson: new TextDecoder().decode(body) }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 200, headers: baseHeaders() });
          }
          const sseXml =
            bucket.encryptionConfigJson ??
            `<?xml version="1.0" encoding="UTF-8"?><ServerSideEncryptionConfiguration xmlns="${S3_XMLNS}"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`;
          return xmlResp(sseXml);
        }

        if (sp.has("publicAccessBlock")) {
          if (!authorizeBucket(bucket, "read", "s3:GetBucketPublicAccessBlock")) return errorResp("AccessDenied", "Access Denied", 403);
          if (method === "PUT") {
            const { body } = await readDecodedBody();
            await db.update(schema.buckets).set({ publicAccessBlockJson: new TextDecoder().decode(body) }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 200, headers: baseHeaders() });
          }
          if (method === "DELETE") {
            await db.update(schema.buckets).set({ publicAccessBlockJson: null }).where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 204, headers: baseHeaders() });
          }
          return xmlResp(
            bucket.publicAccessBlockJson ??
              `<?xml version="1.0" encoding="UTF-8"?><PublicAccessBlockConfiguration xmlns="${S3_XMLNS}"><BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlockConfiguration>`,
          );
        }

        if (sp.has("object-lock")) {
          if (method === "GET") {
            if (!bucket.objectLockEnabled) {
              return errorResp("ObjectLockConfigurationNotFoundError", "Object Lock configuration does not exist for this bucket", 404);
            }
            return xmlResp(
              bucket.objectLockConfigJson ??
                `<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="${S3_XMLNS}"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`,
            );
          }
          if (method === "PUT") {
            if (!authorizeBucket(bucket, "admin", "s3:PutBucketObjectLockConfiguration")) return errorResp("AccessDenied", "Access Denied", 403);
            const { body } = await readDecodedBody();
            await db
              .update(schema.buckets)
              .set({ objectLockEnabled: true, versioningStatus: "enabled", objectLockConfigJson: new TextDecoder().decode(body) })
              .where(eq(schema.buckets.id, bucket.id));
            return new Response(null, { status: 200, headers: baseHeaders() });
          }
        }

        // Batch DeleteObjects: POST /{bucket}?delete
        // CRITICAL 2025+ COMPAT: Accepts EITHER Content-MD5 OR x-amz-checksum-* (do NOT reject missing Content-MD5!)
        if (method === "POST" && sp.has("delete")) {
          const canWholeBucketDelete = authorizeBucket(bucket, "delete", "s3:DeleteObject");
          const hasPrefixScopedDelete = Boolean(
            cred &&
              cred.scopes.some(
                (rule) =>
                  (rule.actions.includes("admin") || rule.actions.includes("delete")) &&
                  Boolean(rule.prefix) &&
                  isS3ActionAllowedByScopes([{ ...rule, prefix: "*" }], bucket.name, "", "delete"),
              ) &&
              ((cred.userRole === "admin" && cred.ownerType === "user") ||
                (cred.ownerType === "organization"
                  ? bucket.ownerType === "organization" && bucket.ownerOrgId === cred.organizationId
                  : bucket.ownerType === "user" && bucket.ownerUserId === cred.userId)),
          );
          if (!canWholeBucketDelete && !hasPrefixScopedDelete) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          }
          const { body, trailers } = await readDecodedBody();
          const contentMd5 = req.headers.get("content-md5");
          if (contentMd5) {
            const actual = await md5Base64(body);
            if (actual !== contentMd5.trim()) {
              return errorResp("BadDigest", "The Content-MD5 you specified did not match what we received.", 400);
            }
          }
          const cs = detectChecksumFromHeaders(req.headers, trailers);
          if (cs.algorithm && cs.expected) {
            const actual = await computeS3Checksum(cs.algorithm, body);
            if (actual !== cs.expected.trim()) {
              return errorResp("BadDigest", `The ${cs.algorithm} checksum did not match.`, 400);
            }
          }

          let parsed: any;
          try {
            parsed = parseS3Xml(new TextDecoder().decode(body));
          } catch {
            return errorResp("MalformedXML", "The XML you provided was not well-formed", 400);
          }

          const quiet = String(parsed?.Delete?.Quiet ?? "false").toLowerCase() === "true";
          const rawObjs = parsed?.Delete?.Object;
          const items = Array.isArray(rawObjs) ? rawObjs : rawObjs ? [rawObjs] : [];
          if (items.length > 1000) {
            return errorResp("MalformedXML", "DeleteObjects supports at most 1000 keys per request", 400);
          }

          const deleted: Array<{ key: string; versionId?: string; deleteMarker?: boolean; deleteMarkerVersionId?: string }> = [];
          const errors: Array<{ key: string; code: string; message: string }> = [];
          const bypassGov = req.headers.get("x-amz-bypass-governance-retention")?.toLowerCase() === "true";

          for (const item of items) {
            const objKey = String(item?.Key ?? "");
            const verId = item?.VersionId ? String(item.VersionId) : null;
            if (!objKey) continue;
            if (!authorizeBucket(bucket, "delete", "s3:DeleteObject", objKey)) {
              errors.push({ key: objKey, code: "AccessDenied", message: "Access Denied" });
              continue;
            }
            try {
              const res = await opts.engine.deleteObject({
                bucket,
                key: objKey,
                versionId: verId,
                bypassGovernanceRetention: bypassGov,
              });
              deleted.push({
                key: objKey,
                ...(verId ? { versionId: verId } : {}),
                ...(res.deleteMarker ? { deleteMarker: true, deleteMarkerVersionId: res.versionId } : {}),
              });
            } catch (err) {
              if (err instanceof S3DomainError) {
                errors.push({ key: objKey, code: err.code, message: err.message });
              } else {
                errors.push({ key: objKey, code: "InternalError", message: "Failed to delete object" });
              }
            }
          }
          return xmlResp(buildDeleteResultXml({ deleted, errors, quiet }));
        }

        // Browser Direct Upload via S3 Presigned POST (POST /{bucket} with multipart/form-data + SigV4 Policy)
        if (method === "POST" && !sp.has("delete") && (req.headers.get("content-type") ?? "").toLowerCase().includes("multipart/form-data")) {
          const form = await req.formData();
          const fields = new Map<string, string>();
          type FormUploadFile = { size: number; type?: string; name?: string; arrayBuffer(): Promise<ArrayBuffer> };
          let uploadedFile: FormUploadFile | null = null;
          let uploadedFileName = "file";

          form.forEach((rawVal, fieldKey) => {
            const lower = fieldKey.toLowerCase();
            if (typeof rawVal === "string") {
              fields.set(lower, rawVal);
            } else if (lower === "file" && rawVal && typeof rawVal === "object" && "arrayBuffer" in rawVal) {
              const fileObj = rawVal as unknown as FormUploadFile;
              uploadedFile = fileObj;
              if (typeof fileObj.name === "string" && fileObj.name) {
                uploadedFileName = fileObj.name;
              }
            }
          });

          const fileToStore = uploadedFile as FormUploadFile | null;
          if (!fileToStore) {
            return errorResp("InvalidArgument", "Bucket POST must contain a 'file' field.", 400, { bucket: bucketName, corsJson: bucket.corsJson });
          }

          const rawKeyTemplate = fields.get("key");
          if (!rawKeyTemplate) {
            return errorResp("InvalidArgument", "Bucket POST must contain a 'key' field.", 400, { bucket: bucketName, corsJson: bucket.corsJson });
          }
          const objectKey = rawKeyTemplate.replace(/\$\{filename\}/g, uploadedFileName).replace(/^\/+/, "");

          const policyB64 = fields.get("policy");
          const postAlg = fields.get("x-amz-algorithm");
          const postCredRaw = fields.get("x-amz-credential");
          const postDate = fields.get("x-amz-date");
          const postSig = fields.get("x-amz-signature");

          if (policyB64 || postSig || postCredRaw) {
            if (!policyB64 || !postCredRaw || !postDate || !postSig || postAlg !== "AWS4-HMAC-SHA256") {
              return errorResp("InvalidArgument", "Incomplete SigV4 POST policy fields.", 400, { bucket: bucketName, corsJson: bucket.corsJson });
            }
            const credParts = postCredRaw.split("/");
            if (credParts.length !== 5 || credParts[3] !== "s3" || credParts[4] !== "aws4_request") {
              return errorResp("InvalidArgument", "Malformed X-Amz-Credential in POST form.", 400, { bucket: bucketName, corsJson: bucket.corsJson });
            }
            const [postAkid, postDateStamp, postRegion] = credParts as [string, string, string, string, string];
            if (!postDate.startsWith(postDateStamp)) {
              return errorResp("InvalidArgument", "X-Amz-Date does not match X-Amz-Credential date stamp.", 400, { bucket: bucketName, corsJson: bucket.corsJson });
            }
            const postCred = await resolveS3Credential({
              db,
              masterEncryptionKey: opts.masterEncryptionKey,
              accessKeyId: postAkid,
            });
            if (!postCred) {
              return errorResp("InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records.", 403, { bucket: bucketName, corsJson: bucket.corsJson });
            }
            const signingKey = await deriveSigV4SigningKey(postCred.secretAccessKey, postDateStamp, postRegion, "s3");
            const expectedSig = await hmacSha256Hex(signingKey, policyB64);
            if (!timingSafeEqualString(expectedSig, postSig.toLowerCase())) {
              return errorResp("SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided.", 403, { bucket: bucketName, corsJson: bucket.corsJson });
            }
            cred = postCred;

            let policyDoc: { expiration?: string; conditions?: unknown[] };
            try {
              policyDoc = JSON.parse(new TextDecoder().decode(base64ToBytes(policyB64)));
            } catch {
              return errorResp("InvalidPolicyDocument", "Invalid base64 JSON POST policy.", 400, { bucket: bucketName, corsJson: bucket.corsJson });
            }
            if (!policyDoc.expiration || Number.isNaN(Date.parse(policyDoc.expiration)) || Date.parse(policyDoc.expiration) < Date.now()) {
              return errorResp("AccessDenied", "Invalid according to Policy: Policy expired.", 403, { bucket: bucketName, corsJson: bucket.corsJson });
            }

            const fileSize = fileToStore.size;
            const lookupField = (name: string): string => {
              const lower = name.toLowerCase();
              if (lower === "bucket") return bucket.name;
              if (lower === "key") return objectKey;
              return fields.get(lower) ?? "";
            };

            for (const cond of policyDoc.conditions ?? []) {
              if (Array.isArray(cond)) {
                const op = String(cond[0] ?? "").toLowerCase();
                if (op === "content-length-range") {
                  const minLen = Number(cond[1] ?? 0);
                  const maxLen = Number(cond[2] ?? Number.MAX_SAFE_INTEGER);
                  if (fileSize < minLen) {
                    return errorResp("EntityTooSmall", "Your proposed upload is smaller than the minimum allowed size.", 400, { bucket: bucketName, corsJson: bucket.corsJson });
                  }
                  if (fileSize > maxLen) {
                    return errorResp("EntityTooLarge", "Your proposed upload exceeds the maximum allowed size.", 400, { bucket: bucketName, corsJson: bucket.corsJson });
                  }
                } else if (op === "eq") {
                  const fieldName = String(cond[1] ?? "").replace(/^\$/, "");
                  const expectedVal = String(cond[2] ?? "");
                  if (lookupField(fieldName) !== expectedVal) {
                    return errorResp("AccessDenied", `Invalid according to Policy: Policy Condition failed: eq ${fieldName}`, 403, { bucket: bucketName, corsJson: bucket.corsJson });
                  }
                } else if (op === "starts-with") {
                  const fieldName = String(cond[1] ?? "").replace(/^\$/, "");
                  const prefixVal = String(cond[2] ?? "");
                  if (!lookupField(fieldName).startsWith(prefixVal)) {
                    return errorResp("AccessDenied", `Invalid according to Policy: Policy Condition failed: starts-with ${fieldName}`, 403, { bucket: bucketName, corsJson: bucket.corsJson });
                  }
                }
              } else if (cond && typeof cond === "object") {
                for (const [k, v] of Object.entries(cond as Record<string, unknown>)) {
                  if (lookupField(k) !== String(v ?? "")) {
                    return errorResp("AccessDenied", `Invalid according to Policy: Policy Condition failed: ${k}`, 403, { bucket: bucketName, corsJson: bucket.corsJson });
                  }
                }
              }
            }
          }

          if (!authorizeBucket(bucket, "write", "s3:PutObject", objectKey)) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key: objectKey, corsJson: bucket.corsJson });
          }

          const fileBytes = new Uint8Array(await fileToStore.arrayBuffer());
          const formMeta: Record<string, string> = {};
          for (const [k, v] of fields.entries()) {
            if (k.startsWith("x-amz-meta-")) formMeta[k.slice("x-amz-meta-".length)] = v.trim();
          }
          const rawFormCt = fields.get("content-type") || (fileToStore.type ? fileToStore.type : null);
          const putRes = await opts.engine.putObject({
            bucket,
            key: objectKey,
            body: fileBytes,
            contentType: resolveStreamingContentType(objectKey, rawFormCt),
            contentEncoding: fields.get("content-encoding") ?? null,
            contentDisposition: fields.get("content-disposition") ?? null,
            contentLanguage: fields.get("content-language") ?? null,
            cacheControl: fields.get("cache-control") ?? null,
            expiresHeader: fields.get("expires") ?? null,
            metadata: formMeta,
            tags: parseTagHeader(fields.get("x-amz-tagging") ?? null),
            sseAlgorithm: fields.get("x-amz-server-side-encryption") ?? null,
          });

          const h = baseHeaders();
          applyBucketCorsHeaders(h, req, bucket.corsJson);
          const loc = `${url.origin}/${bucket.name}/${objectKey}`;
          h.set("etag", quoteEtag(putRes.etag));
          h.set("location", loc);
          if (putRes.versionId) h.set("x-amz-version-id", putRes.versionId);

          const statusChoice = fields.get("success_action_status");
          if (statusChoice === "201") {
            const xml = `<?xml version="1.0" encoding="UTF-8"?><PostResponse><Location>${xmlEscape(loc)}</Location><Bucket>${xmlEscape(bucket.name)}</Bucket><Key>${xmlEscape(objectKey)}</Key><ETag>${xmlEscape(quoteEtag(putRes.etag))}</ETag></PostResponse>`;
            return xmlResp(xml, 201, h);
          }
          if (statusChoice === "200") {
            return new Response(null, { status: 200, headers: h });
          }
          return new Response(null, { status: 204, headers: h });
        }

        // ListMultipartUploads: GET /{bucket}?uploads
        if (method === "GET" && sp.has("uploads")) {
          if (!authorizeBucket(bucket, "list", "s3:ListBucketMultipartUploads")) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          }
          const prefix = sp.get("prefix") ?? "";
          const delimiter = sp.get("delimiter") ?? undefined;
          const maxUploads = Math.min(1000, Math.max(1, Number(sp.get("max-uploads") ?? "1000")));

          const rows = await db
            .select()
            .from(schema.multipartUploads)
            .where(and(eq(schema.multipartUploads.bucketId, bucket.id), eq(schema.multipartUploads.status, "active")))
            .orderBy(asc(schema.multipartUploads.key), asc(schema.multipartUploads.createdAt));

          const filtered = rows.filter((u: any) => u.key.startsWith(prefix));
          const isTruncated = filtered.length > maxUploads;
          const page = filtered.slice(0, maxUploads);

          return xmlResp(
            buildListMultipartUploadsXml({
              bucket: bucket.name,
              prefix,
              delimiter,
              maxUploads,
              isTruncated,
              uploads: page.map((u: any) => ({ key: u.key, uploadId: u.uploadId, initiated: u.createdAt })),
            }),
          );
        }

        // ListObjectVersions: GET /{bucket}?versions
        if (method === "GET" && sp.has("versions")) {
          if (!authorizeBucket(bucket, "list", "s3:ListBucketVersions")) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          }
          const prefix = sp.get("prefix") ?? "";
          const maxKeys = Math.min(1000, Math.max(1, Number(sp.get("max-keys") ?? "1000")));
          const rows = await db
            .select()
            .from(schema.objectVersions)
            .where(eq(schema.objectVersions.bucketId, bucket.id))
            .orderBy(asc(schema.objectVersions.key), desc(schema.objectVersions.createdAt));
          const filtered = rows.filter((v: any) => v.key.startsWith(prefix));
          const isTruncated = filtered.length > maxKeys;
          const page = filtered.slice(0, maxKeys);
          return xmlResp(
            buildListObjectVersionsXml({
              name: bucket.name,
              prefix,
              maxKeys,
              isTruncated,
              versions: page.map((v: any) => ({
                key: v.key,
                versionId: bucket.versioningStatus === "enabled" ? v.versionId : "null",
                isLatest: Boolean(v.isLatest),
                isDeleteMarker: Boolean(v.isDeleteMarker),
                lastModified: v.createdAt,
                etag: v.etag,
                size: v.size,
              })),
            }),
          );
        }

        // ListObjectsV2 (?list-type=2) & ListObjects v1 (GET /{bucket})
        if (method === "GET") {
          if (!authorizeBucket(bucket, "list", "s3:ListBucket")) {
            return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName });
          }
          const isV2 = sp.get("list-type") === "2";
          const prefix = sp.get("prefix") ?? "";
          const delimiter = sp.get("delimiter") ?? "";
          const maxKeys = Math.min(1000, Math.max(0, Number(sp.get("max-keys") ?? "1000")));
          const encodingType = sp.get("encoding-type") ?? undefined;
          const fetchOwner = sp.get("fetch-owner") === "true";

          let cursor = "";
          const continuationToken = sp.get("continuation-token") ?? undefined;
          const startAfter = sp.get("start-after") ?? undefined;
          const marker = sp.get("marker") ?? "";

          if (isV2) {
            if (continuationToken) {
              try {
                cursor = new TextDecoder().decode(base64ToBytes(continuationToken));
              } catch {
                return errorResp("InvalidArgument", "Invalid continuation-token", 400);
              }
            } else if (startAfter) {
              cursor = startAfter;
            }
          } else {
            cursor = marker;
          }

          const allRows = await db
            .select()
            .from(schema.objectVersions)
            .where(
              and(
                eq(schema.objectVersions.bucketId, bucket.id),
                eq(schema.objectVersions.isLatest, true),
                eq(schema.objectVersions.isDeleteMarker, false),
                ...(prefix ? [sqlPrefixMatch(schema.objectVersions.key, prefix)] : []),
                ...(cursor ? [gt(schema.objectVersions.key, cursor)] : []),
              ),
            )
            .orderBy(asc(schema.objectVersions.key));

          const contents: Array<any> = [];
          const commonPrefixSet = new Set<string>();
          let isTruncated = false;
          let lastReturnedKey = "";

          for (const row of allRows) {
            if (prefix && !row.key.startsWith(prefix)) continue;
            if (cursor && row.key <= cursor) continue;

            if (delimiter) {
              const rest = row.key.slice(prefix.length);
              const dIdx = rest.indexOf(delimiter);
              if (dIdx >= 0) {
                const cp = prefix + rest.slice(0, dIdx + delimiter.length);
                if (cursor && cp <= cursor) continue;
                if (!commonPrefixSet.has(cp)) {
                  if (contents.length + commonPrefixSet.size >= maxKeys) {
                    isTruncated = true;
                    break;
                  }
                  commonPrefixSet.add(cp);
                  lastReturnedKey = cp;
                }
                continue;
              }
            }

            if (contents.length + commonPrefixSet.size >= maxKeys) {
              isTruncated = true;
              break;
            }
            contents.push({
              key: row.key,
              lastModified: row.createdAt,
              etag: row.etag,
              size: row.size,
              storageClass: row.storageClass,
              ownerId: bucket.ownerOrgId ?? bucket.ownerUserId,
              ownerName: "planefs",
            });
            lastReturnedKey = row.key;
          }

          const commonPrefixes = Array.from(commonPrefixSet).sort();
          const h = baseHeaders();
          applyBucketCorsHeaders(h, req, bucket.corsJson);

          if (isV2) {
            const nextToken = isTruncated && lastReturnedKey ? bytesToBase64(new TextEncoder().encode(lastReturnedKey)) : undefined;
            return xmlResp(
              buildListObjectsV2Xml({
                name: bucket.name,
                prefix,
                delimiter: delimiter || undefined,
                maxKeys,
                isTruncated,
                continuationToken,
                nextContinuationToken: nextToken,
                startAfter,
                encodingType,
                contents,
                commonPrefixes,
                fetchOwner,
              }),
              200,
              h,
            );
          }

          return xmlResp(
            buildListObjectsV1Xml({
              name: bucket.name,
              prefix,
              marker,
              nextMarker: isTruncated ? lastReturnedKey : undefined,
              delimiter: delimiter || undefined,
              maxKeys,
              isTruncated,
              encodingType,
              contents,
              commonPrefixes,
            }),
            200,
            h,
          );
        }

        return errorResp("MethodNotAllowed", "Unsupported bucket operation", 405, { bucket: bucketName });
      }

      // ======================================================================
      // OBJECT & MULTIPART LEVEL (bucketName !== null && key !== null)
      // ======================================================================
      const [bucket] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, bucketName)).limit(1);
      if (!bucket) {
        return errorResp("NoSuchBucket", "The specified bucket does not exist", 404, { bucket: bucketName });
      }

      const sp = url.searchParams;
      const uploadId = sp.get("uploadId");
      const partNumberStr = sp.get("partNumber");

      // 1. CreateMultipartUpload: POST /{bucket}/{key}?uploads
      if (method === "POST" && sp.has("uploads")) {
        if (!authorizeBucket(bucket, "write", "s3:PutObject", key)) {
          return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key });
        }
        const sseC = parseSseCustomerHeaders(req.headers);
        const cs = detectChecksumFromHeaders(req.headers);
        const { uploadId: newUploadId } = await opts.engine.createMultipartUpload({
          bucket,
          key,
          initiatorUserId: cred?.userId,
          contentType: resolveStreamingContentType(key, req.headers.get("content-type")),
          contentEncoding: stripAwsChunkedEncoding(req.headers.get("content-encoding")),
          contentDisposition: req.headers.get("content-disposition"),
          contentLanguage: req.headers.get("content-language"),
          cacheControl: req.headers.get("cache-control"),
          expiresHeader: req.headers.get("expires"),
          metadata: extractUserMetadata(req.headers),
          tags: parseTagHeader(req.headers.get("x-amz-tagging")),
          checksumAlgorithm: cs.algorithm ?? null,
          checksumType: req.headers.get("x-amz-checksum-type"),
          sseAlgorithm: req.headers.get("x-amz-server-side-encryption"),
          sseCustomerKeyMd5: sseC ? (sseC.md5 || (await md5Base64(sseC.key))) : null,
        });
        const h = baseHeaders();
        applyBucketCorsHeaders(h, req, bucket.corsJson);
        return xmlResp(buildInitiateMultipartXml(bucket.name, key, newUploadId), 200, h);
      }

      // 2. CompleteMultipartUpload: POST /{bucket}/{key}?uploadId=ID
      if (method === "POST" && uploadId) {
        if (!authorizeBucket(bucket, "write", "s3:PutObject", key)) {
          return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key });
        }
        const { body } = await readDecodedBody();
        let parsed: any;
        try {
          parsed = parseS3Xml(new TextDecoder().decode(body));
        } catch {
          return errorResp("MalformedXML", "The XML you provided was not well-formed", 400);
        }
        const rawParts = parsed?.CompleteMultipartUpload?.Part;
        const arr = Array.isArray(rawParts) ? rawParts : rawParts ? [rawParts] : [];
        const parts = arr.map((p: any) => ({
          partNumber: Number(p.PartNumber),
          etag: String(p.ETag ?? ""),
        }));

        const completed = await opts.engine.completeMultipartUpload({
          bucket,
          uploadId,
          parts,
          // Standard S3 5 MiB rule enforced (can be bypassed only if single part)
          enforceMinPartSize: true,
        });

        const h = baseHeaders();
        applyBucketCorsHeaders(h, req, bucket.corsJson);
        h.set("etag", quoteEtag(completed.etag));
        if (completed.versionId) h.set("x-amz-version-id", completed.versionId);
        const publicOrigin = resolvePublicRequestOrigin(req);
        return xmlResp(
          buildCompleteMultipartXml({
            location: `${publicOrigin}/${encodeURIComponent(bucket.name)}/${awsUriEncode(key, false)}`,
            bucket: bucket.name,
            key,
            etag: completed.etag,
            checksums: completed.checksums,
            checksumType: completed.checksumType,
          }),
          200,
          h,
        );
      }

      // 3. AbortMultipartUpload: DELETE /{bucket}/{key}?uploadId=ID
      // Allow BOTH "write" (so write-only backup keys like Proxmox/rclone can clean up failed uploads
      // without being granted delete rights on committed objects!) and "delete".
      if (method === "DELETE" && uploadId) {
        if (
          !authorizeBucket(bucket, "write", "s3:AbortMultipartUpload", key) &&
          !authorizeBucket(bucket, "delete", "s3:AbortMultipartUpload", key)
        ) {
          return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key });
        }
        await opts.engine.abortMultipartUpload(bucket.id, uploadId);
        return new Response(null, { status: 204, headers: baseHeaders() });
      }

      // 4. ListParts: GET /{bucket}/{key}?uploadId=ID
      // Allow BOTH "list" and "write" so write-only multipart uploaders can inspect/resume in-progress parts.
      if (method === "GET" && uploadId) {
        if (
          !authorizeBucket(bucket, "list", "s3:ListMultipartUploadParts", key) &&
          !authorizeBucket(bucket, "write", "s3:ListMultipartUploadParts", key)
        ) {
          return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key });
        }
        const [upload] = await db
          .select()
          .from(schema.multipartUploads)
          .where(and(eq(schema.multipartUploads.uploadId, uploadId), eq(schema.multipartUploads.bucketId, bucket.id), eq(schema.multipartUploads.status, "active")))
          .limit(1);
        if (!upload) return errorResp("NoSuchUpload", "The specified multipart upload does not exist.", 404);

        const maxParts = Math.min(1000, Math.max(1, Number(sp.get("max-parts") ?? "1000")));
        const marker = Number(sp.get("part-number-marker") ?? "0");
        const partsRows = await db
          .select()
          .from(schema.multipartParts)
          .where(and(eq(schema.multipartParts.uploadId, uploadId), gt(schema.multipartParts.partNumber, marker)))
          .orderBy(asc(schema.multipartParts.partNumber));

        const isTruncated = partsRows.length > maxParts;
        const page = partsRows.slice(0, maxParts);
        const nextMarker = page.length > 0 ? page[page.length - 1]!.partNumber : marker;

        return xmlResp(
          buildListPartsXml({
            bucket: bucket.name,
            key,
            uploadId,
            partNumberMarker: marker,
            nextPartNumberMarker: nextMarker,
            maxParts,
            isTruncated,
            parts: page.map((p: any) => ({
              partNumber: p.partNumber,
              lastModified: p.createdAt,
              etag: p.etag,
              size: p.size,
            })),
          }),
        );
      }

      // 5. UploadPart & UploadPartCopy: PUT /{bucket}/{key}?partNumber=N&uploadId=ID
      if (method === "PUT" && uploadId && partNumberStr) {
        if (!authorizeBucket(bucket, "write", "s3:PutObject", key)) {
          return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key });
        }
        const partNumber = Number(partNumberStr);
        const copySource = req.headers.get("x-amz-copy-source");
        if (copySource) {
          const { srcBucket, srcVersion } = await resolveCopySource(db, copySource, authorizeBucket);
          const rangeHdr = req.headers.get("x-amz-copy-source-range");
          let rangeObj: { start: number; endInclusive: number } | null = null;
          if (rangeHdr) {
            const parsedRange = parseHttpRangeHeader(rangeHdr, srcVersion.size);
            if (parsedRange.kind !== "range") {
              return errorResp("InvalidArgument", "Invalid x-amz-copy-source-range", 400);
            }
            rangeObj = { start: parsedRange.start, endInclusive: parsedRange.endInclusive };
          }
          const res = await opts.engine.uploadPartCopy({
            sourceBucket: srcBucket,
            sourceVersion: srcVersion,
            destBucket: bucket,
            uploadId,
            partNumber,
            range: rangeObj,
          });
          const h = baseHeaders();
          applyBucketCorsHeaders(h, req, bucket.corsJson);
          return xmlResp(buildCopyPartResultXml(res.etag, res.lastModified), 200, h);
        }

        const { body, trailers } = await readDecodedBody();
        const cs = detectChecksumFromHeaders(req.headers, trailers);
        const sseC = parseSseCustomerHeaders(req.headers);
        const res = await opts.engine.uploadPart({
          bucket,
          uploadId,
          partNumber,
          body,
          checksumAlgorithm: cs.algorithm,
          expectedChecksum: cs.expected,
          expectedContentMd5: req.headers.get("content-md5") ?? undefined,
          sseCustomerKey: sseC?.key ?? null,
        });

        const h = baseHeaders();
        applyBucketCorsHeaders(h, req, bucket.corsJson);
        h.set("etag", quoteEtag(res.etag));
        for (const [algo, val] of Object.entries(res.checksums)) {
          h.set(`x-amz-checksum-${algo.toLowerCase()}`, val);
        }
        return new Response(null, { status: 200, headers: h });
      }

      // 6. Object Subresources: ?tagging, ?acl, ?retention, ?legal-hold, ?attributes
      if (sp.has("tagging")) {
        const version = await opts.engine.getObjectVersion(bucket.id, key, sp.get("versionId"));
        if (!version || version.isDeleteMarker) return errorResp("NoSuchKey", "The specified key does not exist.", 404, { bucket: bucketName, key });
        if (method === "GET") {
          if (!authorizeBucket(bucket, "read", "s3:GetObjectTagging", key)) return errorResp("AccessDenied", "Access Denied", 403);
          return xmlResp(buildTaggingXml(JSON.parse(version.tagsJson || "{}")));
        }
        if (method === "PUT") {
          if (!authorizeBucket(bucket, "write", "s3:PutObjectTagging", key)) return errorResp("AccessDenied", "Access Denied", 403);
          const { body } = await readDecodedBody();
          const parsed = parseS3Xml(new TextDecoder().decode(body));
          const rawTags = parsed?.Tagging?.TagSet?.Tag;
          const arr = Array.isArray(rawTags) ? rawTags : rawTags ? [rawTags] : [];
          const tags: Record<string, string> = {};
          for (const t of arr) if (t?.Key) tags[String(t.Key)] = String(t.Value ?? "");
          await db.update(schema.objectVersions).set({ tagsJson: JSON.stringify(tags) }).where(eq(schema.objectVersions.versionId, version.versionId));
          return new Response(null, { status: 200, headers: baseHeaders() });
        }
        if (method === "DELETE") {
          if (!authorizeBucket(bucket, "delete", "s3:DeleteObjectTagging", key)) return errorResp("AccessDenied", "Access Denied", 403);
          await db.update(schema.objectVersions).set({ tagsJson: "{}" }).where(eq(schema.objectVersions.versionId, version.versionId));
          return new Response(null, { status: 204, headers: baseHeaders() });
        }
      }

      if (sp.has("acl")) {
        const version = await opts.engine.getObjectVersion(bucket.id, key, sp.get("versionId"));
        if (!version || version.isDeleteMarker) return errorResp("NoSuchKey", "The specified key does not exist.", 404, { bucket: bucketName, key });
        if (method === "PUT") return new Response(null, { status: 200, headers: baseHeaders() });
        return xmlResp(buildAclShimXml(bucket.ownerOrgId ?? bucket.ownerUserId, "planefs-owner"));
      }

      if (sp.has("retention")) {
        const version = await opts.engine.getObjectVersion(bucket.id, key, sp.get("versionId"));
        if (!version || version.isDeleteMarker) return errorResp("NoSuchKey", "The specified key does not exist.", 404);
        if (method === "GET") {
          if (!version.retentionMode) return errorResp("NoSuchObjectLockConfiguration", "No retention set", 404);
          return xmlResp(
            `<?xml version="1.0" encoding="UTF-8"?><Retention xmlns="${S3_XMLNS}"><Mode>${xmlEscape(version.retentionMode)}</Mode><RetainUntilDate>${formatIsoDate(version.retainUntilDate!)}</RetainUntilDate></Retention>`,
          );
        }
        if (method === "PUT") {
          const { body } = await readDecodedBody();
          const parsed = parseS3Xml(new TextDecoder().decode(body));
          const mode = String(parsed?.Retention?.Mode ?? "");
          const until = Date.parse(String(parsed?.Retention?.RetainUntilDate ?? ""));
          if (!mode || Number.isNaN(until)) return errorResp("MalformedXML", "Invalid Retention XML", 400);
          await db
            .update(schema.objectVersions)
            .set({ retentionMode: mode, retainUntilDate: until })
            .where(eq(schema.objectVersions.versionId, version.versionId));
          return new Response(null, { status: 200, headers: baseHeaders() });
        }
      }

      if (sp.has("legal-hold")) {
        const version = await opts.engine.getObjectVersion(bucket.id, key, sp.get("versionId"));
        if (!version || version.isDeleteMarker) return errorResp("NoSuchKey", "The specified key does not exist.", 404);
        if (method === "GET") {
          return xmlResp(
            `<?xml version="1.0" encoding="UTF-8"?><LegalHold xmlns="${S3_XMLNS}"><Status>${version.legalHoldStatus === "ON" ? "ON" : "OFF"}</Status></LegalHold>`,
          );
        }
        if (method === "PUT") {
          const { body } = await readDecodedBody();
          const parsed = parseS3Xml(new TextDecoder().decode(body));
          const status = String(parsed?.LegalHold?.Status ?? "OFF").toUpperCase();
          await db
            .update(schema.objectVersions)
            .set({ legalHoldStatus: status })
            .where(eq(schema.objectVersions.versionId, version.versionId));
          return new Response(null, { status: 200, headers: baseHeaders() });
        }
      }

      if (method === "GET" && sp.has("attributes")) {
        if (!authorizeBucket(bucket, "read", "s3:GetObjectAttributes", key)) return errorResp("AccessDenied", "Access Denied", 403);
        const version = await opts.engine.getObjectVersion(bucket.id, key, sp.get("versionId"));
        if (!version || version.isDeleteMarker) return errorResp("NoSuchKey", "The specified key does not exist.", 404);
        const requested = new Set(
          (req.headers.get("x-amz-object-attributes") ?? "ETag,ObjectSize,StorageClass")
            .split(",")
            .map((s) => s.trim()),
        );
        const parts = [`<?xml version="1.0" encoding="UTF-8"?>`, `<GetObjectAttributesResponse xmlns="${S3_XMLNS}">`];
        if (requested.has("ETag")) parts.push(`<ETag>${xmlEscape(version.etag)}</ETag>`);
        if (requested.has("ObjectSize")) parts.push(`<ObjectSize>${version.size}</ObjectSize>`);
        if (requested.has("StorageClass")) parts.push(`<StorageClass>${xmlEscape(version.storageClass)}</StorageClass>`);
        parts.push(`</GetObjectAttributesResponse>`);
        const h = baseHeaders();
        h.set("last-modified", formatHttpDate(version.createdAt));
        return xmlResp(parts.join(""), 200, h);
      }

      // 7. PutObject & CopyObject: PUT /{bucket}/{key}
      if (method === "PUT") {
        if (!authorizeBucket(bucket, "write", "s3:PutObject", key)) {
          return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key });
        }

        // CopyObject when x-amz-copy-source header is present!
        const copySource = req.headers.get("x-amz-copy-source");
        if (copySource) {
          const { srcBucket, srcVersion } = await resolveCopySource(db, copySource, authorizeBucket);
          const metaDir = (req.headers.get("x-amz-metadata-directive") ?? "COPY").toUpperCase() === "REPLACE" ? "REPLACE" : "COPY";
          const tagDir = (req.headers.get("x-amz-tagging-directive") ?? "COPY").toUpperCase() === "REPLACE" ? "REPLACE" : "COPY";
          const copied = await opts.engine.copyObject({
            sourceBucket: srcBucket,
            sourceVersion: srcVersion,
            destBucket: bucket,
            destKey: key,
            metadataDirective: metaDir,
            newMetadata: extractUserMetadata(req.headers),
            newContentType: req.headers.get("content-type") ?? undefined,
            newContentDisposition: req.headers.get("content-disposition"),
            newContentEncoding: req.headers.get("content-encoding"),
            newCacheControl: req.headers.get("cache-control"),
            taggingDirective: tagDir,
            newTags: parseTagHeader(req.headers.get("x-amz-tagging")),
          });
          const h = baseHeaders();
          applyBucketCorsHeaders(h, req, bucket.corsJson);
          if (copied.versionId) h.set("x-amz-version-id", copied.versionId);
          return xmlResp(buildCopyObjectResultXml(copied.etag, copied.createdAt), 200, h);
        }

        const { body, trailers, cleanContentEncoding } = await readDecodedBody();
        const cs = detectChecksumFromHeaders(req.headers, trailers);
        const sseC = parseSseCustomerHeaders(req.headers);

        const putRes = await opts.engine.putObject({
          bucket,
          key,
          body,
          contentType: resolveStreamingContentType(key, req.headers.get("content-type")),
          contentEncoding: cleanContentEncoding,
          contentDisposition: req.headers.get("content-disposition"),
          contentLanguage: req.headers.get("content-language"),
          cacheControl: req.headers.get("cache-control"),
          expiresHeader: req.headers.get("expires"),
          metadata: extractUserMetadata(req.headers),
          tags: parseTagHeader(req.headers.get("x-amz-tagging")),
          checksumAlgorithm: cs.algorithm,
          expectedChecksum: cs.expected,
          expectedContentMd5: req.headers.get("content-md5") ?? undefined,
          sseAlgorithm: req.headers.get("x-amz-server-side-encryption"),
          sseCustomerKey: sseC?.key ?? null,
          sseCustomerKeyMd5: sseC ? (sseC.md5 || (await md5Base64(sseC.key))) : null,
          ifNoneMatch: req.headers.get("if-none-match"),
          ifMatch: req.headers.get("if-match"),
          retentionMode: req.headers.get("x-amz-object-lock-mode"),
          retainUntilDate: req.headers.get("x-amz-object-lock-retain-until-date")
            ? Date.parse(req.headers.get("x-amz-object-lock-retain-until-date")!)
            : null,
          legalHoldStatus: req.headers.get("x-amz-object-lock-legal-hold"),
        });

        const h = baseHeaders();
        applyBucketCorsHeaders(h, req, bucket.corsJson);
        h.set("etag", quoteEtag(putRes.etag));
        if (putRes.versionId) h.set("x-amz-version-id", putRes.versionId);
        if (putRes.sseAlgorithm) h.set("x-amz-server-side-encryption", putRes.sseAlgorithm);
        for (const [algo, val] of Object.entries(putRes.checksums)) {
          h.set(`x-amz-checksum-${algo.toLowerCase()}`, val);
        }
        return new Response(null, { status: 200, headers: h });
      }

      // 8. GetObject & HeadObject: GET / HEAD /{bucket}/{key}
      if (method === "GET" || method === "HEAD") {
        if (!authorizeBucket(bucket, "read", "s3:GetObject", key)) {
          return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key });
        }
        const versionIdParam = sp.get("versionId");
        const version = await opts.engine.getObjectVersion(bucket.id, key, versionIdParam);
        if (!version) {
          return errorResp(versionIdParam ? "NoSuchVersion" : "NoSuchKey", "The specified key does not exist.", 404, {
            bucket: bucketName,
            key,
          });
        }
        if (version.isDeleteMarker) {
          const h = baseHeaders();
          h.set("x-amz-delete-marker", "true");
          h.set("x-amz-version-id", version.versionId);
          return new Response(
            method === "HEAD"
              ? null
              : buildErrorXml({ code: "NoSuchKey", message: "The specified key does not exist.", bucketName, key, requestId, hostId }),
            { status: 404, headers: h },
          );
        }

        // Response override query params must be authenticated
        const overrideParams = [
          "response-content-type",
          "response-content-language",
          "response-expires",
          "response-cache-control",
          "response-content-disposition",
          "response-content-encoding",
        ];
        if (!cred && overrideParams.some((p) => sp.has(p))) {
          return errorResp("InvalidRequest", "Request specific response headers cannot be used for anonymous GET requests", 400);
        }

        // Conditional evaluation (If-Match -> If-Unmodified-Since -> If-None-Match -> If-Modified-Since)
        const cond = evaluateReadConditionals(req.headers, version.etag, version.createdAt);
        if (cond.status === 412) {
          return errorResp("PreconditionFailed", "At least one of the pre-conditions you specified did not hold", 412, {
            bucket: bucketName,
            key,
          });
        }
        if (cond.status === 304) {
          const h = baseHeaders();
          applyBucketCorsHeaders(h, req, bucket.corsJson, true);
          h.set("etag", quoteEtag(version.etag));
          h.set("last-modified", formatHttpDate(version.createdAt));
          h.set("accept-ranges", "bytes");
          if (version.cacheControl) h.set("cache-control", version.cacheControl);
          return new Response(null, { status: 304, headers: h });
        }

        // Range parsing + RFC 9110 If-Range validator (critical for Safari/Chrome/VLC/MPV timestamp seeking!)
        const rawRangeHeader = req.headers.get("range");
        const ifRangeMatches = evaluateIfRange(req.headers, version.etag, version.createdAt);
        const rangeRes = ifRangeMatches
          ? parseHttpRangeHeader(rawRangeHeader, version.size)
          : ({ kind: "none" } as const);
        if (rangeRes.kind === "unsatisfiable") {
          return errorResp("InvalidRange", "The requested range is not satisfiable", 416, {
            bucket: bucketName,
            key,
            extra: {
              ActualObjectSize: String(version.size),
              RangeRequested: rawRangeHeader ?? "",
            },
            extraHeaders: { "content-range": `bytes */${version.size}` },
            corsJson: bucket.corsJson,
          });
        }

        const partNumber = partNumberStr ? Number(partNumberStr) : null;
        const sseC = parseSseCustomerHeaders(req.headers);

        const h = baseHeaders();
        applyBucketCorsHeaders(h, req, bucket.corsJson, true);
        h.set("accept-ranges", "bytes");
        h.set("etag", quoteEtag(version.etag));
        h.set("last-modified", formatHttpDate(version.createdAt));
        const resolvedCt = sp.get("response-content-type") ?? resolveStreamingContentType(key, version.contentType);
        h.set("content-type", resolvedCt);
        const cd = sp.get("response-content-disposition") ?? version.contentDisposition;
        if (cd) h.set("content-disposition", cd);
        const ce = sp.get("response-content-encoding") ?? version.contentEncoding;
        if (ce) h.set("content-encoding", ce);
        const cl = sp.get("response-content-language") ?? version.contentLanguage;
        if (cl) h.set("content-language", cl);
        const cc = sp.get("response-cache-control") ?? version.cacheControl;
        if (cc) h.set("cache-control", cc);
        const exp = sp.get("response-expires") ?? version.expiresHeader;
        if (exp) h.set("expires", exp);
        if (bucket.versioningStatus === "enabled") h.set("x-amz-version-id", version.versionId);
        if (version.sseAlgorithm) h.set("x-amz-server-side-encryption", version.sseAlgorithm);
        if (version.partCount) h.set("x-amz-mp-parts-count", String(version.partCount));

        const userMeta = JSON.parse(version.metadataJson || "{}") as Record<string, string>;
        for (const [mk, mv] of Object.entries(userMeta)) {
          h.set(`x-amz-meta-${mk}`, mv);
        }
        const tags = JSON.parse(version.tagsJson || "{}") as Record<string, string>;
        const tagCount = Object.keys(tags).length;
        if (tagCount > 0) h.set("x-amz-tagging-count", String(tagCount));

        // Echo full-object checksums ONLY when client sends x-amz-checksum-mode: ENABLED AND response is NOT a partial byte range!
        if (req.headers.get("x-amz-checksum-mode")?.toUpperCase() === "ENABLED" && rangeRes.kind !== "range" && !partNumber) {
          const checksums = JSON.parse(version.checksumsJson || "{}") as Record<string, string>;
          for (const [algo, val] of Object.entries(checksums)) {
            h.set(`x-amz-checksum-${algo.toLowerCase()}`, val);
          }
          if (version.checksumType) h.set("x-amz-checksum-type", version.checksumType);
        }

        // Compute effective range — including adaptive CF-Free sliding 206 window for open-ended media Range: bytes=N-
        let effectiveRange: { start: number; endInclusive: number } | null = null;
        if (rangeRes.kind === "range") {
          let endInclusive = rangeRes.endInclusive;
          const isOpenEnded = Boolean(rawRangeHeader && /bytes=\d+-\s*$/i.test(rawRangeHeader.trim()));
          if (isOpenEnded && isStreamableMediaKey(key, resolvedCt)) {
            let windowCap = opts.openRangeWindowBytes;
            if (
              windowCap === undefined &&
              (opts.deploymentProfile === "cloudflare-free" || opts.deploymentProfile === "cloudflare-free-r2")
            ) {
              const activeNodes = await db
                .select({ id: schema.processorNodes.id })
                .from(schema.processorNodes)
                .where(eq(schema.processorNodes.enabled, true))
                .limit(1);
              if (activeNodes.length === 0) {
                windowCap = S3_CF_FREE_MEDIA_RANGE_WINDOW_BYTES;
              }
            }
            if (windowCap && endInclusive - rangeRes.start + 1 > windowCap) {
              endInclusive = Math.min(version.size - 1, rangeRes.start + windowCap - 1);
            }
          }
          effectiveRange = { start: rangeRes.start, endInclusive };
        }

        if (method === "HEAD") {
          if (effectiveRange) {
            const len = effectiveRange.endInclusive - effectiveRange.start + 1;
            h.set("content-length", String(len));
            h.set("content-range", `bytes ${effectiveRange.start}-${effectiveRange.endInclusive}/${version.size}`);
            return new Response(null, { status: 206, headers: h });
          }
          if (partNumber) {
            const partRange = await opts.engine.resolvePartByteRange(version, partNumber);
            const len = partRange.endInclusive - partRange.start + 1;
            h.set("content-length", String(len));
            h.set("content-range", `bytes ${partRange.start}-${partRange.endInclusive}/${version.size}`);
            return new Response(null, { status: 206, headers: h });
          }
          h.set("content-length", String(version.size));
          return new Response(null, { status: 200, headers: h });
        }

        const read = await opts.engine.readObjectStream({
          bucket,
          version,
          range: effectiveRange,
          partNumber,
          sseCustomerKey: sseC?.key ?? null,
          sseCustomerKeyMd5: sseC ? (sseC.md5 || (await md5Base64(sseC.key))) : null,
        });

        h.set("content-length", String(read.contentLength));
        if (read.contentRange) {
          h.set("content-range", `bytes ${read.contentRange.start}-${read.contentRange.end}/${read.contentRange.total}`);
          return new Response(read.stream, { status: 206, headers: h });
        }
        return new Response(read.stream, { status: 200, headers: h });
      }

      // 9. DeleteObject: DELETE /{bucket}/{key}
      if (method === "DELETE") {
        if (!authorizeBucket(bucket, "delete", "s3:DeleteObject", key)) {
          return errorResp("AccessDenied", "Access Denied", 403, { bucket: bucketName, key });
        }
        const res = await opts.engine.deleteObject({
          bucket,
          key,
          versionId: sp.get("versionId"),
          bypassGovernanceRetention: req.headers.get("x-amz-bypass-governance-retention")?.toLowerCase() === "true",
        });
        const h = baseHeaders();
        applyBucketCorsHeaders(h, req, bucket.corsJson);
        if (res.deleteMarker) h.set("x-amz-delete-marker", "true");
        if (res.versionId) h.set("x-amz-version-id", res.versionId);
        opts.onAudit?.({
          action: "s3:object_deleted",
          target: `${bucketName}/${key}`,
          actorUserId: cred?.userId,
          status: "ok",
        });
        return new Response(null, { status: 204, headers: h });
      }

      return errorResp("MethodNotAllowed", "The specified method is not allowed against this resource.", 405, {
        bucket: bucketName,
        key,
      });
    } catch (err) {
      if (err instanceof S3DomainError) {
        return errorResp(err.code, err.message, err.status, {
          bucket: bucketName ?? undefined,
          key: key ?? undefined,
          extra: err.extra,
          retryAfter: err.retryAfter,
        });
      }
      if (err instanceof TelegramFloodWaitError) {
        return errorResp("SlowDown", err.message, 503, {
          bucket: bucketName ?? undefined,
          key: key ?? undefined,
          retryAfter: err.retryAfterSeconds,
        });
      }
      console.error("[PlaneFS S3 Error]", err);
      return errorResp("InternalError", err instanceof Error ? err.message : "Internal Server Error", 500, {
        bucket: bucketName ?? undefined,
        key: key ?? undefined,
      });
    }
  };
}

async function resolveCopySource(
  db: any,
  rawHeader: string,
  authorizeBucket: (bucket: any, action: S3ActionKind, s3Action: string, key: string) => boolean,
) {
  const cleaned = rawHeader.replace(/^\/+/, "");
  const [pathPart, queryPart] = cleaned.split("?");
  const slash = pathPart!.indexOf("/");
  if (slash < 0) {
    throw new S3DomainError("InvalidArgument", "Invalid x-amz-copy-source header", 400);
  }
  const srcBucketName = decodeURIComponent(pathPart!.slice(0, slash));
  const srcKey = decodePathPreservingSlashes(pathPart!.slice(slash + 1));
  const srcVersionId = queryPart ? new URLSearchParams(queryPart).get("versionId") : null;

  const [srcBucket] = await db.select().from(schema.buckets).where(eq(schema.buckets.name, srcBucketName)).limit(1);
  if (!srcBucket) throw new S3DomainError("NoSuchBucket", "Copy source bucket does not exist", 404);
  if (!authorizeBucket(srcBucket, "read", "s3:GetObject", srcKey)) {
    throw new S3DomainError("AccessDenied", "Access denied to copy source", 403);
  }

  const [srcVersion] = srcVersionId
    ? await db
        .select()
        .from(schema.objectVersions)
        .where(
          and(
            eq(schema.objectVersions.bucketId, srcBucket.id),
            eq(schema.objectVersions.key, srcKey),
            eq(schema.objectVersions.versionId, srcVersionId),
          ),
        )
        .limit(1)
    : await db
        .select()
        .from(schema.objectVersions)
        .where(
          and(
            eq(schema.objectVersions.bucketId, srcBucket.id),
            eq(schema.objectVersions.key, srcKey),
            eq(schema.objectVersions.isLatest, true),
          ),
        )
        .limit(1);

  if (!srcVersion || srcVersion.isDeleteMarker) {
    throw new S3DomainError("NoSuchKey", "Copy source key does not exist", 404);
  }
  return { srcBucket, srcVersion };
}
