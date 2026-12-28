// RFC 9110 & AWS S3 exact HTTP Range parsing + Conditional header evaluation

export type RangeParseResult =
  | { kind: "none" }
  | { kind: "invalid_syntax" }
  | { kind: "unsatisfiable" }
  | { kind: "range"; start: number; endInclusive: number };

export function parseHttpRangeHeader(header: string | null, totalSize: number): RangeParseResult {
  if (!header) return { kind: "none" };
  const trimmed = header.trim();
  if (!trimmed.toLowerCase().startsWith("bytes=")) return { kind: "invalid_syntax" };
  const spec = trimmed.slice(6).trim();
  // S3 ignores multi-range requests and returns full 200 OK
  if (spec.includes(",")) return { kind: "invalid_syntax" };

  // Any Range header on a 0-byte object MUST return 416 InvalidRange
  if (totalSize === 0) return { kind: "unsatisfiable" };

  const dashIdx = spec.indexOf("-");
  if (dashIdx < 0) return { kind: "invalid_syntax" };
  const startStr = spec.slice(0, dashIdx).trim();
  const endStr = spec.slice(dashIdx + 1).trim();

  if (startStr === "" && endStr === "") return { kind: "invalid_syntax" };

  // Suffix range: bytes=-N
  if (startStr === "") {
    if (!/^\d+$/.test(endStr)) return { kind: "invalid_syntax" };
    const suffix = Number(endStr);
    if (suffix === 0) return { kind: "unsatisfiable" };
    const start = Math.max(0, totalSize - suffix);
    return { kind: "range", start, endInclusive: totalSize - 1 };
  }

  if (!/^\d+$/.test(startStr)) return { kind: "invalid_syntax" };
  const start = Number(startStr);
  if (start >= totalSize) return { kind: "unsatisfiable" };

  // Open-ended range: bytes=start-
  if (endStr === "") {
    return { kind: "range", start, endInclusive: totalSize - 1 };
  }

  if (!/^\d+$/.test(endStr)) return { kind: "invalid_syntax" };
  const rawEnd = Number(endStr);
  if (rawEnd < start) return { kind: "invalid_syntax" };
  // Clamp end to size - 1 (valid per S3 spec!)
  const endInclusive = Math.min(rawEnd, totalSize - 1);
  return { kind: "range", start, endInclusive };
}

function stripEtagQuotes(tag: string): string {
  return tag.trim().replace(/^W\//, "").replace(/^"|"$/g, "");
}

function etagListMatches(headerVal: string, targetEtag: string): boolean {
  const cleanTarget = stripEtagQuotes(targetEtag);
  for (const part of headerVal.split(",")) {
    const clean = stripEtagQuotes(part);
    if (clean === "*" || clean === cleanTarget) return true;
  }
  return false;
}

// Strict RFC 9110 conditional header precedence with 1-second timestamp truncation
export function evaluateReadConditionals(
  headers: Headers,
  etag: string,
  lastModifiedMs: number,
): { status: 200 | 304 | 412 } {
  const lastModSec = Math.floor(lastModifiedMs / 1000);
  const ifMatch = headers.get("if-match");
  const ifUnmod = headers.get("if-unmodified-since");
  const ifNoneMatch = headers.get("if-none-match");
  const ifMod = headers.get("if-modified-since");

  // Step 1: If-Match (if present, skips Step 2)
  if (ifMatch) {
    if (!etagListMatches(ifMatch, etag)) return { status: 412 };
  } else if (ifUnmod) {
    // Step 2: If-Unmodified-Since
    const ts = Date.parse(ifUnmod);
    if (!Number.isNaN(ts) && lastModSec > Math.floor(ts / 1000)) {
      return { status: 412 };
    }
  }

  // Step 3: If-None-Match (if present, skips Step 4)
  if (ifNoneMatch) {
    if (etagListMatches(ifNoneMatch, etag)) return { status: 304 };
  } else if (ifMod) {
    // Step 4: If-Modified-Since
    const ts = Date.parse(ifMod);
    if (!Number.isNaN(ts) && lastModSec <= Math.floor(ts / 1000)) {
      return { status: 304 };
    }
  }

  return { status: 200 };
}

/**
 * RFC 9110 §13.1.5 `If-Range` evaluator (critical for video/audio seeking in Safari, Chrome, VLC, MPV).
 * Returns `true` if the server should honor the `Range` header (`206 Partial Content`),
 * or `false` if the validator no longer matches (server must fall back to full `200 OK`).
 */
export function evaluateIfRange(headers: Headers, etag: string, lastModifiedMs: number): boolean {
  const ifRange = headers.get("if-range");
  if (!ifRange) return true;
  const trimmed = ifRange.trim();
  if (!trimmed) return true;

  // Entity-tag validator: RFC 9110 requires STRONG comparison (weak W/ tags NEVER match If-Range)
  if (trimmed.startsWith('"') || trimmed.startsWith("W/")) {
    if (trimmed.startsWith("W/")) return false;
    return stripEtagQuotes(trimmed) === stripEtagQuotes(etag);
  }

  // HTTP-date validator (exact 1-second match)
  const ts = Date.parse(trimmed);
  if (Number.isNaN(ts)) return false;
  return Math.floor(ts / 1000) === Math.floor(lastModifiedMs / 1000);
}

// JSON Bucket Policy IAM evaluator (Tier 3 S3 — supports public-read prefixes & Deny/Allow precedence)
export interface BucketPolicyDocument {
  Version?: string;
  Statement: Array<{
    Sid?: string;
    Effect: "Allow" | "Deny";
    Principal?: "*" | { AWS?: string | string[] };
    Action: string | string[];
    Resource: string | string[];
  }>;
}

function wildcardMatch(pattern: string, value: string): boolean {
  const esc = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${esc}$`).test(value);
}

export function evaluateBucketPolicy(params: {
  policyJson: string | null | undefined;
  principal: string; // "*" for anonymous, or accessKeyId / userId
  action: string; // e.g. "s3:GetObject"
  bucketName: string;
  key?: string;
}): "allow" | "deny" | "none" {
  if (!params.policyJson) return "none";
  let doc: BucketPolicyDocument;
  try {
    doc = JSON.parse(params.policyJson);
  } catch {
    return "none";
  }
  if (!Array.isArray(doc.Statement)) return "none";

  const resourceArn = params.key
    ? `arn:aws:s3:::${params.bucketName}/${params.key}`
    : `arn:aws:s3:::${params.bucketName}`;

  let matchedAllow = false;

  for (const stmt of doc.Statement) {
    // Principal match
    let principalOk = false;
    if (stmt.Principal === "*") {
      principalOk = true;
    } else if (stmt.Principal && typeof stmt.Principal === "object" && stmt.Principal.AWS) {
      const awsList = Array.isArray(stmt.Principal.AWS) ? stmt.Principal.AWS : [stmt.Principal.AWS];
      principalOk = awsList.some((p) => p === "*" || p === params.principal);
    }
    if (!principalOk) continue;

    // Action match
    const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
    const actionOk = actions.some((a) => wildcardMatch(a.toLowerCase(), params.action.toLowerCase()));
    if (!actionOk) continue;

    // Resource match
    const resources = Array.isArray(stmt.Resource) ? stmt.Resource : [stmt.Resource];
    const resourceOk = resources.some((r) => wildcardMatch(r, resourceArn));
    if (!resourceOk) continue;

    if (stmt.Effect === "Deny") return "deny";
    if (stmt.Effect === "Allow") matchedAllow = true;
  }

  return matchedAllow ? "allow" : "none";
}
