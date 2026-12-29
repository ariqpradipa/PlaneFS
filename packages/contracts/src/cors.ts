// Bucket CORS rules: validation, normalization and AWS S3-compatible matching.
// Shared by the S3 gateway (packages/core), the Management API and the web console,
// so the console shows exactly the errors the server would return.
//
// Origin wildcards are deliberately narrower than AWS's "one * anywhere":
//   "*"                       any origin
//   "https://*.example.com"   any subdomain (one or more labels) of example.com, not example.com itself
//   "http://localhost:*"      any port (or no port) on that scheme + host
// Patterns like "https://*example.com" (would match evilexample.com) or "https://*" are rejected.

export const CORS_METHODS = ["GET", "PUT", "POST", "DELETE", "HEAD"] as const;
export type CorsMethod = (typeof CORS_METHODS)[number];

export interface BucketCorsRule {
  ID?: string;
  AllowedOrigins: string[];
  AllowedMethods: CorsMethod[];
  AllowedHeaders?: string[];
  ExposeHeaders?: string[];
  MaxAgeSeconds?: number;
}

export const MAX_CORS_RULES = 100;
export const MAX_CORS_VALUES_PER_FIELD = 100;
export const MAX_CORS_MAX_AGE_SECONDS = 2_147_483_647;

export class CorsConfigError extends Error {
  readonly path: string;
  constructor(path: string, message: string) {
    super(path ? `${path}: ${message}` : message);
    this.name = "CorsConfigError";
    this.path = path;
  }
}

const SCHEME_RE = /^[a-z][a-z0-9+.-]*$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HEADER_TOKEN_RE = /^[!#$%&'+.^_`|~0-9A-Za-z-]+$/;
const RULE_KEYS = new Set(["ID", "AllowedOrigins", "AllowedMethods", "AllowedHeaders", "ExposeHeaders", "MaxAgeSeconds"]);

interface ParsedOrigin {
  scheme: string;
  host: string; // lowercased; for wildcard patterns this is the suffix after "*."
  wildcardHost: boolean;
  port: string | null; // "*" for wildcard port
}

function isHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  if (host.startsWith("[") && host.endsWith("]")) return /^\[[0-9a-f:.]+\]$/.test(host);
  return host.split(".").every((label) => LABEL_RE.test(label));
}

function parseOrigin(value: string, allowWildcards: boolean): ParsedOrigin | string {
  const sep = value.indexOf("://");
  if (sep <= 0) return 'must look like "https://app.example.com" (scheme://host[:port])';
  const scheme = value.slice(0, sep).toLowerCase();
  if (!SCHEME_RE.test(scheme)) return `has an invalid scheme "${value.slice(0, sep)}"`;
  const rest = value.slice(sep + 3);
  if (/[/?#\s@]/.test(rest)) {
    return 'must not contain a path, query, credentials or trailing "/" (use "https://app.example.com", not "https://app.example.com/")';
  }
  let hostPart = rest;
  let port: string | null = null;
  const portMatch = /^(.*):([0-9]{1,5}|\*)$/.exec(rest);
  if (portMatch && !(rest.startsWith("[") && !rest.includes("]:"))) {
    hostPart = portMatch[1]!;
    port = portMatch[2]!;
    if (port === "*" && !allowWildcards) return "has an invalid port";
    if (port !== "*" && (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535)) {
      return `has an invalid port "${port}"`;
    }
  }
  hostPart = hostPart.toLowerCase();
  let wildcardHost = false;
  if (hostPart.startsWith("*.")) {
    if (!allowWildcards) return "has an invalid host";
    wildcardHost = true;
    hostPart = hostPart.slice(2);
    if (!hostPart.includes(".") && hostPart !== "localhost") {
      return `wildcard "*.${hostPart}" is too broad: put it before a registrable domain like "*.example.com"`;
    }
  }
  if (hostPart.includes("*")) {
    return 'can only use "*" as the whole first label ("https://*.example.com") or as the port ("http://localhost:*")';
  }
  if (!isHostname(hostPart)) return `has an invalid host "${hostPart}"`;
  return { scheme, host: hostPart, wildcardHost, port };
}

/** Returns the normalized origin pattern, or throws CorsConfigError. */
export function normalizeCorsOrigin(raw: string, path = "AllowedOrigins"): string {
  const value = raw.trim();
  if (!value) throw new CorsConfigError(path, "cannot be empty");
  if (value === "*") return "*";
  if (value.toLowerCase() === "null") {
    throw new CorsConfigError(path, 'the "null" origin is not allowed (it is shared by sandboxed iframes and local files)');
  }
  if (value.length > 512) throw new CorsConfigError(path, "is too long (max 512 characters)");
  const parsed = parseOrigin(value, true);
  if (typeof parsed === "string") throw new CorsConfigError(path, `"${value}" ${parsed}`);
  const host = parsed.wildcardHost ? `*.${parsed.host}` : parsed.host;
  return `${parsed.scheme}://${host}${parsed.port ? `:${parsed.port}` : ""}`;
}

/** Validation message for one origin pattern (for live form feedback), or null when valid. */
export function corsOriginError(raw: string): string | null {
  try {
    normalizeCorsOrigin(raw, "");
    return null;
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

/** Validation message for a concrete browser Origin header (no wildcards), or null when valid. */
export function corsRequestOriginError(raw: string): string | null {
  const value = raw.trim();
  if (!value) return "cannot be empty";
  if (value === "*") {
    return 'enter a concrete browser origin like "https://app.example.com" (browsers never send Origin: *)';
  }
  if (value.toLowerCase() === "null") {
    return 'the "null" origin is not allowed';
  }
  if (value.length > 512) return "is too long (max 512 characters)";
  const parsed = parseOrigin(value, false);
  if (typeof parsed === "string") {
    if (value.includes("*")) {
      return 'enter a concrete browser origin like "https://app.example.com" (wildcards belong in the rule, not the test request)';
    }
    return `"${value}" ${parsed}`;
  }
  return null;
}

function normalizeHeader(raw: string, path: string, allowWildcard: boolean): string {
  const value = raw.trim();
  if (!value) throw new CorsConfigError(path, "cannot be empty");
  if (value.length > 256) throw new CorsConfigError(path, "is too long (max 256 characters)");
  const stars = value.split("*").length - 1;
  if (stars > 0 && !allowWildcard) throw new CorsConfigError(path, `"${value}" cannot contain "*"`);
  if (stars > 1) throw new CorsConfigError(path, `"${value}" can contain at most one "*"`);
  if (value !== "*" && !HEADER_TOKEN_RE.test(value.replace("*", "x"))) {
    throw new CorsConfigError(path, `"${value}" is not a valid header name`);
  }
  return value;
}

function stringList(value: unknown, path: string, required: boolean): string[] | undefined {
  if (value == null) {
    if (required) throw new CorsConfigError(path, "is required");
    return undefined;
  }
  const list = typeof value === "string" ? [value] : value;
  if (!Array.isArray(list)) throw new CorsConfigError(path, "must be a list of strings");
  if (list.length > MAX_CORS_VALUES_PER_FIELD) {
    throw new CorsConfigError(path, `can have at most ${MAX_CORS_VALUES_PER_FIELD} values`);
  }
  const out = list.map((item, i) => {
    if (typeof item !== "string") throw new CorsConfigError(`${path}[${i}]`, "must be a string");
    return item;
  });
  if (required && out.length === 0) throw new CorsConfigError(path, "needs at least one value");
  return out;
}

function dedupe(values: string[], caseInsensitive = false): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of values) {
    const k = caseInsensitive ? v.toLowerCase() : v;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(v);
  }
  return out;
}

function normalizeRule(rule: unknown, index: number): BucketCorsRule {
  const base = `CORSRules[${index}]`;
  if (typeof rule !== "object" || rule === null || Array.isArray(rule)) {
    throw new CorsConfigError(base, "must be an object");
  }
  const r = rule as Record<string, unknown>;
  for (const key of Object.keys(r)) {
    if (!RULE_KEYS.has(key)) throw new CorsConfigError(base, `has unsupported field "${key}"`);
  }

  const origins = stringList(r.AllowedOrigins, `${base}.AllowedOrigins`, true)!.map((o, i) =>
    normalizeCorsOrigin(o, `${base}.AllowedOrigins[${i}]`),
  );
  const methods = stringList(r.AllowedMethods, `${base}.AllowedMethods`, true)!.map((m, i) => {
    const upper = m.trim().toUpperCase();
    if (!(CORS_METHODS as readonly string[]).includes(upper)) {
      throw new CorsConfigError(
        `${base}.AllowedMethods[${i}]`,
        `"${m}" is not allowed (use ${CORS_METHODS.join(", ")})`,
      );
    }
    return upper as CorsMethod;
  });
  const allowedHeaders = stringList(r.AllowedHeaders, `${base}.AllowedHeaders`, false)?.map((h, i) =>
    normalizeHeader(h, `${base}.AllowedHeaders[${i}]`, true),
  );
  const exposeHeaders = stringList(r.ExposeHeaders, `${base}.ExposeHeaders`, false)?.map((h, i) =>
    normalizeHeader(h, `${base}.ExposeHeaders[${i}]`, false),
  );

  let id: string | undefined;
  if (r.ID != null) {
    if (typeof r.ID !== "string") throw new CorsConfigError(`${base}.ID`, "must be a string");
    id = r.ID.trim() || undefined;
    if (id && id.length > 255) throw new CorsConfigError(`${base}.ID`, "can be at most 255 characters");
  }

  let maxAge: number | undefined;
  if (r.MaxAgeSeconds != null && r.MaxAgeSeconds !== "") {
    const n = typeof r.MaxAgeSeconds === "string" ? Number(r.MaxAgeSeconds.trim()) : r.MaxAgeSeconds;
    if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > MAX_CORS_MAX_AGE_SECONDS) {
      throw new CorsConfigError(`${base}.MaxAgeSeconds`, "must be a whole number of seconds, 0 or more");
    }
    maxAge = n;
  }

  return {
    ...(id ? { ID: id } : {}),
    AllowedOrigins: dedupe(origins),
    AllowedMethods: dedupe(methods) as CorsMethod[],
    ...(allowedHeaders?.length ? { AllowedHeaders: dedupe(allowedHeaders, true) } : {}),
    ...(exposeHeaders?.length ? { ExposeHeaders: dedupe(exposeHeaders, true) } : {}),
    ...(maxAge !== undefined ? { MaxAgeSeconds: maxAge } : {}),
  };
}

/**
 * Validates and normalizes a CORS configuration.
 * Accepts an array of rules or an object with a "CORSRules" array. Throws CorsConfigError.
 */
export function normalizeCorsRules(input: unknown): BucketCorsRule[] {
  const raw = Array.isArray(input)
    ? input
    : typeof input === "object" && input !== null
      ? (input as Record<string, unknown>).CORSRules ?? (input as Record<string, unknown>).rules
      : undefined;
  if (!Array.isArray(raw)) {
    throw new CorsConfigError("", 'CORS configuration must be a list of rules or an object with a "CORSRules" list');
  }
  if (raw.length === 0) throw new CorsConfigError("CORSRules", "needs at least one rule");
  if (raw.length > MAX_CORS_RULES) throw new CorsConfigError("CORSRules", `can have at most ${MAX_CORS_RULES} rules`);
  const rules = raw.map((rule, i) => normalizeRule(rule, i));
  const ids = rules.map((r) => r.ID).filter((v): v is string => Boolean(v));
  const dup = ids.find((id, i) => ids.indexOf(id) !== i);
  if (dup) throw new CorsConfigError("CORSRules", `rule ID "${dup}" is used more than once`);
  return rules;
}

/** Reads rules stored in buckets.cors_json. Tolerates legacy rows; returns null when absent or unreadable. */
export function parseStoredCorsRules(json: string | null | undefined): BucketCorsRule[] | null {
  if (!json) return null;
  try {
    const parsed = JSON.parse(json) as unknown;
    const list = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === "object" && Array.isArray((parsed as any).CORSRules)
        ? (parsed as any).CORSRules
        : null;
    if (!list) return null;
    return list
      .filter((r: unknown): r is Record<string, unknown> => typeof r === "object" && r !== null)
      .map((r: Record<string, any>) => {
        const allowedHeaders = Array.isArray(r.AllowedHeaders)
          ? r.AllowedHeaders.filter((h: unknown): h is string => typeof h === "string")
          : [];
        const exposeHeaders = Array.isArray(r.ExposeHeaders)
          ? r.ExposeHeaders.filter((h: unknown): h is string => typeof h === "string")
          : [];
        return {
          ...(typeof r.ID === "string" && r.ID ? { ID: r.ID } : {}),
          AllowedOrigins: Array.isArray(r.AllowedOrigins)
            ? r.AllowedOrigins.filter((o: unknown): o is string => typeof o === "string")
            : [],
          AllowedMethods: Array.isArray(r.AllowedMethods)
            ? r.AllowedMethods.filter((m: unknown): m is string => typeof m === "string").map(
                (m: string) => m.toUpperCase() as CorsMethod,
              )
            : [],
          ...(allowedHeaders.length ? { AllowedHeaders: allowedHeaders } : {}),
          ...(exposeHeaders.length ? { ExposeHeaders: exposeHeaders } : {}),
          ...(typeof r.MaxAgeSeconds === "number" && Number.isFinite(r.MaxAgeSeconds)
            ? { MaxAgeSeconds: r.MaxAgeSeconds }
            : {}),
        };
      });
  } catch {
    return null;
  }
}

/** True when the browser-sent Origin matches one AllowedOrigin pattern. */
export function corsOriginMatches(pattern: string, origin: string): boolean {
  if (!origin) return false;
  if (pattern === "*") return true;
  const o = parseOrigin(origin.trim(), false);
  if (typeof o === "string") return false;
  const p = parseOrigin(pattern, true);
  if (typeof p === "string") return false;
  if (p.scheme !== o.scheme) return false;
  if (p.port !== "*" && p.port !== o.port) return false;
  if (!p.wildcardHost) return p.host === o.host;
  // "*.example.com": one or more whole labels in front of the suffix, never the bare domain.
  if (!o.host.endsWith(`.${p.host}`)) return false;
  const prefix = o.host.slice(0, -(p.host.length + 1));
  return prefix.length > 0 && prefix.split(".").every((label) => LABEL_RE.test(label));
}

/** Case-insensitive header match; the pattern may contain one "*". */
export function corsHeaderMatches(pattern: string, header: string): boolean {
  const p = pattern.toLowerCase();
  const h = header.trim().toLowerCase();
  if (!h || !HEADER_TOKEN_RE.test(h)) return false;
  if (p === "*") return true;
  const star = p.indexOf("*");
  if (star < 0) return p === h;
  const head = p.slice(0, star);
  const tail = p.slice(star + 1);
  return h.length >= head.length + tail.length && h.startsWith(head) && h.endsWith(tail);
}

export function parseRequestedHeaders(value: string | null | undefined): string[] {
  if (!value) return [];
  return value
    .split(",")
    .map((h) => h.trim())
    .filter(Boolean);
}

export interface CorsRequest {
  origin: string;
  method: string;
  requestHeaders?: string[];
}

/** First rule that allows this origin, method and every requested header (AWS S3 evaluation order). */
export function findMatchingCorsRule(rules: BucketCorsRule[], request: CorsRequest): BucketCorsRule | null {
  const method = request.method.toUpperCase();
  const headers = request.requestHeaders ?? [];
  for (const rule of rules) {
    if (!rule.AllowedOrigins.some((p) => corsOriginMatches(p, request.origin))) continue;
    if (!rule.AllowedMethods.some((m) => m.toUpperCase() === method)) continue;
    const allowed = rule.AllowedHeaders ?? [];
    if (!headers.every((h) => allowed.some((p) => corsHeaderMatches(p, h)))) continue;
    return rule;
  }
  return null;
}

/** Ready-made rules the console offers. Origins left as placeholders are filled by the user. */
export const CORS_RULE_PRESETS: Array<{ id: string; label: string; description: string; rule: BucketCorsRule }> = [
  {
    id: "browser-uploads",
    label: "Web app uploads",
    description: "Let one web app read, upload and delete objects (for example Ente Photos web or a self-hosted app).",
    rule: {
      AllowedOrigins: ["https://app.example.com"],
      AllowedMethods: ["GET", "HEAD", "PUT", "POST", "DELETE"],
      AllowedHeaders: ["*"],
      ExposeHeaders: ["ETag", "x-amz-version-id"],
      MaxAgeSeconds: 3600,
    },
  },
  {
    id: "public-read",
    label: "Public read",
    description: "Any website may read objects (GET and HEAD only). Uploads still need signed requests.",
    rule: {
      AllowedOrigins: ["*"],
      AllowedMethods: ["GET", "HEAD"],
      AllowedHeaders: ["*"],
      MaxAgeSeconds: 3600,
    },
  },
  {
    id: "local-dev",
    label: "Local development",
    description: "Allow any port on localhost for development servers.",
    rule: {
      AllowedOrigins: ["http://localhost:*", "http://127.0.0.1:*"],
      AllowedMethods: ["GET", "HEAD", "PUT", "POST", "DELETE"],
      AllowedHeaders: ["*"],
      ExposeHeaders: ["ETag"],
    },
  },
];
