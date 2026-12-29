#!/usr/bin/env bun
import { spawn } from "node:child_process";
import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MIN_ISCSI_LUN_SIZE_BYTES,
  type CreateGatewayCredentialInput,
  type CreateIscsiLunInput,
  type CreateNfsExportInput,
  type DeploymentProfile,
  type GatewayCredentialDTO,
  type GatewayCredentialKind,
  type GatewayProtocolAvailabilityDTO,
  type GatewaySummaryDTO,
  type IscsiLunDTO,
  type IscsiSnapshotDTO,
  type NfsExportDTO,
  type NfsSquashMode,
  type OverviewMetricsDTO,
  type StorageMigrationItemDTO,
  type StorageMigrationJobDTO,
  type StorageMigrationPlanDTO,
  type SystemStatusDTO,
} from "@planefs/contracts";

const CLI_VERSION = "0.5.0";
const DEFAULT_CLIENT_ID = "planefs-cli";
const MOUNT_BUILD_HINT = "cargo build --release --manifest-path apps/engine-rs/Cargo.toml --bin planefs-mount";
const CLI_REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");

interface StoredCredentials {
  baseUrl: string;
  accessToken: string;
  tokenType: string;
  expiresAt?: string;
  savedAt: string;
}

interface ParsedArgs {
  command: string | null;
  positionals: string[];
  flags: Record<string, string | boolean>;
  multiFlags: Record<string, string[]>;
}

const BOOLEAN_FLAGS = new Set([
  "help",
  "version",
  "json",
  "read-only",
  "dry-run",
  "include-revoked",
  "require-tls",
  "no-tls",
  "portmap-compat",
  "disabled",
  "wal-required",
  "no-wal",
  "list",
  "prune-excess",
  "include-versions",
  "no-verify",
  "switch-bucket-pool",
  "immediate-gc",
  "watch",
]);

const useColor = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const ansi = {
  reset: useColor ? "\x1b[0m" : "",
  bold: useColor ? "\x1b[1m" : "",
  dim: useColor ? "\x1b[2m" : "",
  cyan: useColor ? "\x1b[36m" : "",
  green: useColor ? "\x1b[32m" : "",
  yellow: useColor ? "\x1b[33m" : "",
  red: useColor ? "\x1b[31m" : "",
  blue: useColor ? "\x1b[34m" : "",
  magenta: useColor ? "\x1b[35m" : "",
};

const ANSI_ESCAPE_RE = /\x1b\[[0-9;]*m/g;

function stripAnsi(value: string): string {
  return value.replace(ANSI_ESCAPE_RE, "");
}

function visibleLength(value: string): number {
  return stripAnsi(value).length;
}

function padVisible(value: string, width: number): string {
  const pad = Math.max(0, width - visibleLength(value));
  return `${value}${" ".repeat(pad)}`;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  const multiFlags: Record<string, string[]> = {};

  const recordValue = (key: string, val: string) => {
    flags[key] = val;
    if (!multiFlags[key]) {
      multiFlags[key] = [];
    }
    multiFlags[key]!.push(val);
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith("--")) {
      const body = arg.slice(2);
      const eqIdx = body.indexOf("=");
      if (eqIdx !== -1) {
        const key = body.slice(0, eqIdx);
        const val = body.slice(eqIdx + 1);
        recordValue(key, val);
      } else if (BOOLEAN_FLAGS.has(body)) {
        const next = argv[i + 1];
        if (
          body !== "help" &&
          body !== "version" &&
          body !== "json" &&
          (next === "true" || next === "false")
        ) {
          flags[body] = next;
          i++;
        } else {
          flags[body] = true;
        }
      } else {
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("-")) {
          recordValue(body, next);
          i++;
        } else {
          flags[body] = true;
        }
      }
    } else if (arg.startsWith("-") && arg.length === 2) {
      const short = arg.slice(1);
      const map: Record<string, string> = {
        h: "help",
        v: "version",
        u: "url",
        t: "token",
        o: "out",
        i: "in",
        j: "json",
      };
      const key = map[short] ?? short;
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
      } else {
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("-")) {
          recordValue(key, next);
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }

  const command = positionals.shift() ?? null;
  return { command, positionals, flags, multiFlags };
}

function getStringFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const val = flags[key];
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : undefined;
}

function getFirstStringFlag(flags: Record<string, string | boolean>, keys: string[]): string | undefined {
  for (const key of keys) {
    const val = getStringFlag(flags, key);
    if (val !== undefined) return val;
  }
  return undefined;
}

function getBoolFlag(flags: Record<string, string | boolean>, key: string): boolean {
  return flags[key] === true || flags[key] === "true";
}

function getListFlag(multiFlags: Record<string, string[]>, keys: string[]): string[] {
  const out: string[] = [];
  for (const key of keys) {
    const entries = multiFlags[key];
    if (!entries) continue;
    for (const entry of entries) {
      for (const part of entry.split(",")) {
        const trimmed = part.trim();
        if (trimmed.length > 0 && !out.includes(trimmed)) {
          out.push(trimmed);
        }
      }
    }
  }
  return out;
}

function expandTilde(filePath: string): string {
  if (filePath === "~") return homedir();
  if (filePath.startsWith("~/") || filePath.startsWith("~\\")) {
    return join(homedir(), filePath.slice(2));
  }
  return filePath;
}

function shellQuote(arg: string): string {
  if (/^[a-zA-Z0-9._/:=@+-]+$/.test(arg)) return arg;
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

function parseByteSize(raw: string, flagName: string): number {
  const trimmed = raw.trim();
  const match = /^(\d+(?:\.\d+)?)\s*(b|k|kb|kib|m|mb|mib|g|gb|gib|t|tb|tib|p|pb|pib)?$/i.exec(trimmed);
  if (!match) {
    throw new Error(
      `Invalid ${flagName} "${raw}". Use bytes or a unit suffix such as 64MiB, 10GiB, 1TiB (e.g. --size 10GiB).`,
    );
  }
  const amount = Number(match[1]);
  const unit = (match[2] ?? "b").toLowerCase();
  const multipliers: Record<string, number> = {
    b: 1,
    k: 1024,
    kb: 1024,
    kib: 1024,
    m: 1024 ** 2,
    mb: 1024 ** 2,
    mib: 1024 ** 2,
    g: 1024 ** 3,
    gb: 1024 ** 3,
    gib: 1024 ** 3,
    t: 1024 ** 4,
    tb: 1024 ** 4,
    tib: 1024 ** 4,
    p: 1024 ** 5,
    pb: 1024 ** 5,
    pib: 1024 ** 5,
  };
  const bytes = Math.round(amount * (multipliers[unit] ?? 1));
  if (!Number.isSafeInteger(bytes) || bytes <= 0) {
    throw new Error(`Invalid ${flagName} "${raw}": must be a positive byte size.`);
  }
  return bytes;
}

function parseExpiresTimestamp(flags: Record<string, string | boolean>): number | undefined {
  const expiresAtRaw = getStringFlag(flags, "expires-at");
  const expiresInRaw = getStringFlag(flags, "expires-in");
  if (expiresAtRaw && expiresInRaw) {
    throw new Error("Specify either `--expires-at` or `--expires-in`, not both.");
  }
  if (expiresAtRaw) {
    if (/^\d+$/.test(expiresAtRaw)) {
      const n = Number(expiresAtRaw);
      if (!Number.isSafeInteger(n) || n <= 0) {
        throw new Error(`Invalid --expires-at value "${expiresAtRaw}".`);
      }
      return n;
    }
    const parsed = Date.parse(expiresAtRaw);
    if (Number.isNaN(parsed) || parsed <= 0) {
      throw new Error(`Invalid --expires-at timestamp "${expiresAtRaw}". Use epoch ms or ISO-8601.`);
    }
    return parsed;
  }
  if (expiresInRaw) {
    const m = /^(\d+)\s*(s|m|h|d)?$/i.exec(expiresInRaw);
    if (!m) {
      throw new Error(`Invalid --expires-in duration "${expiresInRaw}". Examples: 3600s, 24h, 30d.`);
    }
    const n = Number(m[1]);
    const unit = (m[2] ?? "s").toLowerCase();
    const mult = unit === "d" ? 86400_000 : unit === "h" ? 3600_000 : unit === "m" ? 60_000 : 1000;
    if (n <= 0) {
      throw new Error(`Invalid --expires-in duration "${expiresInRaw}": must be positive.`);
    }
    return Date.now() + n * mult;
  }
  return undefined;
}

function getCredentialsPath(): string {
  if (process.env.PLANEFS_CREDENTIALS_PATH) {
    return resolve(process.env.PLANEFS_CREDENTIALS_PATH);
  }
  const configBase = process.env.XDG_CONFIG_HOME
    ? resolve(process.env.XDG_CONFIG_HOME)
    : join(homedir(), ".config");
  return join(configBase, "planefs", "credentials.json");
}

function loadCredentials(): StoredCredentials | null {
  const path = getCredentialsPath();
  if (!existsSync(path)) return null;
  try {
    const raw = readFileSync(path, "utf8");
    const parsed = JSON.parse(raw) as Partial<StoredCredentials>;
    if (typeof parsed.baseUrl === "string" && typeof parsed.accessToken === "string") {
      return {
        baseUrl: normalizeBaseUrl(parsed.baseUrl),
        accessToken: parsed.accessToken,
        tokenType: parsed.tokenType ?? "Bearer",
        expiresAt: parsed.expiresAt,
        savedAt: parsed.savedAt ?? new Date().toISOString(),
      };
    }
  } catch {
    return null;
  }
  return null;
}

function saveCredentials(creds: StoredCredentials): string {
  const path = getCredentialsPath();
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    // Ignore on platforms that do not support POSIX chmod
  }
  writeFileSync(path, `${JSON.stringify(creds, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    // Ignore on non-POSIX filesystems
  }
  return path;
}

function normalizeBaseUrl(url: string): string {
  return url.trim().replace(/\/+$/, "");
}

interface ResolvedConnection {
  baseUrl: string;
  token: string | null;
  urlSource: "flag" | "env" | "credentials";
  tokenSource: "flag" | "env" | "credentials" | "none";
}

function resolveConnection(flags: Record<string, string | boolean>, requireAuth: boolean): ResolvedConnection {
  const creds = loadCredentials();
  const flagUrl = getStringFlag(flags, "url");
  const envUrl = process.env.PLANEFS_URL?.trim() || undefined;
  const rawUrl = flagUrl ?? envUrl ?? creds?.baseUrl;
  const urlSource: ResolvedConnection["urlSource"] = flagUrl
    ? "flag"
    : envUrl
      ? "env"
      : "credentials";

  if (!rawUrl) {
    throw new Error(
      "No PlaneFS endpoint configured. Run `planefs login --url https://your-planefs.example.com` or pass `--url`.",
    );
  }

  const flagToken = getStringFlag(flags, "token");
  const envToken = process.env.PLANEFS_TOKEN?.trim() || undefined;
  const token = flagToken ?? envToken ?? creds?.accessToken ?? null;
  const tokenSource: ResolvedConnection["tokenSource"] = flagToken
    ? "flag"
    : envToken
      ? "env"
      : creds?.accessToken
        ? "credentials"
        : "none";

  if (requireAuth && !token) {
    throw new Error(
      "Authentication required. Run `planefs login --url <baseUrl>`, set `PLANEFS_TOKEN`, or pass `--token <bearer>`.",
    );
  }
  return { baseUrl: normalizeBaseUrl(rawUrl), token, urlSource, tokenSource };
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx++;
  }
  return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(2)} ${units[idx]}`;
}

function formatUserCode(code: string): string {
  const clean = code.replace(/[^a-zA-Z0-9]/g, "").toUpperCase();
  if (clean.length === 8) {
    return `${clean.slice(0, 4)}-${clean.slice(4)}`;
  }
  return code.toUpperCase();
}

function renderBox(lines: string[]): string {
  const width = Math.max(...lines.map((l) => visibleLength(l)), 36);
  const top = `┌${"─".repeat(width + 2)}┐`;
  const bottom = `└${"─".repeat(width + 2)}┘`;
  const body = lines.map((l) => `│ ${padVisible(l, width)} │`).join("\n");
  return `${top}\n${body}\n${bottom}`;
}

function renderTable(headers: string[], rows: string[][]): string {
  const widths = headers.map((h, col) =>
    Math.max(visibleLength(h), ...rows.map((r) => visibleLength(r[col] ?? ""))),
  );
  const headerLine = headers.map((h, i) => padVisible(h, widths[i]!)).join("  ");
  const sepLine = widths.map((w) => "─".repeat(w)).join("  ");
  const bodyLines = rows.map((r) =>
    headers.map((_, i) => padVisible(r[i] ?? "", widths[i]!)).join("  "),
  );
  return [`${ansi.bold}${headerLine}${ansi.reset}`, `${ansi.dim}${sepLine}${ansi.reset}`, ...bodyLines].join("\n");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
}

async function apiFetch(
  baseUrl: string,
  path: string,
  options: {
    method?: string;
    token?: string | null;
    body?: unknown;
  } = {},
): Promise<Response> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  let body: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  return await fetch(`${baseUrl}${path}`, {
    method: options.method ?? "GET",
    headers,
    body,
  });
}

async function readErrorMessage(resp: Response): Promise<string> {
  const text = await resp.text();
  try {
    const parsed = JSON.parse(text) as {
      error_description?: string;
      message?: string;
      error?: string;
    };
    return parsed.error_description ?? parsed.message ?? parsed.error ?? `HTTP ${resp.status}`;
  } catch {
    return text.trim() || `HTTP ${resp.status} ${resp.statusText}`;
  }
}

async function cmdLogin(flags: Record<string, string | boolean>): Promise<void> {
  const rawUrl = getStringFlag(flags, "url") ?? process.env.PLANEFS_URL;
  if (!rawUrl) {
    throw new Error("Missing required `--url <baseUrl>`. Example: planefs login --url https://planefs.example.com");
  }
  const baseUrl = normalizeBaseUrl(rawUrl);
  const clientId = getStringFlag(flags, "client-id") ?? DEFAULT_CLIENT_ID;

  console.log(`${ansi.cyan}Initiating Better Auth RFC 8628 Device Authorization Flow...${ansi.reset}`);
  const codeResp = await apiFetch(baseUrl, "/_planefs/api/auth/device/code", {
    method: "POST",
    body: {
      client_id: clientId,
      scope: "openid profile",
    },
  });

  if (!codeResp.ok) {
    throw new Error(`Device code request failed (${codeResp.status}): ${await readErrorMessage(codeResp)}`);
  }

  const deviceData = (await codeResp.json()) as {
    device_code: string;
    user_code: string;
    verification_uri?: string;
    verification_uri_complete?: string;
    expires_in?: number;
    interval?: number;
  };

  if (!deviceData.device_code || !deviceData.user_code) {
    throw new Error("Server returned an incomplete device authorization response.");
  }

  const displayCode = formatUserCode(deviceData.user_code);
  const verifyUrl =
    deviceData.verification_uri_complete ??
    `${baseUrl}/_planefs/device?user_code=${encodeURIComponent(deviceData.user_code)}`;
  const expiresInSec = deviceData.expires_in ?? 900;
  let intervalSec = Math.max(2, deviceData.interval ?? 5);

  console.log("");
  console.log(
    renderBox([
      "PlaneFS CLI Device Sign-In",
      "",
      `User Code:  ${displayCode}`,
      `Verify URL: ${verifyUrl}`,
      `Expires In: ${Math.ceil(expiresInSec / 60)} minutes`,
    ]),
  );
  console.log("");
  console.log(
    `${ansi.dim}Open the verification URL in your browser and approve code ${displayCode}. Waiting for authorization...${ansi.reset}`,
  );

  const deadline = Date.now() + expiresInSec * 1000;
  while (Date.now() < deadline) {
    await sleep(intervalSec * 1000);

    const tokenResp = await apiFetch(baseUrl, "/_planefs/api/auth/device/token", {
      method: "POST",
      body: {
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: deviceData.device_code,
        client_id: clientId,
      },
    });

    const payload = (await tokenResp.json().catch(() => ({}))) as {
      access_token?: string;
      token_type?: string;
      expires_in?: number;
      session?: { token?: string; expiresAt?: string };
      error?: string;
      error_description?: string;
    };

    if (tokenResp.ok) {
      const accessToken = payload.access_token ?? payload.session?.token;
      if (!accessToken) {
        throw new Error("Authorization succeeded but response did not include an access token.");
      }
      const expiresAt =
        payload.session?.expiresAt ??
        (payload.expires_in ? new Date(Date.now() + payload.expires_in * 1000).toISOString() : undefined);

      const savedPath = saveCredentials({
        baseUrl,
        accessToken,
        tokenType: payload.token_type ?? "Bearer",
        expiresAt,
        savedAt: new Date().toISOString(),
      });

      console.log(`${ansi.green}✓ Signed in successfully!${ansi.reset}`);
      console.log(`  Endpoint:    ${baseUrl}`);
      console.log(`  Credentials: ${savedPath} (mode 0600)`);
      if (expiresAt) {
        console.log(`  Expires At:  ${expiresAt}`);
      }
      return;
    }

    const errCode = payload.error ?? "";
    if (errCode === "authorization_pending") {
      continue;
    }
    if (errCode === "slow_down") {
      intervalSec += 5;
      continue;
    }
    if (errCode === "access_denied") {
      throw new Error("Authorization request was denied by the user.");
    }
    if (errCode === "expired_token") {
      throw new Error("Device authorization code expired. Please run `planefs login` again.");
    }
    throw new Error(
      `Device token exchange failed (${tokenResp.status}): ${payload.error_description ?? errCode ?? "unknown error"}`,
    );
  }

  throw new Error("Timed out waiting for device authorization approval.");
}

async function cmdStatus(flags: Record<string, string | boolean>): Promise<void> {
  const { baseUrl, token } = resolveConnection(flags, false);
  const asJson = getBoolFlag(flags, "json");

  const [statusResp, overviewResp] = await Promise.all([
    apiFetch(baseUrl, "/_planefs/api/v1/system/status", { token }),
    token ? apiFetch(baseUrl, "/_planefs/api/v1/overview", { token }) : Promise.resolve(null),
  ]);

  if (!statusResp.ok) {
    throw new Error(`Failed to fetch system status (${statusResp.status}): ${await readErrorMessage(statusResp)}`);
  }

  const status = (await statusResp.json()) as SystemStatusDTO;
  let overview: OverviewMetricsDTO | null = null;
  let overviewNote: string | null = null;

  if (overviewResp) {
    if (overviewResp.ok) {
      overview = (await overviewResp.json()) as OverviewMetricsDTO;
    } else if (overviewResp.status === 401 || overviewResp.status === 403) {
      overviewNote = "Session expired or unauthorized — run `planefs login` for detailed cluster metrics.";
    } else {
      overviewNote = `Overview metrics unavailable (HTTP ${overviewResp.status}).`;
    }
  } else {
    overviewNote = "Not signed in — run `planefs login --url <baseUrl>` for bot pool & storage metrics.";
  }

  if (asJson) {
    console.log(JSON.stringify({ status, overview }, null, 2));
    return;
  }

  console.log(`${ansi.bold}${ansi.cyan}PlaneFS System Status${ansi.reset} ${ansi.dim}(${baseUrl})${ansi.reset}`);
  console.log("");
  console.log(`  ${ansi.bold}Profile:${ansi.reset}         ${status.deploymentProfile} (v${status.version})`);
  console.log(`  ${ansi.bold}Initialized:${ansi.reset}     ${status.initialized ? `${ansi.green}yes${ansi.reset}` : `${ansi.yellow}pending setup${ansi.reset}`}`);
  console.log(`  ${ansi.bold}Registration:${ansi.reset}    ${status.registrationMode}`);
  console.log(`  ${ansi.bold}S3 Endpoint:${ansi.reset}     ${status.s3Endpoint} (${status.region})`);
  console.log(
    `  ${ansi.bold}Runtime:${ansi.reset}         db=${status.capabilities.databaseDialect}, transport=${status.capabilities.transportMode}, maxReq=${formatBytes(status.capabilities.maxSingleRequestBytes)}`,
  );

  const enabledCaps = Object.entries({
    D1: status.capabilities.hasD1,
    DO: status.capabilities.hasDurableObjects,
    KV: status.capabilities.hasKv,
    R2: status.capabilities.hasR2,
    Queues: status.capabilities.hasQueues,
    Workflows: status.capabilities.hasWorkflows,
    Containers: status.capabilities.hasContainers,
    VPS: status.capabilities.hasExternalProcessor,
    Turnstile: status.capabilities.hasTurnstile,
    TelegramOIDC: status.capabilities.hasTelegramOidc,
    CfAccess: status.capabilities.hasCfAccess,
  })
    .filter(([, enabled]) => enabled)
    .map(([name]) => name);
  console.log(`  ${ansi.bold}Capabilities:${ansi.reset}    ${enabledCaps.length > 0 ? enabledCaps.join(", ") : "minimal"}`);

  if (!overview) {
    console.log("");
    console.log(`${ansi.yellow}Note:${ansi.reset} ${overviewNote}`);
    return;
  }

  const ratioLabel =
    overview.r2CacheBytes > 0
      ? `${overview.telegramToR2Ratio.toFixed(1)}x Telegram / R2`
      : "∞ (100% Telegram, 0 B R2)";
  const hitPct = `${(overview.r2CacheHitRatio * 100).toFixed(1)}%`;

  console.log("");
  console.log(`${ansi.bold}${ansi.cyan}Storage & Cache Efficiency${ansi.reset}`);
  console.log(`  ${ansi.bold}Telegram Stored:${ansi.reset} ${formatBytes(overview.totalTelegramBytes)} (${overview.totalChunks} chunks across ${overview.totalObjects} objects, ${overview.totalBuckets} buckets)`);
  console.log(`  ${ansi.bold}Logical Size:${ansi.reset}    ${formatBytes(overview.totalLogicalBytes)}`);
  console.log(`  ${ansi.bold}R2 Micro-Cache:${ansi.reset}  ${formatBytes(overview.r2CacheBytes)} / ${formatBytes(overview.r2CacheCapBytes)} (hit ratio ${hitPct})`);
  console.log(`  ${ansi.bold}Efficiency:${ansi.reset}      ${ansi.green}${ratioLabel}${ansi.reset}`);

  console.log("");
  console.log(`${ansi.bold}${ansi.cyan}Bot Pool & Processor Nodes${ansi.reset}`);
  console.log(
    `  ${ansi.bold}Telegram Bots:${ansi.reset}   ${overview.botsHealthy}/${overview.botsTotal} healthy` +
      (overview.botsInFloodWait > 0 ? ` ${ansi.yellow}(${overview.botsInFloodWait} in FloodWait)${ansi.reset}` : ""),
  );
  console.log(
    `  ${ansi.bold}Processor Nodes:${ansi.reset} ${overview.processorNodesHealthy}/${overview.processorNodesTotal} healthy`,
  );

  if (overview.botPool.length > 0) {
    console.log("");
    const rows = overview.botPool.map((b) => [
      `@${b.username}`,
      b.label || "-",
      b.status === "floodwait" ? `floodwait (${b.floodWaitRemainingSec}s)` : b.status,
      String(b.requestsLastMinute),
      formatBytes(b.totalBytesTransferred),
    ]);
    console.log(renderTable(["BOT", "LABEL", "STATUS", "REQ/MIN", "TRANSFERRED"], rows));
  }
}

interface BucketListItem {
  id?: string;
  name: string;
  ownerType?: string;
  versioning?: string;
  encryptionEnabled?: boolean;
  replicationFactor?: number;
  objectCount?: number;
  totalBytes?: number;
  createdAt?: string | number;
}

async function cmdBuckets(flags: Record<string, string | boolean>): Promise<void> {
  const { baseUrl, token } = resolveConnection(flags, true);
  const asJson = getBoolFlag(flags, "json");

  const resp = await apiFetch(baseUrl, "/_planefs/api/v1/buckets", { token });
  if (!resp.ok) {
    throw new Error(`Failed to list buckets (${resp.status}): ${await readErrorMessage(resp)}`);
  }

  const raw = (await resp.json()) as BucketListItem[] | { buckets?: BucketListItem[]; items?: BucketListItem[] };
  const buckets = Array.isArray(raw) ? raw : (raw.buckets ?? raw.items ?? []);

  if (asJson) {
    console.log(JSON.stringify(buckets, null, 2));
    return;
  }

  if (buckets.length === 0) {
    console.log(`${ansi.dim}No accessible buckets found on ${baseUrl}.${ansi.reset}`);
    return;
  }

  const rows = buckets.map((b) => {
    const created =
      typeof b.createdAt === "number"
        ? new Date(b.createdAt).toISOString().slice(0, 10)
        : typeof b.createdAt === "string"
          ? b.createdAt.slice(0, 10)
          : "-";
    return [
      b.name,
      b.ownerType ?? "user",
      b.versioning ?? "disabled",
      b.encryptionEnabled === false ? "off" : "PFENC1",
      `${b.replicationFactor ?? 1}x`,
      b.objectCount !== undefined ? String(b.objectCount) : "-",
      b.totalBytes !== undefined ? formatBytes(b.totalBytes) : "-",
      created,
    ];
  });

  console.log(
    renderTable(
      ["BUCKET", "OWNER", "VERSIONING", "ENCRYPTION", "REPL", "OBJECTS", "SIZE", "CREATED"],
      rows,
    ),
  );
}

async function cmdExportMeta(flags: Record<string, string | boolean>): Promise<void> {
  const { baseUrl, token } = resolveConnection(flags, true);
  const outArg = getStringFlag(flags, "out");
  if (!outArg) {
    throw new Error("Missing required `--out <file>`. Example: planefs export-meta --out backup.json");
  }
  const outPath = resolve(outArg);

  const resp = await apiFetch(baseUrl, "/_planefs/api/v1/admin/export-meta", { token });
  if (!resp.ok) {
    throw new Error(`Metadata export failed (${resp.status}): ${await readErrorMessage(resp)}`);
  }

  const snapshot = (await resp.json()) as {
    format?: string;
    exportedAt?: string;
    buckets?: unknown[];
    objectVersions?: unknown[];
    chunks?: unknown[];
  };

  mkdirSync(dirname(outPath), { recursive: true });
  const serialized = `${JSON.stringify(snapshot, null, 2)}\n`;
  writeFileSync(outPath, serialized, "utf8");

  console.log(`${ansi.green}✓ Portable metadata snapshot exported${ansi.reset}`);
  console.log(`  Format:  ${snapshot.format ?? "planefs-metadata-v1"}`);
  console.log(`  Buckets: ${snapshot.buckets?.length ?? 0}`);
  console.log(`  Objects: ${snapshot.objectVersions?.length ?? 0}`);
  console.log(`  Chunks:  ${snapshot.chunks?.length ?? 0}`);
  console.log(`  File:    ${outPath} (${formatBytes(Buffer.byteLength(serialized, "utf8"))})`);
}

async function cmdImportMeta(flags: Record<string, string | boolean>): Promise<void> {
  const { baseUrl, token } = resolveConnection(flags, true);
  const inArg = getStringFlag(flags, "in");
  if (!inArg) {
    throw new Error("Missing required `--in <file>`. Example: planefs import-meta --in backup.json");
  }
  const inPath = resolve(inArg);
  if (!existsSync(inPath)) {
    throw new Error(`Input file not found: ${inPath}`);
  }

  let snapshot: unknown;
  try {
    snapshot = JSON.parse(readFileSync(inPath, "utf8"));
  } catch (err) {
    throw new Error(`Failed to parse JSON snapshot ${inPath}: ${err instanceof Error ? err.message : String(err)}`);
  }

  const resp = await apiFetch(baseUrl, "/_planefs/api/v1/admin/import-meta", {
    method: "POST",
    token,
    body: snapshot,
  });
  if (!resp.ok) {
    throw new Error(`Metadata import failed (${resp.status}): ${await readErrorMessage(resp)}`);
  }

  const result = (await resp.json()) as {
    importedBuckets?: number;
    importedObjects?: number;
    importedChunks?: number;
  };

  console.log(`${ansi.green}✓ Metadata imported cleanly without re-uploading Telegram blobs${ansi.reset}`);
  console.log(`  Source:  ${inPath}`);
  console.log(`  Buckets: ${result.importedBuckets ?? 0}`);
  console.log(`  Objects: ${result.importedObjects ?? 0}`);
  console.log(`  Chunks:  ${result.importedChunks ?? 0}`);
}

async function cmdSnapshot(flags: Record<string, string | boolean>): Promise<void> {
  const { baseUrl, token } = resolveConnection(flags, true);
  const asJson = getBoolFlag(flags, "json");

  const candidatePaths = [
    "/_planefs/api/v1/telegram/snapshot",
    "/_planefs/api/v1/admin/snapshots",
    "/_planefs/api/v1/admin/snapshot",
  ];

  let resp: Response | null = null;
  for (const path of candidatePaths) {
    const attempt = await apiFetch(baseUrl, path, { method: "POST", token, body: {} });
    if (attempt.status !== 404) {
      resp = attempt;
      break;
    }
    resp = attempt;
  }

  if (!resp || !resp.ok) {
    const status = resp?.status ?? 500;
    const msg = resp ? await readErrorMessage(resp) : "No response";
    throw new Error(`Manifest snapshot failed (${status}): ${msg}`);
  }

  const raw = (await resp.json()) as {
    snapshot?: Record<string, unknown>;
    id?: string;
    messageId?: number;
    sizeBytes?: number;
    objectCount?: number;
    pinned?: boolean;
    checksumSha256?: string;
  };
  const snap = (raw.snapshot ?? raw) as {
    id?: string;
    messageId?: number;
    sizeBytes?: number;
    objectCount?: number;
    pinned?: boolean;
    checksumSha256?: string;
  };

  if (asJson) {
    console.log(JSON.stringify(snap, null, 2));
    return;
  }

  console.log(`${ansi.green}✓ Encrypted manifest snapshot uploaded to Telegram Manifest Channel${ansi.reset}`);
  if (snap.id) console.log(`  Snapshot ID: ${snap.id}`);
  if (snap.messageId !== undefined) console.log(`  Telegram ID: Message #${snap.messageId}${snap.pinned ? " (pinned)" : ""}`);
  if (snap.sizeBytes !== undefined) console.log(`  Size:        ${formatBytes(snap.sizeBytes)}`);
  if (snap.objectCount !== undefined) console.log(`  Objects:     ${snap.objectCount}`);
  if (snap.checksumSha256) console.log(`  SHA-256:     ${snap.checksumSha256}`);
}

// ============================================================================
// MOUNT COMMAND (`planefs mount <bucket> <mountpoint>`)
// ============================================================================

type MountBackendFlag = "auto" | "fuse" | "nfs-loopback";
type ResolvedMountBackend = "fuse" | "nfs-loopback";
type MountCacheMode = "full" | "writes" | "off";

interface DiscoveredMountBinary {
  path: string;
  found: boolean;
  source: "flag" | "env" | "path" | "workspace-release" | "workspace-debug" | "not-found";
  searchedPaths: string[];
}

function isExecutableFile(filePath: string): boolean {
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return false;
    accessSync(filePath, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findInSystemPath(binaryName: string): string | null {
  const pathEnv = process.env.PATH ?? "";
  const candidates = process.platform === "win32" ? [`${binaryName}.exe`, binaryName] : [binaryName];
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    for (const name of candidates) {
      const full = join(dir, name);
      if (isExecutableFile(full)) {
        return full;
      }
    }
  }
  return null;
}

function discoverMountBinary(explicitBin?: string): DiscoveredMountBinary {
  const searchedPaths: string[] = [];

  if (explicitBin) {
    const resolvedBin = resolve(expandTilde(explicitBin));
    searchedPaths.push(resolvedBin);
    return {
      path: resolvedBin,
      found: isExecutableFile(resolvedBin),
      source: "flag",
      searchedPaths,
    };
  }

  const envBin = process.env.PLANEFS_MOUNT_BIN?.trim();
  if (envBin) {
    const resolvedEnvBin = resolve(expandTilde(envBin));
    searchedPaths.push(resolvedEnvBin);
    if (isExecutableFile(resolvedEnvBin)) {
      return {
        path: resolvedEnvBin,
        found: true,
        source: "env",
        searchedPaths,
      };
    }
  }

  const inPath = findInSystemPath("planefs-mount");
  if (inPath) {
    return {
      path: inPath,
      found: true,
      source: "path",
      searchedPaths,
    };
  }

  const exeSuffix = process.platform === "win32" ? ".exe" : "";
  const binName = `planefs-mount${exeSuffix}`;
  const releaseCandidates = Array.from(
    new Set([
      resolve(process.cwd(), "apps/engine-rs/target/release", binName),
      resolve(CLI_REPO_ROOT, "apps/engine-rs/target/release", binName),
    ]),
  );
  for (const candidate of releaseCandidates) {
    searchedPaths.push(candidate);
    if (isExecutableFile(candidate)) {
      return {
        path: candidate,
        found: true,
        source: "workspace-release",
        searchedPaths,
      };
    }
  }

  const debugCandidates = Array.from(
    new Set([
      resolve(process.cwd(), "apps/engine-rs/target/debug", binName),
      resolve(CLI_REPO_ROOT, "apps/engine-rs/target/debug", binName),
    ]),
  );
  for (const candidate of debugCandidates) {
    searchedPaths.push(candidate);
    if (isExecutableFile(candidate)) {
      return {
        path: candidate,
        found: true,
        source: "workspace-debug",
        searchedPaths,
      };
    }
  }

  return {
    path: releaseCandidates[0] ?? "planefs-mount",
    found: false,
    source: "not-found",
    searchedPaths,
  };
}

function resolveMountBackend(requested: MountBackendFlag): {
  backend: ResolvedMountBackend;
  reason: string;
} {
  if (requested === "fuse") {
    return { backend: "fuse", reason: "explicit --backend fuse" };
  }
  if (requested === "nfs-loopback") {
    return { backend: "nfs-loopback", reason: "explicit --backend nfs-loopback" };
  }
  if (process.platform === "darwin" && process.arch === "arm64") {
    return {
      backend: "nfs-loopback",
      reason: "macOS Apple Silicon (zero-kext NFSv3 loopback)",
    };
  }
  if (process.platform === "darwin") {
    if (existsSync("/Library/Filesystems/macfuse.fs") || existsSync("/dev/macfuse0")) {
      return { backend: "fuse", reason: "macOS Intel with macFUSE detected" };
    }
    return {
      backend: "nfs-loopback",
      reason: "macOS zero-kext NFSv3 loopback",
    };
  }
  if (process.platform === "linux") {
    if (existsSync("/dev/fuse")) {
      return { backend: "fuse", reason: "Linux with /dev/fuse available" };
    }
    return {
      backend: "nfs-loopback",
      reason: "Linux without /dev/fuse (NFSv3 loopback fallback)",
    };
  }
  return {
    backend: "nfs-loopback",
    reason: `${process.platform} fallback to NFSv3 loopback`,
  };
}

function printMountHelp(): void {
  console.log(`${ansi.bold}${ansi.cyan}planefs mount${ansi.reset} — Mount a PlaneFS bucket locally via FUSE3 or zero-kext NFSv3 loopback

${ansi.bold}USAGE${ansi.reset}
  planefs mount <bucket> <mountpoint> [options]

${ansi.bold}OPTIONS${ansi.reset}
  --backend <mode>       auto | fuse | nfs-loopback (default: auto)
                         • macOS Apple Silicon: auto selects nfs-loopback (zero-kext)
                         • Linux: auto selects fuse if /dev/fuse exists, else nfs-loopback
  --cache-mode <mode>    full | writes | off (default: full)
  --cache-dir <dir>      Local staging/WAL cache dir (default: ~/.cache/planefs/mount/<bucket>)
  --prefix <prefix>      Optional bucket object prefix to scope mount
  --read-only            Mount filesystem read-only
  --dry-run              Print resolved planefs-mount command & env summary without executing
  --bin <path>           Override path to planefs-mount binary
  --url, -u <baseUrl>    Override PlaneFS base URL (or PLANEFS_URL)
  --token, -t <bearer>   Override Bearer token (passed via PLANEFS_TOKEN env, never argv)
  --json, -j             Output dry-run plan as JSON

${ansi.bold}EXAMPLES${ansi.reset}
  planefs mount media-vault ~/mnt/media
  planefs mount media-vault /mnt/media --backend fuse --cache-mode writes --read-only
  planefs mount media-vault /tmp/planefs-test --url http://localhost:9000 --token pfs_demo --dry-run --json
`);
}

async function cmdMount(parsed: ParsedArgs): Promise<void> {
  const { positionals, flags } = parsed;
  if (getBoolFlag(flags, "help")) {
    printMountHelp();
    return;
  }

  const bucket = (positionals[0] ?? getStringFlag(flags, "bucket") ?? "").trim();
  const rawMountpoint = (positionals[1] ?? getStringFlag(flags, "mountpoint") ?? "").trim();

  if (!bucket || !rawMountpoint) {
    throw new Error(
      "Missing required arguments. Usage: `planefs mount <bucket> <mountpoint> [options]`. Run `planefs mount --help` for details.",
    );
  }
  if (bucket.includes("/") || bucket.includes("\\") || bucket.includes("..") || bucket.includes("\0")) {
    throw new Error(`Invalid bucket name "${bucket}".`);
  }

  const rawBackend = (getStringFlag(flags, "backend") ?? "auto").toLowerCase();
  if (rawBackend !== "auto" && rawBackend !== "fuse" && rawBackend !== "nfs-loopback") {
    throw new Error(`Invalid --backend "${rawBackend}". Expected one of: auto, fuse, nfs-loopback.`);
  }
  const requestedBackend = rawBackend as MountBackendFlag;

  const rawCacheMode = (getStringFlag(flags, "cache-mode") ?? "full").toLowerCase();
  if (rawCacheMode !== "full" && rawCacheMode !== "writes" && rawCacheMode !== "off") {
    throw new Error(`Invalid --cache-mode "${rawCacheMode}". Expected one of: full, writes, off.`);
  }
  const cacheMode = rawCacheMode as MountCacheMode;

  const mountpoint = resolve(expandTilde(rawMountpoint));
  const rawCacheDir = getStringFlag(flags, "cache-dir");
  const cacheDir = rawCacheDir
    ? resolve(expandTilde(rawCacheDir))
    : join(homedir(), ".cache", "planefs", "mount", bucket);
  const prefix = getStringFlag(flags, "prefix");
  const readOnly = getBoolFlag(flags, "read-only");
  const dryRun = getBoolFlag(flags, "dry-run");
  const asJson = getBoolFlag(flags, "json");
  const explicitBin = getStringFlag(flags, "bin");

  const conn = resolveConnection(flags, true);
  const { backend: resolvedBackend, reason: backendReason } = resolveMountBackend(requestedBackend);
  const binInfo = discoverMountBinary(explicitBin);

  // Verify bucket reachability unless `--dry-run` was invoked with an explicit `--url`
  const skipReachability = dryRun && conn.urlSource === "flag";
  let bucketVerified = false;
  if (!skipReachability) {
    let resp: Response;
    try {
      resp = await apiFetch(
        conn.baseUrl,
        `/_planefs/api/v1/buckets/${encodeURIComponent(bucket)}/objects?delimiter=%2F`,
        { token: conn.token },
      );
    } catch (err) {
      throw new Error(
        `Cannot reach PlaneFS endpoint ${conn.baseUrl}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (!resp.ok) {
      const msg = await readErrorMessage(resp);
      if (resp.status === 404) {
        throw new Error(
          `Bucket "${bucket}" not found on ${conn.baseUrl} (${msg}). Run \`planefs buckets\` to list accessible buckets.`,
        );
      }
      if (resp.status === 401 || resp.status === 403) {
        throw new Error(
          `Not authorized to access bucket "${bucket}" (${resp.status}): ${msg}`,
        );
      }
      throw new Error(`Failed to verify bucket "${bucket}" (${resp.status}): ${msg}`);
    }
    bucketVerified = true;
  }

  // Build argv for `planefs-mount` — NEVER leak the Bearer token on process argv!
  const mountArgs: string[] = [
    "--url",
    conn.baseUrl,
    "--bucket",
    bucket,
    "--mountpoint",
    mountpoint,
    "--backend",
    resolvedBackend,
    "--cache-mode",
    cacheMode,
    "--cache-dir",
    cacheDir,
  ];
  if (readOnly) {
    mountArgs.push("--read-only");
  }

  const tokenSourceLabel =
    conn.tokenSource === "flag"
      ? "--token"
      : conn.tokenSource === "env"
        ? "PLANEFS_TOKEN"
        : "credentials.json";

  const envSummary: Record<string, string> = {
    PLANEFS_URL: conn.baseUrl,
    PLANEFS_TOKEN: `<redacted: set via ${tokenSourceLabel}>`,
    PLANEFS_BUCKET: bucket,
    PLANEFS_MOUNTPOINT: mountpoint,
    PLANEFS_CACHE_DIR: cacheDir,
    ...(prefix ? { PLANEFS_PREFIX: prefix } : {}),
  };

  const commandLine = [shellQuote(binInfo.path), ...mountArgs.map(shellQuote)].join(" ");

  if (dryRun) {
    const dryRunReport = {
      dryRun: true,
      command: binInfo.path,
      args: mountArgs,
      commandLine,
      binary: {
        path: binInfo.path,
        found: binInfo.found,
        source: binInfo.source,
        buildHint: MOUNT_BUILD_HINT,
      },
      mount: {
        url: conn.baseUrl,
        bucket,
        mountpoint,
        prefix: prefix ?? null,
        requestedBackend,
        resolvedBackend,
        backendReason,
        cacheMode,
        cacheDir,
        readOnly,
        bucketVerified,
        ...(skipReachability ? { bucketVerificationSkipped: "dry-run with explicit --url" } : {}),
      },
      env: envSummary,
      auth: {
        tokenPassedViaEnv: true,
        tokenPassedOnArgv: false,
        tokenSource: conn.tokenSource,
      },
    };

    if (asJson) {
      console.log(JSON.stringify(dryRunReport, null, 2));
      return;
    }

    console.log(`${ansi.bold}${ansi.cyan}PlaneFS Mount Dry-Run${ansi.reset}`);
    console.log("");
    console.log(`  ${ansi.bold}Endpoint:${ansi.reset}   ${conn.baseUrl}`);
    console.log(`  ${ansi.bold}Bucket:${ansi.reset}     ${bucket}${prefix ? ` (prefix: ${prefix})` : ""}`);
    console.log(`  ${ansi.bold}Mountpoint:${ansi.reset} ${mountpoint}`);
    console.log(
      `  ${ansi.bold}Backend:${ansi.reset}    ${ansi.green}${resolvedBackend}${ansi.reset} ${ansi.dim}(${requestedBackend}: ${backendReason})${ansi.reset}`,
    );
    console.log(`  ${ansi.bold}Cache:${ansi.reset}      mode=${cacheMode}, dir=${cacheDir}`);
    console.log(`  ${ansi.bold}Access:${ansi.reset}     ${readOnly ? `${ansi.yellow}read-only${ansi.reset}` : `${ansi.green}read-write${ansi.reset}`}`);
    console.log(
      `  ${ansi.bold}Binary:${ansi.reset}     ${
        binInfo.found
          ? `${ansi.green}${binInfo.path}${ansi.reset} ${ansi.dim}(${binInfo.source})${ansi.reset}`
          : `${ansi.yellow}not built yet${ansi.reset} ${ansi.dim}(expected ${binInfo.path})${ansi.reset}`
      }`,
    );
    console.log("");
    console.log(`${ansi.bold}Resolved Command${ansi.reset} ${ansi.dim}(token passed strictly via env, never argv)${ansi.reset}`);
    console.log(`  ${commandLine}`);
    console.log("");
    console.log(`${ansi.bold}Child Process Environment${ansi.reset}`);
    for (const [k, v] of Object.entries(envSummary)) {
      console.log(`  ${ansi.cyan}${k}${ansi.reset}=${v}`);
    }
    if (!binInfo.found) {
      console.log("");
      console.log(`${ansi.yellow}Build Hint:${ansi.reset} ${MOUNT_BUILD_HINT}`);
    }
    return;
  }

  if (!binInfo.found) {
    const searchedList = binInfo.searchedPaths.map((p) => `  - ${p}`).join("\n");
    throw new Error(
      `planefs-mount binary not found.\n` +
        (explicitBin
          ? `Specified --bin path is missing or not executable: ${binInfo.path}\n`
          : `Searched PATH and workspace targets:\n${searchedList}\n`) +
        `\nBuild the Rust mount client with:\n  ${MOUNT_BUILD_HINT}\n` +
        `(On Linux with native FUSE3, add \`--features fuse\`.)\n` +
        `Or pass \`--bin <path>\` to specify a custom binary location.`,
    );
  }

  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    PLANEFS_URL: conn.baseUrl,
    PLANEFS_TOKEN: conn.token!,
    PLANEFS_BUCKET: bucket,
    PLANEFS_MOUNTPOINT: mountpoint,
    PLANEFS_CACHE_DIR: cacheDir,
    ...(prefix ? { PLANEFS_PREFIX: prefix } : {}),
  };

  console.log(
    `${ansi.cyan}Starting planefs-mount${ansi.reset} ${ansi.bold}${bucket}${ansi.reset} -> ${mountpoint} ` +
      `${ansi.dim}(backend=${resolvedBackend}, cache=${cacheMode}${readOnly ? ", ro" : ""})${ansi.reset}`,
  );

  const child = spawn(binInfo.path, mountArgs, {
    stdio: "inherit",
    env: childEnv,
  });

  const forwardSignal = (sig: NodeJS.Signals) => {
    if (!child.killed && child.exitCode === null) {
      try {
        child.kill(sig);
      } catch {
        // Ignore if child already terminated
      }
    }
  };
  const onSigInt = () => forwardSignal("SIGINT");
  const onSigTerm = () => forwardSignal("SIGTERM");

  process.on("SIGINT", onSigInt);
  process.on("SIGTERM", onSigTerm);

  const exitCode = await new Promise<number>((resolveExit, rejectExit) => {
    child.on("error", (err) => rejectExit(err));
    child.on("exit", (code, signal) => {
      if (signal) {
        resolveExit(signal === "SIGINT" ? 130 : signal === "SIGTERM" ? 143 : 1);
      } else {
        resolveExit(code ?? 0);
      }
    });
  }).finally(() => {
    process.off("SIGINT", onSigInt);
    process.off("SIGTERM", onSigTerm);
  });

  if (exitCode !== 0 && exitCode !== 130 && exitCode !== 143) {
    process.exit(exitCode);
  }
}

// ============================================================================
// GATEWAY COMMAND (`planefs gateway <status|credentials|exports|luns>`)
// ============================================================================

function formatProfileBadge(profile: DeploymentProfile): string {
  switch (profile) {
    case "docker":
    case "systemd":
    case "cloudflare-free-vps":
      return `${ansi.green}${profile}${ansi.reset}`;
    case "cloudflare-paid":
      return `${ansi.cyan}${profile}${ansi.reset}`;
    case "cloudflare-free-r2":
    case "cloudflare-free":
      return `${ansi.yellow}${profile}${ansi.reset}`;
  }
}

function formatGatewayAvailability(proto: GatewayProtocolAvailabilityDTO): string {
  switch (proto.supported) {
    case "native":
      return `${ansi.green}✓ native${ansi.reset}`;
    case "client_side":
      return `${ansi.cyan}● client-side${ansi.reset}`;
    case "requires_vps_or_docker":
      return `${ansi.yellow}✗ requires VPS/Docker${ansi.reset}`;
  }
}

const GATEWAY_PROTOCOL_ORDER: Record<GatewayProtocolAvailabilityDTO["protocol"], number> = {
  fuse: 0,
  webdav: 1,
  nfs: 2,
  smb: 3,
  iscsi: 4,
};

function formatProtocolName(protocol: GatewayProtocolAvailabilityDTO["protocol"]): string {
  switch (protocol) {
    case "fuse":
      return `${ansi.bold}FUSE${ansi.reset}`;
    case "webdav":
      return `${ansi.bold}WebDAV${ansi.reset}`;
    case "nfs":
      return `${ansi.bold}NFS${ansi.reset}`;
    case "smb":
      return `${ansi.bold}SMB3${ansi.reset}`;
    case "iscsi":
      return `${ansi.bold}iSCSI${ansi.reset}`;
  }
}

function formatCredentialKind(kind: GatewayCredentialKind): string {
  switch (kind) {
    case "webdav":
      return `${ansi.green}WebDAV${ansi.reset}`;
    case "smb":
      return `${ansi.cyan}SMB3${ansi.reset}`;
    case "iscsi_chap":
      return `${ansi.magenta}iSCSI CHAP${ansi.reset}`;
    case "nfs_mtls":
      return `${ansi.blue}NFS mTLS${ansi.reset}`;
  }
}

function buildCliWebdavUrl(baseUrl: string, bucket: string): string {
  const cleaned = baseUrl.trim().replace(/\/+$/, "");
  let origin = cleaned || "https://planefs.local";
  if (cleaned) {
    try {
      const parsed = new URL(/^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`);
      const isLoopback =
        parsed.hostname === "localhost" ||
        parsed.hostname === "127.0.0.1" ||
        parsed.hostname === "::1" ||
        parsed.hostname === "[::1]";
      const protocol = !isLoopback && parsed.protocol === "http:" ? "https:" : parsed.protocol;
      const basePath = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname.replace(/\/+$/, "") : "";
      origin = `${protocol}//${parsed.host}${basePath}`;
    } catch {
      // keep cleaned string
    }
  }
  return `${origin}/_planefs/dav/${encodeURIComponent(bucket)}/`;
}

function printGatewayHelp(topic?: string): void {
  if (topic === "credentials" || topic === "creds") {
    console.log(`${ansi.bold}${ansi.cyan}planefs gateway credentials${ansi.reset} — Manage WebDAV, SMB3, iSCSI Mutual CHAP & NFS mTLS credentials

${ansi.bold}USAGE${ansi.reset}
  planefs gateway credentials [list] [--kind webdav|smb|iscsi_chap|nfs_mtls] [--include-revoked]
  planefs gateway credentials create --kind <kind> --label <label> --bucket <bucket> [options]
  planefs gateway credentials revoke <credentialId>

${ansi.bold}CREATE OPTIONS${ansi.reset}
  --kind <kind>                  Required: webdav | smb | iscsi_chap | nfs_mtls
  --label <label>                Required: descriptive label
  --bucket <bucket>              Required: target PlaneFS bucket
  --username <name>              Optional custom username (auto-generated if omitted)
  --prefix <prefix>              Bucket prefix scope (default: /)
  --read-only                    Grant read-only access (WebDAV Class 1 / RO share)
  --cidr <cidr>                  Allowed client IPv4/IPv6 CIDR (repeatable or comma-separated)
  --cert-fingerprint <sha256>    Required for nfs_mtls: 64-char hex SHA-256 cert fingerprint
  --expires-in <dur>             Optional TTL (e.g. 30d, 24h, 3600s)
  --expires-at <ts>              Optional expiry (epoch ms or ISO-8601)
  --org <orgId>                  Optional organization/workspace ID

${ansi.bold}EXAMPLES${ansi.reset}
  planefs gateway credentials list --kind webdav
  planefs gateway credentials create --kind webdav --label "MacBook Finder" --bucket media-vault
  planefs gateway credentials create --kind smb --label "Studio Mac" --bucket media-vault --cidr 10.0.0.0/24
  planefs gateway credentials create --kind iscsi_chap --label "Proxmox Host" --bucket vm-disks
  planefs gateway credentials create --kind nfs_mtls --label "K8s Node 1" --bucket shared --cert-fingerprint <64-hex>
  planefs gateway credentials revoke gwc_0123456789abcdef
`);
    return;
  }

  if (topic === "exports" || topic === "nfs") {
    console.log(`${ansi.bold}${ansi.cyan}planefs gateway exports${ansi.reset} — Manage NFSv3+TLS exports

${ansi.bold}USAGE${ansi.reset}
  planefs gateway exports [list]
  planefs gateway exports create --name <name> --export-path </path> --bucket <bucket> [options]
  planefs gateway exports delete <exportId>

${ansi.bold}CREATE OPTIONS${ansi.reset}
  --name <name>                  Required: export display name
  --export-path </path>          Required: NFS export path starting with '/' (alias: --path)
  --bucket <bucket>              Required: target PlaneFS bucket
  --prefix <prefix>              Bucket prefix scope (default: /)
  --read-only                    Export read-only
  --squash <mode>                all_squash | root_squash | no_root_squash (default: all_squash)
  --no-tls                       Allow non-TLS connections (TLS is required by default)
  --portmap-compat               Enable rpcbind/portmap compatibility
  --cidr <cidr>                  Allowed client CIDR (repeatable or comma-separated)
  --disabled                     Create export in disabled state
  --org <orgId>                  Optional organization/workspace ID

${ansi.bold}EXAMPLES${ansi.reset}
  planefs gateway exports list
  planefs gateway exports create --name "Media Share" --export-path /media --bucket media-vault --cidr 10.0.0.0/24
  planefs gateway exports delete nfs_0123456789abcdef
`);
    return;
  }

  if (topic === "luns" || topic === "iscsi") {
    console.log(`${ansi.bold}${ansi.cyan}planefs gateway luns${ansi.reset} — Manage iSCSI block LUNs & O(1) CoW snapshots

${ansi.bold}USAGE${ansi.reset}
  planefs gateway luns [list]
  planefs gateway luns create --name <name> --bucket <bucket> --size <size> [options]
  planefs gateway luns delete <lunId>
  planefs gateway luns snapshot <lunId> [--name <snapName>]
  planefs gateway luns snapshot list <lunId>
  planefs gateway luns snapshot delete <lunId> <snapshotId>

${ansi.bold}CREATE OPTIONS${ansi.reset}
  --name <name>                  Required: LUN name
  --bucket <bucket>              Required: backing PlaneFS bucket
  --size <size>                  Required: LUN size >= 16MiB (e.g. 64MiB, 10GiB, 1TiB)
  --iqn <iqn>                    Optional RFC 7143 IQN (auto-generated if omitted)
  --lun-number <0-255>           LUN number (default: 0)
  --prefix <prefix>              Bucket prefix scope (default: /)
  --block-size <512|4096>        Logical block size in bytes (default: 4096)
  --slab-size <size>             Slab flush size (default: 4MiB)
  --read-only                    Create read-only LUN
  --no-wal                       Disable local NVMe WAL requirement (read-only/advanced)
  --initiator-iqn <iqn>          Allowed initiator IQN (repeatable or comma-separated)
  --cidr <cidr>                  Allowed client CIDR (repeatable or comma-separated)
  --disabled                     Create LUN in disabled state
  --org <orgId>                  Optional organization/workspace ID

${ansi.bold}EXAMPLES${ansi.reset}
  planefs gateway luns list
  planefs gateway luns create --name pg-data --bucket db-blocks --size 50GiB --cidr 10.0.0.0/24
  planefs gateway luns snapshot lun_0123456789abcdef --name before-migration
  planefs gateway luns snapshot list lun_0123456789abcdef
  planefs gateway luns delete lun_0123456789abcdef
`);
    return;
  }

  console.log(`${ansi.bold}${ansi.cyan}planefs gateway${ansi.reset} — Manage PlaneFS Multi-Protocol Gateways (FUSE, WebDAV, NFS, SMB3, iSCSI)

${ansi.bold}USAGE${ansi.reset}
  planefs gateway <subcommand> [options]

${ansi.bold}SUBCOMMANDS${ansi.reset}
  status                         Show FUSE / WebDAV / NFS / SMB3 / iSCSI availability & active counts
  credentials [list|create|revoke]  Manage WebDAV, SMB3, iSCSI Mutual CHAP & NFS mTLS credentials
  exports [list|create|delete]   Manage NFSv3+TLS exports
  luns [list|create|delete|snapshot]  Manage iSCSI block LUNs & O(1) CoW snapshots

${ansi.bold}EXAMPLES${ansi.reset}
  planefs gateway status
  planefs gateway status --json
  planefs gateway credentials create --kind webdav --label "MacBook Finder" --bucket media-vault
  planefs gateway credentials create --kind smb --label "MacBook" --bucket media-vault
  planefs gateway exports create --name "Media" --export-path /media --bucket media-vault
  planefs gateway luns create --name vm-disk --bucket block-pool --size 20GiB
  planefs gateway luns snapshot lun_abc123 --name pre-upgrade

Run \`planefs gateway <subcommand> --help\` for detailed subcommand flags.
`);
}

async function cmdGatewayStatus(flags: Record<string, string | boolean>): Promise<void> {
  const { baseUrl, token } = resolveConnection(flags, true);
  const asJson = getBoolFlag(flags, "json");

  const resp = await apiFetch(baseUrl, "/_planefs/api/v1/gateways/summary", { token });
  if (!resp.ok) {
    throw new Error(`Failed to fetch gateway status (${resp.status}): ${await readErrorMessage(resp)}`);
  }

  const summary = (await resp.json()) as GatewaySummaryDTO;
  if (asJson) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  console.log(`${ansi.bold}${ansi.cyan}PlaneFS Multi-Protocol Gateways${ansi.reset} ${ansi.dim}(${baseUrl})${ansi.reset}`);
  console.log("");
  console.log(`  ${ansi.bold}Deployment Profile:${ansi.reset} ${formatProfileBadge(summary.deploymentProfile)}`);
  console.log(`  ${ansi.bold}S3 Endpoint:${ansi.reset}        ${summary.s3Endpoint}`);
  console.log("");

  const orderedProtocols = [...summary.protocols].sort(
    (a, b) => (GATEWAY_PROTOCOL_ORDER[a.protocol] ?? 99) - (GATEWAY_PROTOCOL_ORDER[b.protocol] ?? 99),
  );

  const rows = orderedProtocols.map((p) => {
    const portLabel =
      p.protocol === "webdav"
        ? `${ansi.green}HTTPS :${p.defaultPort ?? 443}${ansi.reset}`
        : p.defaultPort
          ? `TCP/${p.defaultPort}`
          : `${ansi.dim}HTTPS (client)${ansi.reset}`;
    const requirements = p.requiresLocalNvmeWal
      ? `${ansi.yellow}VPS/Docker + NVMe WAL${ansi.reset}`
      : p.requiresVpsOrDocker
        ? "VPS/Docker sidecar"
        : p.protocol === "webdav"
          ? `${ansi.green}Native HTTPS (zero VPS)${ansi.reset}`
          : `${ansi.green}Local client only${ansi.reset}`;
    return [
      formatProtocolName(p.protocol),
      formatGatewayAvailability(p),
      portLabel,
      requirements,
      p.transportHint,
    ];
  });

  console.log(renderTable(["PROTOCOL", "AVAILABILITY", "PORT", "REQUIREMENTS", "TRANSPORT"], rows));
  console.log("");
  console.log(`${ansi.bold}${ansi.cyan}Active Gateway Resources${ansi.reset}`);
  console.log(`  ${ansi.bold}Credentials:${ansi.reset}     ${summary.counts.credentials} active`);
  console.log(`  ${ansi.bold}NFS Exports:${ansi.reset}     ${summary.counts.nfsExports}`);
  console.log(
    `  ${ansi.bold}iSCSI LUNs:${ansi.reset}      ${summary.counts.iscsiLuns} (${summary.counts.iscsiSnapshots} CoW snapshots)`,
  );

  const hasUnavailable = orderedProtocols.some((p) => p.supported === "requires_vps_or_docker");
  if (hasUnavailable) {
    console.log("");
    console.log(
      `${ansi.dim}Tip: Native WebDAV (/_planefs/dav/<bucket>/) and client-side FUSE mounting (\`planefs mount\`) work on all deployment profiles including ${summary.deploymentProfile}.${ansi.reset}`,
    );
  }
}

async function cmdGatewayCredentials(subPositionals: string[], parsed: ParsedArgs): Promise<void> {
  const { flags, multiFlags } = parsed;
  const action = (subPositionals[0] ?? "list").toLowerCase();
  const { baseUrl, token } = resolveConnection(flags, true);
  const asJson = getBoolFlag(flags, "json");

  if (action === "list" || action === "ls") {
    const kindParam = getStringFlag(flags, "kind")?.toLowerCase();
    if (
      kindParam &&
      kindParam !== "webdav" &&
      kindParam !== "smb" &&
      kindParam !== "iscsi_chap" &&
      kindParam !== "nfs_mtls"
    ) {
      throw new Error(`Invalid --kind "${kindParam}". Expected one of: webdav, smb, iscsi_chap, nfs_mtls.`);
    }
    const includeRevoked = getBoolFlag(flags, "include-revoked");
    const params = new URLSearchParams();
    if (kindParam) params.set("kind", kindParam);
    if (includeRevoked) params.set("includeRevoked", "true");
    const qs = params.toString();

    const resp = await apiFetch(baseUrl, `/_planefs/api/v1/gateways/credentials${qs ? `?${qs}` : ""}`, { token });
    if (!resp.ok) {
      throw new Error(`Failed to list gateway credentials (${resp.status}): ${await readErrorMessage(resp)}`);
    }
    const data = (await resp.json()) as { credentials?: GatewayCredentialDTO[] };
    const credentials = data.credentials ?? [];

    if (asJson) {
      console.log(JSON.stringify(credentials, null, 2));
      return;
    }
    if (credentials.length === 0) {
      console.log(`${ansi.dim}No gateway credentials found on ${baseUrl}.${ansi.reset}`);
      return;
    }

    const rows = credentials.map((c) => [
      c.id,
      formatCredentialKind(c.kind),
      c.label,
      c.username,
      c.bucket,
      c.prefix,
      c.readOnly ? `${ansi.yellow}ro${ansi.reset}` : `${ansi.green}rw${ansi.reset}`,
      c.revokedAt
        ? `${ansi.red}revoked${ansi.reset}`
        : c.enabled
          ? `${ansi.green}active${ansi.reset}`
          : `${ansi.yellow}disabled${ansi.reset}`,
      c.allowedCidrs.length > 0 ? c.allowedCidrs.join(",") : `${ansi.dim}any${ansi.reset}`,
      c.createdAt.slice(0, 10),
    ]);

    console.log(
      renderTable(
        ["ID", "KIND", "LABEL", "USERNAME", "BUCKET", "PREFIX", "MODE", "STATUS", "CIDRS", "CREATED"],
        rows,
      ),
    );
    return;
  }

  if (action === "create" || action === "add") {
    const rawKind = getStringFlag(flags, "kind")?.toLowerCase();
    if (rawKind !== "webdav" && rawKind !== "smb" && rawKind !== "iscsi_chap" && rawKind !== "nfs_mtls") {
      throw new Error(
        `Missing or invalid \`--kind\`. Expected one of: webdav, smb, iscsi_chap, nfs_mtls. Example: planefs gateway credentials create --kind webdav --label "MacBook Finder" --bucket media-vault`,
      );
    }
    const kind = rawKind as GatewayCredentialKind;
    const label = getStringFlag(flags, "label");
    if (!label) {
      throw new Error("Missing required `--label <label>`.");
    }
    const bucket = getStringFlag(flags, "bucket");
    if (!bucket) {
      throw new Error("Missing required `--bucket <bucket>`.");
    }
    const username = getStringFlag(flags, "username");
    const prefix = getStringFlag(flags, "prefix") ?? "/";
    const readOnly = getBoolFlag(flags, "read-only");
    const allowedCidrs = getListFlag(multiFlags, ["cidr", "cidrs", "allowed-cidr", "allowed-cidrs"]);
    const certFingerprint = getFirstStringFlag(flags, [
      "cert-fingerprint",
      "cert-fingerprint-sha256",
      "fingerprint",
    ]);
    const organizationId = getFirstStringFlag(flags, ["org", "organization-id"]);
    const expiresAt = parseExpiresTimestamp(flags);

    if (kind === "nfs_mtls") {
      const normalizedFp = (certFingerprint ?? "").toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(normalizedFp)) {
        throw new Error(
          "NFS mTLS credentials require `--cert-fingerprint <64-char-hex-sha256>`.",
        );
      }
    }

    const payload: CreateGatewayCredentialInput = {
      kind,
      label,
      bucket,
      prefix,
      readOnly,
      allowedCidrs,
      ...(username ? { username } : {}),
      ...(certFingerprint ? { certFingerprintSha256: certFingerprint.toLowerCase() } : {}),
      ...(organizationId ? { ownerType: "organization", organizationId } : {}),
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    };

    const resp = await apiFetch(baseUrl, "/_planefs/api/v1/gateways/credentials", {
      method: "POST",
      token,
      body: payload,
    });
    if (!resp.ok) {
      throw new Error(`Failed to create gateway credential (${resp.status}): ${await readErrorMessage(resp)}`);
    }

    const result = (await resp.json()) as {
      credential: GatewayCredentialDTO;
      secret?: string;
      targetSecret?: string;
      initiatorSecret?: string;
    };

    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    const c = result.credential;
    console.log(`${ansi.green}✓ Gateway credential created${ansi.reset}`);
    console.log(`  ${ansi.bold}ID:${ansi.reset}       ${c.id}`);
    console.log(`  ${ansi.bold}Kind:${ansi.reset}     ${formatCredentialKind(c.kind)}`);
    console.log(`  ${ansi.bold}Label:${ansi.reset}    ${c.label}`);
    console.log(`  ${ansi.bold}Username:${ansi.reset} ${c.username}`);
    console.log(`  ${ansi.bold}Scope:${ansi.reset}    ${c.bucket}${c.prefix === "/" ? "" : ` (${c.prefix})`} [${c.readOnly ? "read-only" : "read-write"}]`);
    if (c.allowedCidrs.length > 0) {
      console.log(`  ${ansi.bold}CIDRs:${ansi.reset}    ${c.allowedCidrs.join(", ")}`);
    }
    if (c.certFingerprintSha256) {
      console.log(`  ${ansi.bold}SHA-256:${ansi.reset}  ${c.certFingerprintSha256}`);
    }
    if (c.expiresAt) {
      console.log(`  ${ansi.bold}Expires:${ansi.reset}  ${c.expiresAt}`);
    }

    if (result.secret && c.kind === "webdav") {
      const mountUrl = buildCliWebdavUrl(baseUrl, c.bucket);
      console.log("");
      console.log(
        renderBox([
          `${ansi.bold}${ansi.yellow}ONE-TIME WEBDAV PASSWORD — SAVE NOW (NEVER SHOWN AGAIN)${ansi.reset}`,
          "",
          `Mount URL: ${ansi.bold}${ansi.cyan}${mountUrl}${ansi.reset}`,
          `Username:  ${ansi.bold}${c.username}${ansi.reset}`,
          `Password:  ${ansi.bold}${ansi.green}${result.secret}${ansi.reset}`,
          `Mode:      ${c.readOnly ? `${ansi.yellow}RO (RFC 4918 Class 1)${ansi.reset}` : `${ansi.green}RW (RFC 4918 Class 2)${ansi.reset}`}`,
          "",
          `${ansi.dim}Only a pfk2-wrapped salted SHA-256 verifier is stored on the server.${ansi.reset}`,
          `${ansi.dim}Works in macOS Finder (Cmd+K), Windows Explorer (net use), davfs2, Infuse & rclone.${ansi.reset}`,
        ]),
      );
    } else if (result.secret) {
      console.log("");
      console.log(
        renderBox([
          `${ansi.bold}${ansi.yellow}ONE-TIME SMB3 PASSWORD — SAVE NOW (NEVER SHOWN AGAIN)${ansi.reset}`,
          "",
          `Username: ${ansi.bold}${c.username}${ansi.reset}`,
          `Password: ${ansi.bold}${ansi.green}${result.secret}${ansi.reset}`,
          "",
          `${ansi.dim}Only the pfk2-wrapped NT hash is stored on the server.${ansi.reset}`,
        ]),
      );
    } else if (result.initiatorSecret || result.targetSecret) {
      console.log("");
      console.log(
        renderBox([
          `${ansi.bold}${ansi.yellow}ONE-TIME iSCSI MUTUAL CHAP SECRETS — SAVE NOW (NEVER SHOWN AGAIN)${ansi.reset}`,
          "",
          `Username:         ${ansi.bold}${c.username}${ansi.reset}`,
          `Initiator Secret: ${ansi.bold}${ansi.green}${result.initiatorSecret ?? "-"}${ansi.reset}`,
          `Target Secret:    ${ansi.bold}${ansi.green}${result.targetSecret ?? "-"}${ansi.reset}`,
          "",
          `${ansi.dim}Configure both Mutual CHAP secrets on your iSCSI initiator.${ansi.reset}`,
        ]),
      );
    }
    return;
  }

  if (action === "revoke" || action === "delete" || action === "rm") {
    const credentialId = (subPositionals[1] ?? getStringFlag(flags, "id") ?? "").trim();
    if (!credentialId) {
      throw new Error(
        "Missing credential ID. Usage: `planefs gateway credentials revoke <credentialId>`.",
      );
    }

    const resp = await apiFetch(
      baseUrl,
      `/_planefs/api/v1/gateways/credentials/${encodeURIComponent(credentialId)}`,
      { method: "DELETE", token },
    );
    if (!resp.ok) {
      throw new Error(`Failed to revoke gateway credential (${resp.status}): ${await readErrorMessage(resp)}`);
    }

    const result = (await resp.json()) as { ok: boolean; id: string; revokedAt?: string };
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    console.log(
      `${ansi.green}✓ Gateway credential revoked${ansi.reset} (${result.id}${result.revokedAt ? ` at ${result.revokedAt}` : ""})`,
    );
    return;
  }

  throw new Error(
    `Unknown credentials action "${action}". Expected one of: list, create, revoke. Run \`planefs gateway credentials --help\`.`,
  );
}

async function cmdGatewayExports(subPositionals: string[], parsed: ParsedArgs): Promise<void> {
  const { flags, multiFlags } = parsed;
  const action = (subPositionals[0] ?? "list").toLowerCase();
  const { baseUrl, token } = resolveConnection(flags, true);
  const asJson = getBoolFlag(flags, "json");

  if (action === "list" || action === "ls") {
    const resp = await apiFetch(baseUrl, "/_planefs/api/v1/gateways/nfs/exports", { token });
    if (!resp.ok) {
      throw new Error(`Failed to list NFS exports (${resp.status}): ${await readErrorMessage(resp)}`);
    }
    const data = (await resp.json()) as { exports?: NfsExportDTO[] };
    const exportsList = data.exports ?? [];

    if (asJson) {
      console.log(JSON.stringify(exportsList, null, 2));
      return;
    }
    if (exportsList.length === 0) {
      console.log(`${ansi.dim}No NFS exports configured on ${baseUrl}.${ansi.reset}`);
      return;
    }

    const rows = exportsList.map((e) => [
      e.id,
      e.name,
      e.exportPath,
      e.bucket,
      e.prefix,
      e.readOnly ? `${ansi.yellow}ro${ansi.reset}` : `${ansi.green}rw${ansi.reset}`,
      e.requireTls ? `${ansi.green}TLS${ansi.reset}` : `${ansi.yellow}plain${ansi.reset}`,
      e.squashMode,
      e.enabled ? `${ansi.green}enabled${ansi.reset}` : `${ansi.dim}disabled${ansi.reset}`,
      e.allowedCidrs.length > 0 ? e.allowedCidrs.join(",") : `${ansi.dim}any${ansi.reset}`,
    ]);

    console.log(
      renderTable(
        ["ID", "NAME", "EXPORT PATH", "BUCKET", "PREFIX", "MODE", "TLS", "SQUASH", "STATUS", "CIDRS"],
        rows,
      ),
    );
    return;
  }

  if (action === "create" || action === "add") {
    const name = getStringFlag(flags, "name");
    if (!name) {
      throw new Error("Missing required `--name <name>`.");
    }
    const exportPath = getFirstStringFlag(flags, ["export-path", "path"]);
    if (!exportPath) {
      throw new Error("Missing required `--export-path </path>`.");
    }
    if (!exportPath.startsWith("/")) {
      throw new Error(`Invalid --export-path "${exportPath}": NFS export path must start with '/'.`);
    }
    const bucket = getStringFlag(flags, "bucket");
    if (!bucket) {
      throw new Error("Missing required `--bucket <bucket>`.");
    }
    const prefix = getStringFlag(flags, "prefix") ?? "/";
    const readOnly = getBoolFlag(flags, "read-only");
    const allowedCidrs = getListFlag(multiFlags, ["cidr", "cidrs", "allowed-cidr", "allowed-cidrs"]);
    const rawSquash = (getFirstStringFlag(flags, ["squash", "squash-mode"]) ?? "all_squash").toLowerCase();
    if (rawSquash !== "all_squash" && rawSquash !== "root_squash" && rawSquash !== "no_root_squash") {
      throw new Error(
        `Invalid --squash "${rawSquash}". Expected one of: all_squash, root_squash, no_root_squash.`,
      );
    }
    const squashMode = rawSquash as NfsSquashMode;

    const noTls = getBoolFlag(flags, "no-tls");
    const requireTls = noTls ? false : flags["require-tls"] === "false" ? false : true;
    const portmapCompat = getBoolFlag(flags, "portmap-compat");
    const enabled = !getBoolFlag(flags, "disabled");
    const organizationId = getFirstStringFlag(flags, ["org", "organization-id"]);

    const payload: CreateNfsExportInput = {
      name,
      exportPath,
      bucket,
      prefix,
      readOnly,
      allowedCidrs,
      squashMode,
      requireTls,
      portmapCompat,
      enabled,
      ...(organizationId ? { ownerType: "organization", organizationId } : {}),
    };

    const resp = await apiFetch(baseUrl, "/_planefs/api/v1/gateways/nfs/exports", {
      method: "POST",
      token,
      body: payload,
    });
    if (!resp.ok) {
      throw new Error(`Failed to create NFS export (${resp.status}): ${await readErrorMessage(resp)}`);
    }

    const result = (await resp.json()) as { export: NfsExportDTO };
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    const e = result.export;
    console.log(`${ansi.green}✓ NFS export created${ansi.reset}`);
    console.log(`  ${ansi.bold}ID:${ansi.reset}          ${e.id}`);
    console.log(`  ${ansi.bold}Name:${ansi.reset}        ${e.name}`);
    console.log(`  ${ansi.bold}Export Path:${ansi.reset} ${e.exportPath}`);
    console.log(`  ${ansi.bold}Scope:${ansi.reset}       ${e.bucket}${e.prefix === "/" ? "" : ` (${e.prefix})`} [${e.readOnly ? "read-only" : "read-write"}]`);
    console.log(`  ${ansi.bold}Security:${ansi.reset}    tls=${e.requireTls ? "required" : "optional"}, squash=${e.squashMode}, portmap=${e.portmapCompat ? "on" : "off"}`);
    if (e.allowedCidrs.length > 0) {
      console.log(`  ${ansi.bold}CIDRs:${ansi.reset}       ${e.allowedCidrs.join(", ")}`);
    }
    return;
  }

  if (action === "delete" || action === "rm" || action === "remove") {
    const exportId = (subPositionals[1] ?? getStringFlag(flags, "id") ?? "").trim();
    if (!exportId) {
      throw new Error("Missing NFS export ID. Usage: `planefs gateway exports delete <exportId>`.");
    }

    const resp = await apiFetch(
      baseUrl,
      `/_planefs/api/v1/gateways/nfs/exports/${encodeURIComponent(exportId)}`,
      { method: "DELETE", token },
    );
    if (!resp.ok) {
      throw new Error(`Failed to delete NFS export (${resp.status}): ${await readErrorMessage(resp)}`);
    }

    const result = (await resp.json()) as { ok: boolean; id: string };
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    console.log(`${ansi.green}✓ NFS export deleted${ansi.reset} (${result.id})`);
    return;
  }

  throw new Error(
    `Unknown exports action "${action}". Expected one of: list, create, delete. Run \`planefs gateway exports --help\`.`,
  );
}

async function cmdGatewayLuns(subPositionals: string[], parsed: ParsedArgs): Promise<void> {
  const { flags, multiFlags } = parsed;
  const action = (subPositionals[0] ?? "list").toLowerCase();
  const { baseUrl, token } = resolveConnection(flags, true);
  const asJson = getBoolFlag(flags, "json");

  if (action === "list" || action === "ls") {
    const resp = await apiFetch(baseUrl, "/_planefs/api/v1/gateways/iscsi/luns", { token });
    if (!resp.ok) {
      throw new Error(`Failed to list iSCSI LUNs (${resp.status}): ${await readErrorMessage(resp)}`);
    }
    const data = (await resp.json()) as { luns?: IscsiLunDTO[] };
    const luns = data.luns ?? [];

    if (asJson) {
      console.log(JSON.stringify(luns, null, 2));
      return;
    }
    if (luns.length === 0) {
      console.log(`${ansi.dim}No iSCSI LUNs configured on ${baseUrl}.${ansi.reset}`);
      return;
    }

    const now = Date.now();
    const rows = luns.map((l) => {
      const leaseActive = Boolean(
        l.activeInitiatorIqn && l.activeLeaseExpiresAt && Date.parse(l.activeLeaseExpiresAt) > now,
      );
      return [
        l.id,
        l.name,
        l.iqn,
        l.bucket,
        formatBytes(l.sizeBytes),
        `gen ${l.generation}`,
        l.readOnly ? `${ansi.yellow}ro${ansi.reset}` : `${ansi.green}rw${ansi.reset}`,
        l.walRequired ? `${ansi.cyan}NVMe WAL${ansi.reset}` : `${ansi.dim}off${ansi.reset}`,
        leaseActive ? `${ansi.yellow}${l.activeInitiatorIqn}${ansi.reset}` : `${ansi.dim}idle${ansi.reset}`,
        l.enabled ? `${ansi.green}enabled${ansi.reset}` : `${ansi.dim}disabled${ansi.reset}`,
      ];
    });

    console.log(
      renderTable(
        ["ID", "NAME", "IQN", "BUCKET", "SIZE", "GEN", "MODE", "WAL", "LEASE", "STATUS"],
        rows,
      ),
    );
    return;
  }

  if (action === "create" || action === "add") {
    const name = getStringFlag(flags, "name");
    if (!name) {
      throw new Error("Missing required `--name <name>`.");
    }
    const bucket = getStringFlag(flags, "bucket");
    if (!bucket) {
      throw new Error("Missing required `--bucket <bucket>`.");
    }
    const rawSize = getFirstStringFlag(flags, ["size", "size-bytes"]);
    if (!rawSize) {
      throw new Error("Missing required `--size <size>` (minimum 16MiB, e.g. `--size 20GiB`).");
    }
    const sizeBytes = parseByteSize(rawSize, "--size");
    if (sizeBytes < MIN_ISCSI_LUN_SIZE_BYTES) {
      throw new Error(
        `iSCSI LUN size (${formatBytes(sizeBytes)}) must be at least ${formatBytes(MIN_ISCSI_LUN_SIZE_BYTES)} (${MIN_ISCSI_LUN_SIZE_BYTES} bytes).`,
      );
    }

    const iqn = getStringFlag(flags, "iqn");
    const prefix = getStringFlag(flags, "prefix") ?? "/";
    const rawLunNumber = getStringFlag(flags, "lun-number");
    const lunNumber = rawLunNumber !== undefined ? Number(rawLunNumber) : 0;
    if (!Number.isInteger(lunNumber) || lunNumber < 0 || lunNumber > 255) {
      throw new Error(`Invalid --lun-number "${rawLunNumber}". Must be an integer between 0 and 255.`);
    }

    const rawBlockSize = getFirstStringFlag(flags, ["block-size", "logical-block-size"]);
    const logicalBlockSize = rawBlockSize !== undefined ? Number(rawBlockSize) : 4096;
    if (logicalBlockSize !== 512 && logicalBlockSize !== 4096) {
      throw new Error(`Invalid --block-size "${rawBlockSize}". Must be 512 or 4096.`);
    }

    const rawSlabSize = getFirstStringFlag(flags, ["slab-size", "slab-size-bytes"]);
    const slabSizeBytes = rawSlabSize !== undefined ? parseByteSize(rawSlabSize, "--slab-size") : 4 * 1024 * 1024;
    if (slabSizeBytes < 65536 || slabSizeBytes > 64 * 1024 * 1024) {
      throw new Error(`Invalid --slab-size "${rawSlabSize}". Must be between 64KiB and 64MiB.`);
    }

    const readOnly = getBoolFlag(flags, "read-only");
    const noWal = getBoolFlag(flags, "no-wal");
    const walRequiredExplicit = noWal
      ? false
      : flags["wal-required"] !== undefined
        ? getBoolFlag(flags, "wal-required")
        : undefined;
    const allowedInitiatorIqns = getListFlag(multiFlags, [
      "initiator-iqn",
      "initiator-iqns",
      "allowed-initiators",
      "allowed-initiator-iqns",
    ]);
    const allowedCidrs = getListFlag(multiFlags, ["cidr", "cidrs", "allowed-cidr", "allowed-cidrs"]);
    const enabled = !getBoolFlag(flags, "disabled");
    const organizationId = getFirstStringFlag(flags, ["org", "organization-id"]);

    const payload: CreateIscsiLunInput = {
      name,
      bucket,
      prefix,
      lunNumber,
      sizeBytes,
      logicalBlockSize,
      slabSizeBytes,
      readOnly,
      allowedInitiatorIqns,
      allowedCidrs,
      enabled,
      ...(iqn ? { iqn } : {}),
      ...(walRequiredExplicit !== undefined ? { walRequired: walRequiredExplicit } : {}),
      ...(organizationId ? { ownerType: "organization", organizationId } : {}),
    };

    const resp = await apiFetch(baseUrl, "/_planefs/api/v1/gateways/iscsi/luns", {
      method: "POST",
      token,
      body: payload,
    });
    if (!resp.ok) {
      throw new Error(`Failed to create iSCSI LUN (${resp.status}): ${await readErrorMessage(resp)}`);
    }

    const result = (await resp.json()) as { lun: IscsiLunDTO };
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    const l = result.lun;
    console.log(`${ansi.green}✓ iSCSI block LUN created${ansi.reset}`);
    console.log(`  ${ansi.bold}ID:${ansi.reset}         ${l.id}`);
    console.log(`  ${ansi.bold}Name:${ansi.reset}       ${l.name}`);
    console.log(`  ${ansi.bold}IQN:${ansi.reset}        ${l.iqn} (LUN #${l.lunNumber})`);
    console.log(`  ${ansi.bold}Scope:${ansi.reset}      ${l.bucket}${l.prefix === "/" ? "" : ` (${l.prefix})`}`);
    console.log(
      `  ${ansi.bold}Geometry:${ansi.reset}   ${formatBytes(l.sizeBytes)} (${l.logicalBlockSize}B blocks, ${formatBytes(l.slabSizeBytes)} slabs, gen ${l.generation})`,
    );
    console.log(
      `  ${ansi.bold}Policy:${ansi.reset}     ${l.readOnly ? "read-only" : "read-write"}, WAL=${l.walRequired ? "required" : "off"}`,
    );
    return;
  }

  if (action === "delete" || action === "rm" || action === "remove") {
    const lunId = (subPositionals[1] ?? getStringFlag(flags, "id") ?? "").trim();
    if (!lunId) {
      throw new Error("Missing iSCSI LUN ID. Usage: `planefs gateway luns delete <lunId>`.");
    }

    const resp = await apiFetch(
      baseUrl,
      `/_planefs/api/v1/gateways/iscsi/luns/${encodeURIComponent(lunId)}`,
      { method: "DELETE", token },
    );
    if (!resp.ok) {
      throw new Error(`Failed to delete iSCSI LUN (${resp.status}): ${await readErrorMessage(resp)}`);
    }

    const result = (await resp.json()) as { ok: boolean; id: string };
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    console.log(`${ansi.green}✓ iSCSI LUN deleted${ansi.reset} (${result.id})`);
    return;
  }

  if (action === "snapshot" || action === "snapshots") {
    const second = subPositionals[1]?.toLowerCase();
    const isList =
      action === "snapshots" ||
      second === "list" ||
      second === "ls" ||
      getBoolFlag(flags, "list");
    const isDelete = second === "delete" || second === "rm" || second === "remove";
    const isExplicitCreate = second === "create" || second === "add";

    if (isList) {
      const lunId = (
        (second === "list" || second === "ls" ? subPositionals[2] : subPositionals[1]) ??
        getFirstStringFlag(flags, ["lun", "lun-id", "id"]) ??
        ""
      ).trim();
      if (!lunId) {
        throw new Error("Missing iSCSI LUN ID. Usage: `planefs gateway luns snapshot list <lunId>`.");
      }

      const resp = await apiFetch(
        baseUrl,
        `/_planefs/api/v1/gateways/iscsi/luns/${encodeURIComponent(lunId)}/snapshots`,
        { token },
      );
      if (!resp.ok) {
        throw new Error(`Failed to list iSCSI snapshots (${resp.status}): ${await readErrorMessage(resp)}`);
      }
      const data = (await resp.json()) as { snapshots?: IscsiSnapshotDTO[] };
      const snapshots = data.snapshots ?? [];

      if (asJson) {
        console.log(JSON.stringify(snapshots, null, 2));
        return;
      }
      if (snapshots.length === 0) {
        console.log(`${ansi.dim}No snapshots found for LUN ${lunId}.${ansi.reset}`);
        return;
      }

      const rows = snapshots.map((s) => [
        s.id,
        s.name,
        `gen ${s.generation}`,
        formatBytes(s.sizeBytes),
        s.createdAt.slice(0, 19).replace("T", " "),
      ]);
      console.log(renderTable(["SNAPSHOT ID", "NAME", "GENERATION", "SIZE", "CREATED"], rows));
      return;
    }

    if (isDelete) {
      const lunId = (subPositionals[2] ?? getFirstStringFlag(flags, ["lun", "lun-id"]) ?? "").trim();
      const snapId = (subPositionals[3] ?? getFirstStringFlag(flags, ["snapshot", "snapshot-id", "id"]) ?? "").trim();
      if (!lunId || !snapId) {
        throw new Error(
          "Missing LUN ID or snapshot ID. Usage: `planefs gateway luns snapshot delete <lunId> <snapshotId>`.",
        );
      }

      const resp = await apiFetch(
        baseUrl,
        `/_planefs/api/v1/gateways/iscsi/luns/${encodeURIComponent(lunId)}/snapshots/${encodeURIComponent(snapId)}`,
        { method: "DELETE", token },
      );
      if (!resp.ok) {
        throw new Error(`Failed to delete iSCSI snapshot (${resp.status}): ${await readErrorMessage(resp)}`);
      }

      const result = (await resp.json()) as { ok: boolean; id: string };
      if (asJson) {
        console.log(JSON.stringify(result, null, 2));
        return;
      }

      console.log(`${ansi.green}✓ iSCSI snapshot deleted${ansi.reset} (${result.id})`);
      return;
    }

    // Create O(1) CoW snapshot: `planefs gateway luns snapshot <lunId> [--name <name>]`
    // or `planefs gateway luns snapshot create <lunId> [--name <name>]`
    const lunId = (
      (isExplicitCreate ? subPositionals[2] : subPositionals[1]) ??
      getFirstStringFlag(flags, ["lun", "lun-id", "id"]) ??
      ""
    ).trim();
    if (!lunId) {
      throw new Error(
        "Missing iSCSI LUN ID. Usage: `planefs gateway luns snapshot <lunId> [--name <snapName>]`.",
      );
    }

    const snapName = getStringFlag(flags, "name");
    const resp = await apiFetch(
      baseUrl,
      `/_planefs/api/v1/gateways/iscsi/luns/${encodeURIComponent(lunId)}/snapshots`,
      {
        method: "POST",
        token,
        body: snapName ? { name: snapName } : {},
      },
    );
    if (!resp.ok) {
      throw new Error(`Failed to create iSCSI snapshot (${resp.status}): ${await readErrorMessage(resp)}`);
    }

    const result = (await resp.json()) as { snapshot: IscsiSnapshotDTO; lunGeneration: number };
    if (asJson) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    const s = result.snapshot;
    console.log(`${ansi.green}✓ O(1) Copy-on-Write snapshot created${ansi.reset}`);
    console.log(`  ${ansi.bold}Snapshot ID:${ansi.reset}  ${s.id}`);
    console.log(`  ${ansi.bold}Name:${ansi.reset}         ${s.name}`);
    console.log(`  ${ansi.bold}LUN ID:${ansi.reset}       ${s.lunId}`);
    console.log(`  ${ansi.bold}Snapshot Gen:${ansi.reset} gen ${s.generation} (immutable)`);
    console.log(`  ${ansi.bold}Active LUN:${ansi.reset}   gen ${result.lunGeneration}`);
    console.log(`  ${ansi.bold}Size:${ansi.reset}         ${formatBytes(s.sizeBytes)}`);
    return;
  }

  throw new Error(
    `Unknown luns action "${action}". Expected one of: list, create, delete, snapshot. Run \`planefs gateway luns --help\`.`,
  );
}

async function cmdGateway(parsed: ParsedArgs): Promise<void> {
  const { positionals, flags } = parsed;
  const subcommand = positionals[0]?.toLowerCase();

  if (!subcommand || subcommand === "help") {
    printGatewayHelp();
    return;
  }
  if (getBoolFlag(flags, "help")) {
    printGatewayHelp(subcommand);
    return;
  }

  switch (subcommand) {
    case "status":
      await cmdGatewayStatus(flags);
      break;
    case "credentials":
    case "creds":
      await cmdGatewayCredentials(positionals.slice(1), parsed);
      break;
    case "exports":
    case "nfs":
      await cmdGatewayExports(positionals.slice(1), parsed);
      break;
    case "luns":
    case "iscsi":
      await cmdGatewayLuns(positionals.slice(1), parsed);
      break;
    default:
      throw new Error(
        `Unknown gateway subcommand "${subcommand}". Expected one of: status, credentials, exports, luns. Run \`planefs gateway --help\`.`,
      );
  }
}

async function cmdTelegram(parsed: ParsedArgs): Promise<void> {
  const { positionals, flags } = parsed;
  const sub = positionals[0]?.toLowerCase();
  if (!sub || sub === "help" || getBoolFlag(flags, "help")) {
    console.log(`${ansi.bold}planefs telegram${ansi.reset} — Telegram Bot Pool & Local Bot API Migration

${ansi.bold}SUBCOMMANDS${ansi.reset}
  planefs telegram logout-cloud        Call Telegram Cloud API logOut for all enabled bots
                                       (required once before switching to a Local Bot API Server)
`);
    return;
  }

  if (sub === "logout-cloud") {
    const { baseUrl, token } = resolveConnection(flags, true);
    const resp = await apiFetch(baseUrl, "/_planefs/api/v1/telegram/bots/logout-cloud", {
      method: "POST",
      token,
      body: {},
    });
    if (!resp.ok) {
      throw new Error(`Cloud logOut failed (${resp.status}): ${await readErrorMessage(resp)}`);
    }
    const result = (await resp.json()) as {
      ok: boolean;
      migratedCount: number;
      results: Array<{ botId: string; username: string; ok: boolean; detail: string }>;
    };
    if (getBoolFlag(flags, "json")) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    console.log(
      `${result.ok ? ansi.green : ansi.yellow}Telegram Cloud logOut complete (${result.migratedCount}/${result.results.length} bot(s))${ansi.reset}`,
    );
    for (const r of result.results) {
      const icon = r.ok ? `${ansi.green}✓${ansi.reset}` : `${ansi.red}✗${ansi.reset}`;
      console.log(`  ${icon} @${r.username} — ${r.detail}`);
    }
    return;
  }

  throw new Error(`Unknown telegram subcommand "${sub}". Expected: logout-cloud. Run \`planefs telegram --help\`.`);
}

function buildMigrationPayload(flags: Record<string, string | boolean>): Record<string, unknown> {
  const kind = getStringFlag(flags, "kind") || "rechunk";
  const bucket = getStringFlag(flags, "bucket");
  if (!bucket) {
    throw new Error("--bucket <name> is required.");
  }
  const chunkMbRaw = getStringFlag(flags, "target-chunk-mb");
  const chunkBytesRaw = getStringFlag(flags, "target-chunk-bytes");
  let targetChunkBytes: number | undefined;
  if (chunkBytesRaw) {
    const parsed = Number(chunkBytesRaw);
    if (!Number.isFinite(parsed) || parsed < 65536) throw new Error("--target-chunk-bytes must be >= 65536");
    targetChunkBytes = Math.floor(parsed);
  } else if (chunkMbRaw) {
    const mb = Number(chunkMbRaw);
    if (!Number.isFinite(mb) || mb <= 0) throw new Error("--target-chunk-mb must be a positive number (e.g. 16 or 64)");
    targetChunkBytes = Math.round(mb * 1024 * 1024);
  }
  const repRaw = getStringFlag(flags, "replication");
  const targetReplicationFactor = repRaw ? Number(repRaw) : undefined;
  const concRaw = getStringFlag(flags, "concurrency");
  const concurrency = concRaw ? Number(concRaw) : undefined;

  return {
    kind,
    bucket,
    prefix: getStringFlag(flags, "prefix") ?? "",
    ...(getStringFlag(flags, "target-pool") ? { targetPoolId: getStringFlag(flags, "target-pool") } : {}),
    ...(targetChunkBytes !== undefined ? { targetChunkBytes } : {}),
    ...(targetReplicationFactor !== undefined ? { targetReplicationFactor } : {}),
    pruneExcessReplicas: getBoolFlag(flags, "prune-excess"),
    includeNonLatestVersions: getBoolFlag(flags, "include-versions"),
    verifyAfterWrite: !getBoolFlag(flags, "no-verify"),
    switchBucketPoolOnComplete: getBoolFlag(flags, "switch-bucket-pool"),
    gcMode: getBoolFlag(flags, "immediate-gc") ? "immediate" : "deferred",
    ...(concurrency !== undefined ? { concurrency } : {}),
  };
}

function formatMb(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

function formatDurationCompact(sec: number | null | undefined): string {
  const n = Number(sec ?? 0);
  if (!Number.isFinite(n) || n <= 0) return "0s";
  const r = Math.ceil(n);
  if (r < 60) return `${r}s`;
  const m = Math.floor(r / 60);
  const s = r % 60;
  if (m < 60) return s > 0 ? `${m}m ${s}s` : `${m}m`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  return rm > 0 ? `${h}h ${rm}m` : `${h}h`;
}

async function cmdMigrate(parsed: ParsedArgs): Promise<void> {
  const { positionals, flags } = parsed;
  const sub = positionals[0]?.toLowerCase();
  if (!sub || sub === "help" || getBoolFlag(flags, "help")) {
    console.log(`${ansi.bold}planefs migrate${ansi.reset} — Built-In Storage Re-Chunking, Cross-Pool Migration, Replication Repair & Scrub

${ansi.bold}SUBCOMMANDS${ansi.reset}
  planefs migrate plan   --bucket <b> [--kind rechunk|pool_migrate|replicate_repair|verify_scrub]
                         [--prefix <p>] [--target-pool <poolId>] [--target-chunk-mb 16|64]
                         [--replication 1|2|3] [--prune-excess] [--include-versions]
  planefs migrate start  --bucket <b> [--kind ...] [--target-pool <poolId>] [--target-chunk-mb 16]
                         [--switch-bucket-pool] [--immediate-gc] [--no-verify] [--watch]
  planefs migrate list   [--status <status>] [--kind <kind>] [--bucket <b>]
  planefs migrate status <jobId>
  planefs migrate items  <jobId> [--status <status>] [--page <n>]
  planefs migrate step   <jobId> [--max-items <n>]
  planefs migrate pause  <jobId>
  planefs migrate resume <jobId>
  planefs migrate cancel <jobId>
  planefs migrate retry  <jobId>
  planefs migrate delete <jobId>

${ansi.bold}EXAMPLES${ansi.reset}
  planefs migrate plan  --bucket arr-media --kind rechunk --target-chunk-mb 16 --target-pool pool_cf_direct
  planefs migrate start --bucket arr-media --kind rechunk --target-chunk-mb 16 --target-pool pool_cf_direct --switch-bucket-pool --immediate-gc --watch
  planefs migrate start --bucket docs --kind replicate_repair --replication 2
  planefs migrate start --bucket arr-media --kind verify_scrub --watch
`);
    return;
  }

  const { baseUrl, token } = resolveConnection(flags, true);

  if (sub === "plan") {
    const body = buildMigrationPayload(flags);
    const resp = await apiFetch(baseUrl, "/_planefs/api/v1/migrations/plan", { method: "POST", token, body });
    if (!resp.ok) throw new Error(`Plan failed (${resp.status}): ${await readErrorMessage(resp)}`);
    const { plan } = (await resp.json()) as { plan: StorageMigrationPlanDTO };
    if (getBoolFlag(flags, "json")) {
      console.log(JSON.stringify(plan, null, 2));
      return;
    }
    console.log(`${ansi.bold}Storage Migration Plan (${plan.kind})${ansi.reset}`);
    console.log(`  Bucket:            ${plan.bucketName}${plan.prefix ? ` (prefix: ${plan.prefix})` : ""}`);
    console.log(`  Pool Routing:      ${plan.sourcePoolName} -> ${plan.targetPoolName} (${plan.targetTransportKind})`);
    console.log(`  Target Chunk Size: ${formatMb(plan.effectiveTargetChunkBytes)} (transport cap ${formatMb(plan.targetTransportMaxChunkBytes)})`);
    console.log(`  Replication:       ${plan.targetReplicationFactor}x`);
    console.log(`  Eligible Objects:  ${plan.eligibleObjects} (${formatMb(plan.eligibleBytes)}) · Already compliant: ${plan.alreadyCompliantObjects} · Inline skipped: ${plan.inlineSkippedObjects}`);
    console.log(`  Chunk Forecast:    ${plan.estimatedSourceChunks} source chunks -> ~${plan.estimatedTargetChunks} target chunks`);
    console.log(`  Ready to Start:    ${plan.canStart ? `${ansi.green}YES${ansi.reset}` : `${ansi.red}BLOCKED${ansi.reset}`}`);
    for (const w of plan.warnings) {
      const color = w.severity === "blocker" ? ansi.red : w.severity === "warn" ? ansi.yellow : ansi.cyan;
      console.log(`  ${color}[${w.severity.toUpperCase()}]${ansi.reset} ${w.message}`);
    }
    return;
  }

  if (sub === "start" || sub === "create") {
    const body = buildMigrationPayload(flags);
    const resp = await apiFetch(baseUrl, "/_planefs/api/v1/migrations", { method: "POST", token, body });
    if (!resp.ok) throw new Error(`Create migration failed (${resp.status}): ${await readErrorMessage(resp)}`);
    const data = (await resp.json()) as { job: StorageMigrationJobDTO; plan: StorageMigrationPlanDTO };
    if (!getBoolFlag(flags, "watch")) {
      if (getBoolFlag(flags, "json")) {
        console.log(JSON.stringify(data, null, 2));
        return;
      }
      console.log(`${ansi.green}Migration job created:${ansi.reset} ${data.job.id} (${data.job.status}) — ${data.job.totalObjects} object(s), ${formatMb(data.job.totalBytes)}`);
      return;
    }

    let current = data.job;
    let lastUpdatedAt = current.updatedAt;
    let stagnantTicks = 0;
    while (current.status === "queued" || current.status === "running") {
      // Poll live server background progress first; only issue manual /step if server isn't auto-draining (e.g. CF Free)
      if (stagnantTicks >= 2) {
        const stepResp = await apiFetch(baseUrl, `/_planefs/api/v1/migrations/${encodeURIComponent(current.id)}/step`, {
          method: "POST",
          token,
          body: { maxItems: 5 },
        });
        if (!stepResp.ok) throw new Error(`Migration step failed (${stepResp.status}): ${await readErrorMessage(stepResp)}`);
        const stepData = (await stepResp.json()) as { job: StorageMigrationJobDTO; hasMore: boolean };
        current = stepData.job;
        stagnantTicks = 0;
      } else {
        await new Promise((r) => setTimeout(r, 1500));
        const pollResp = await apiFetch(baseUrl, `/_planefs/api/v1/migrations/${encodeURIComponent(current.id)}`, { token });
        if (!pollResp.ok) throw new Error(`Poll failed (${pollResp.status}): ${await readErrorMessage(pollResp)}`);
        const polled = (await pollResp.json()) as { job: StorageMigrationJobDTO };
        current = polled.job;
        if (current.updatedAt === lastUpdatedAt) stagnantTicks++;
        else {
          lastUpdatedAt = current.updatedAt;
          stagnantTicks = 0;
        }
      }
      if (!getBoolFlag(flags, "json")) {
        const speedStr = current.bytesPerSecond > 0 ? `${formatMb(current.bytesPerSecond)}/s` : "measuring…";
        const etaStr = current.etaSeconds !== null ? `ETA ${formatDurationCompact(current.etaSeconds)}` : "ETA estimating…";
        const curStr = current.currentItemKey ? ` · ${current.currentItemKey}` : "";
        console.log(
          `  [${current.id}] ${current.status} · ${current.progressPct.toFixed(1)}% · ${current.processedObjects}/${current.totalObjects} objs · ${formatMb(current.processedBytes)}/${formatMb(current.totalBytes)} · ${speedStr} · ${etaStr}${curStr}`,
        );
      }
    }
    if (getBoolFlag(flags, "json")) {
      console.log(JSON.stringify({ job: current }, null, 2));
      return;
    }
    console.log(
      `${current.status === "completed" ? ansi.green : ansi.yellow}Finished:${ansi.reset} ${current.id} (${current.status}) · migrated=${current.migratedObjects} skipped=${current.skippedObjects} failed=${current.failedObjects} gcDeletedMessages=${current.gcDeletedMessages}`,
    );
    return;
  }

  if (sub === "list") {
    const qs = new URLSearchParams();
    if (getStringFlag(flags, "status")) qs.set("status", getStringFlag(flags, "status")!);
    if (getStringFlag(flags, "kind")) qs.set("kind", getStringFlag(flags, "kind")!);
    if (getStringFlag(flags, "bucket")) qs.set("bucket", getStringFlag(flags, "bucket")!);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    const resp = await apiFetch(baseUrl, `/_planefs/api/v1/migrations${suffix}`, { token });
    if (!resp.ok) throw new Error(`List migrations failed (${resp.status}): ${await readErrorMessage(resp)}`);
    const data = (await resp.json()) as { jobs: StorageMigrationJobDTO[] };
    if (getBoolFlag(flags, "json")) {
      console.log(JSON.stringify(data, null, 2));
      return;
    }
    if (data.jobs.length === 0) {
      console.log("No storage migration jobs found.");
      return;
    }
    for (const j of data.jobs) {
      const eta =
        j.status === "running" || j.status === "queued"
          ? j.etaSeconds !== null
            ? `ETA ${formatDurationCompact(j.etaSeconds)}`
            : "ETA …"
          : `elapsed ${formatDurationCompact(j.elapsedSeconds)}`;
      const spd = j.bytesPerSecond > 0 ? ` ${formatMb(j.bytesPerSecond)}/s` : "";
      console.log(
        `${j.id}  ${padVisible(j.kind, 16)}  ${padVisible(j.status, 21)}  ${padVisible(j.bucketName, 18)}  ${j.progressPct.toFixed(1)}% (${j.processedObjects}/${j.totalObjects})  ${formatMb(j.processedBytes)}/${formatMb(j.totalBytes)}${spd}  ${eta}`,
      );
    }
    return;
  }

  const jobId = positionals[1];
  if (!jobId) throw new Error(`Usage: planefs migrate ${sub} <jobId>`);

  if (sub === "status" || sub === "get") {
    const resp = await apiFetch(baseUrl, `/_planefs/api/v1/migrations/${encodeURIComponent(jobId)}`, { token });
    if (!resp.ok) throw new Error(`Get migration failed (${resp.status}): ${await readErrorMessage(resp)}`);
    const { job } = (await resp.json()) as { job: StorageMigrationJobDTO };
    if (getBoolFlag(flags, "json")) {
      console.log(JSON.stringify(job, null, 2));
      return;
    }
    console.log(`${ansi.bold}${job.id}${ansi.reset} (${job.kind}) — ${job.status}`);
    console.log(`  Bucket:      ${job.bucketName}${job.prefix ? `/${job.prefix}` : ""}`);
    console.log(`  Progress:    ${job.progressPct.toFixed(1)}% · ${job.processedObjects}/${job.totalObjects} objs · migrated=${job.migratedObjects} skipped=${job.skippedObjects} failed=${job.failedObjects}`);
    console.log(`  Bytes:       ${formatMb(job.processedBytes)} / ${formatMb(job.totalBytes)}${job.bytesPerSecond > 0 ? ` (${formatMb(job.bytesPerSecond)}/s)` : ""}`);
    console.log(
      `  Timing:      elapsed ${formatDurationCompact(job.elapsedSeconds)}${
        job.status === "running" || job.status === "queued"
          ? job.etaSeconds !== null
            ? ` · ETA ${formatDurationCompact(job.etaSeconds)}`
            : " · ETA estimating…"
          : ""
      }`,
    );
    if (job.currentItemKey) console.log(`  Active File: ${job.currentItemKey}`);
    console.log(`  Chunks:      replaced=${job.sourceChunksReplaced} created=${job.targetChunksCreated} · GC deleted=${job.gcDeletedChunks} chunks (${job.gcDeletedMessages} Telegram msgs)`);
    if (job.lastError) console.log(`  Last Error:  ${ansi.red}${job.lastError}${ansi.reset}`);
    return;
  }

  if (sub === "items") {
    const qs = new URLSearchParams();
    if (getStringFlag(flags, "status")) qs.set("status", getStringFlag(flags, "status")!);
    if (getStringFlag(flags, "page")) qs.set("page", getStringFlag(flags, "page")!);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    const resp = await apiFetch(baseUrl, `/_planefs/api/v1/migrations/${encodeURIComponent(jobId)}/items${suffix}`, { token });
    if (!resp.ok) throw new Error(`List migration items failed (${resp.status}): ${await readErrorMessage(resp)}`);
    const data = (await resp.json()) as { items: StorageMigrationItemDTO[] };
    if (getBoolFlag(flags, "json")) {
      console.log(JSON.stringify(data, null, 2));
      return;
    }
    for (const it of data.items) {
      console.log(
        `${padVisible(it.status, 10)}  ${padVisible(formatMb(it.sizeBytes), 10)}  ${it.sourceChunkCount}->${it.targetChunkCount} chunks  ${it.key}${it.errorMessage ? `  ${ansi.red}${it.errorMessage}${ansi.reset}` : ""}`,
      );
    }
    return;
  }

  if (sub === "step") {
    const maxItems = Number(getStringFlag(flags, "max-items") ?? 5);
    const resp = await apiFetch(baseUrl, `/_planefs/api/v1/migrations/${encodeURIComponent(jobId)}/step`, {
      method: "POST",
      token,
      body: { maxItems },
    });
    if (!resp.ok) throw new Error(`Step failed (${resp.status}): ${await readErrorMessage(resp)}`);
    const data = await resp.json();
    console.log(JSON.stringify(data, null, 2));
    return;
  }

  if (sub === "pause" || sub === "resume" || sub === "cancel" || sub === "retry") {
    const endpoint = sub === "retry" ? "retry-failed" : sub;
    const resp = await apiFetch(baseUrl, `/_planefs/api/v1/migrations/${encodeURIComponent(jobId)}/${endpoint}`, {
      method: "POST",
      token,
      body: {},
    });
    if (!resp.ok) throw new Error(`${sub} failed (${resp.status}): ${await readErrorMessage(resp)}`);
    const { job } = (await resp.json()) as { job: StorageMigrationJobDTO };
    if (getBoolFlag(flags, "json")) {
      console.log(JSON.stringify(job, null, 2));
      return;
    }
    console.log(`${ansi.green}OK:${ansi.reset} ${job.id} is now '${job.status}'.`);
    return;
  }

  if (sub === "delete") {
    const resp = await apiFetch(baseUrl, `/_planefs/api/v1/migrations/${encodeURIComponent(jobId)}`, {
      method: "DELETE",
      token,
    });
    if (!resp.ok) throw new Error(`Delete failed (${resp.status}): ${await readErrorMessage(resp)}`);
    console.log(`${ansi.green}Deleted migration job ${jobId}.${ansi.reset}`);
    return;
  }

  throw new Error(`Unknown migrate subcommand "${sub}". Run \`planefs migrate --help\`.`);
}

function printHelp(): void {
  console.log(`${ansi.bold}${ansi.cyan}planefs${ansi.reset} v${CLI_VERSION} — PlaneFS Distributed S3-over-Telegram CLI

${ansi.bold}USAGE${ansi.reset}
  planefs <command> [options]

${ansi.bold}COMMANDS${ansi.reset}
  login --url <baseUrl>                Authenticate via Better Auth RFC 8628 Device Flow
  status                               Show deployment profile, Telegram/R2 efficiency & bot health
  buckets                              List accessible buckets
  mount <bucket> <mountpoint>          Mount a bucket locally via FUSE3 or zero-kext NFSv3 loopback
  gateway <subcommand>                 Manage FUSE, WebDAV, NFSv3+TLS, SMB3 & iSCSI gateways:
    gateway status                       Show protocol availability matrix & active resource counts
    gateway credentials [list|create|revoke]  Manage WebDAV, SMB3, iSCSI Mutual CHAP & NFS mTLS credentials
    gateway exports [list|create|delete] Manage NFSv3+TLS exports
    gateway luns [list|create|delete|snapshot] Manage iSCSI block LUNs & O(1) CoW snapshots
  telegram logout-cloud                Log out enabled bots from api.telegram.org (Local Bot API migration)
  migrate <plan|start|list|status|...> Built-in re-chunking, cross-pool migration, replication repair & scrub
  export-meta --out <file.json>        Export portable metadata snapshot (CF <-> Docker migration)
  import-meta --in <file.json>         Import metadata snapshot without re-uploading Telegram blobs
  snapshot                             Trigger an encrypted manifest snapshot pinned to Telegram

${ansi.bold}GLOBAL OPTIONS${ansi.reset}
  --url, -u <baseUrl>                  Override PlaneFS base URL (or set PLANEFS_URL)
  --token, -t <bearer>                 Override Bearer token (or set PLANEFS_TOKEN)
  --json, -j                           Output raw JSON (status, buckets, mount --dry-run, gateway, snapshot)
  --help, -h                           Show this help message (or subcommand help)
  --version, -v                        Show CLI version

${ansi.bold}EXAMPLES${ansi.reset}
  planefs login --url https://storage.example.com
  planefs status
  planefs buckets
  planefs mount media-vault ~/mnt/media --backend auto --cache-mode full
  planefs mount media-vault /tmp/planefs-test --url http://localhost:9000 --token pfs_demo --dry-run --json
  planefs gateway status
  planefs gateway credentials create --kind webdav --label "MacBook Finder" --bucket media-vault
  planefs gateway credentials create --kind smb --label "Studio Mac" --bucket media-vault
  planefs gateway exports create --name "Media" --export-path /media --bucket media-vault --cidr 10.0.0.0/24
  planefs gateway luns create --name pg-data --bucket db-blocks --size 50GiB
  planefs gateway luns snapshot lun_0123456789abcdef --name pre-upgrade
  planefs export-meta --out planefs-backup.json
  planefs import-meta --in planefs-backup.json --url https://new-host.example.com
  planefs snapshot
`);
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  const { command, flags } = parsed;

  if (getBoolFlag(flags, "version") || command === "version") {
    console.log(`planefs v${CLI_VERSION}`);
    return;
  }
  if (!command || command === "help") {
    printHelp();
    return;
  }
  if (getBoolFlag(flags, "help") && command !== "mount" && command !== "gateway" && command !== "telegram" && command !== "migrate") {
    printHelp();
    return;
  }

  switch (command) {
    case "login":
      await cmdLogin(flags);
      break;
    case "status":
      await cmdStatus(flags);
      break;
    case "buckets":
      await cmdBuckets(flags);
      break;
    case "mount":
      await cmdMount(parsed);
      break;
    case "gateway":
      await cmdGateway(parsed);
      break;
    case "telegram":
      await cmdTelegram(parsed);
      break;
    case "migrate":
      await cmdMigrate(parsed);
      break;
    case "export-meta":
      await cmdExportMeta(flags);
      break;
    case "import-meta":
      await cmdImportMeta(flags);
      break;
    case "snapshot":
      await cmdSnapshot(flags);
      break;
    default:
      throw new Error(`Unknown command "${command}". Run \`planefs --help\` for usage.`);
  }
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`${ansi.red}Error:${ansi.reset} ${msg}`);
  process.exit(1);
});
