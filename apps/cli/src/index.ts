#!/usr/bin/env bun
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import type { OverviewMetricsDTO, SystemStatusDTO } from "@planefs/contracts";

const CLI_VERSION = "0.1.0";
const DEFAULT_CLIENT_ID = "planefs-cli";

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
}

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
};

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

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
        flags[body.slice(0, eqIdx)] = body.slice(eqIdx + 1);
      } else {
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("-")) {
          flags[body] = next;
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
      if (key === "help" || key === "version" || key === "json") {
        flags[key] = true;
      } else {
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("-")) {
          flags[key] = next;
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
  return { command, positionals, flags };
}

function getStringFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const val = flags[key];
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : undefined;
}

function getBoolFlag(flags: Record<string, string | boolean>, key: string): boolean {
  return flags[key] === true || flags[key] === "true";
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

function resolveConnection(flags: Record<string, string | boolean>, requireAuth: boolean): {
  baseUrl: string;
  token: string | null;
} {
  const creds = loadCredentials();
  const rawUrl = getStringFlag(flags, "url") ?? process.env.PLANEFS_URL ?? creds?.baseUrl;
  if (!rawUrl) {
    throw new Error(
      "No PlaneFS endpoint configured. Run `planefs login --url https://your-planefs.example.com` or pass `--url`.",
    );
  }
  const token = getStringFlag(flags, "token") ?? process.env.PLANEFS_TOKEN ?? creds?.accessToken ?? null;
  if (requireAuth && !token) {
    throw new Error(
      "Authentication required. Run `planefs login --url <baseUrl>` or pass `--token <bearer>`.",
    );
  }
  return { baseUrl: normalizeBaseUrl(rawUrl), token };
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
  const width = Math.max(...lines.map((l) => l.length), 36);
  const top = `┌${"─".repeat(width + 2)}┐`;
  const bottom = `└${"─".repeat(width + 2)}┘`;
  const body = lines.map((l) => `│ ${l.padEnd(width, " ")} │`).join("\n");
  return `${top}\n${body}\n${bottom}`;
}

function renderTable(headers: string[], rows: string[][]): string {
  const widths = headers.map((h, col) =>
    Math.max(h.length, ...rows.map((r) => (r[col] ?? "").length)),
  );
  const headerLine = headers.map((h, i) => h.padEnd(widths[i]!, " ")).join("  ");
  const sepLine = widths.map((w) => "─".repeat(w)).join("  ");
  const bodyLines = rows.map((r) =>
    headers.map((_, i) => (r[i] ?? "").padEnd(widths[i]!, " ")).join("  "),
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

function printHelp(): void {
  console.log(`${ansi.bold}${ansi.cyan}planefs${ansi.reset} v${CLI_VERSION} — PlaneFS Distributed S3-over-Telegram CLI

${ansi.bold}USAGE${ansi.reset}
  planefs <command> [options]

${ansi.bold}COMMANDS${ansi.reset}
  login --url <baseUrl>             Authenticate via Better Auth RFC 8628 Device Flow
  status                            Show deployment profile, Telegram/R2 efficiency & bot health
  buckets                           List accessible buckets
  export-meta --out <file.json>     Export portable metadata snapshot (CF <-> Docker migration)
  import-meta --in <file.json>      Import metadata snapshot without re-uploading Telegram blobs
  snapshot                          Trigger an encrypted manifest snapshot pinned to Telegram

${ansi.bold}GLOBAL OPTIONS${ansi.reset}
  --url, -u <baseUrl>               Override PlaneFS base URL (or set PLANEFS_URL)
  --token, -t <bearer>              Override Bearer token (or set PLANEFS_TOKEN)
  --json, -j                        Output raw JSON (status, buckets, snapshot)
  --help, -h                        Show this help message
  --version, -v                     Show CLI version

${ansi.bold}EXAMPLES${ansi.reset}
  planefs login --url https://storage.example.com
  planefs status
  planefs buckets
  planefs export-meta --out planefs-backup.json
  planefs import-meta --in planefs-backup.json --url https://new-host.example.com
  planefs snapshot
`);
}

async function main(): Promise<void> {
  const { command, flags } = parseArgs(process.argv.slice(2));

  if (getBoolFlag(flags, "version") || command === "version") {
    console.log(`planefs v${CLI_VERSION}`);
    return;
  }
  if (!command || command === "help" || getBoolFlag(flags, "help")) {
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
