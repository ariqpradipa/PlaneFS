export function formatBytes(bytes: number | null | undefined, decimals = 1): string {
  const n = Number(bytes ?? 0);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(n) / Math.log(k)));
  const val = n / Math.pow(k, i);
  return `${val.toFixed(i === 0 ? 0 : decimals)} ${sizes[i]}`;
}

export function formatBytesShort(bytes: number): string {
  if (bytes <= 0) return "0B";
  const k = 1024;
  const units = ["B", "K", "M", "G", "T"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
  return `${(bytes / Math.pow(k, i)).toFixed(i === 0 ? 0 : 1)}${units[i]}`;
}

export function formatDate(value: string | number | Date | null | undefined): string {
  if (!value) return "—";
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatRelativeTime(value: string | number | Date | null | undefined): string {
  if (!value) return "Never";
  const d = value instanceof Date ? value : new Date(value);
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
  if (Number.isNaN(diffSec)) return "—";
  if (diffSec < 5) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  const days = Math.floor(hr / 24);
  if (days < 30) return `${days}d ago`;
  return d.toLocaleDateString();
}

export function formatRatio(ratio: number): string {
  if (!Number.isFinite(ratio) || ratio <= 0) return "0x";
  if (ratio >= 500) return "∞ (Pure Telegram)";
  return `${ratio.toFixed(1)}x`;
}

export function formatDurationSec(sec: number | null | undefined): string {
  const n = Number(sec ?? 0);
  if (!Number.isFinite(n) || n <= 0) return "0s";
  if (n < 1) return "< 1s";
  const rounded = Math.ceil(n);
  if (rounded < 60) return `${rounded}s`;
  const m = Math.floor(rounded / 60);
  const s = rounded % 60;
  if (m < 60) return s > 0 ? `${m}m ${s}s` : `${m}m`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  if (h < 24) return remM > 0 ? `${h}h ${remM}m` : `${h}h`;
  const d = Math.floor(h / 24);
  const remH = h % 24;
  return remH > 0 ? `${d}d ${remH}h` : `${d}d`;
}

export function formatEtaClock(timestampMs: number | null | undefined): string {
  if (!timestampMs || !Number.isFinite(timestampMs)) return "";
  const d = new Date(timestampMs);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export type FileCategory = "image" | "video" | "audio" | "pdf" | "code" | "archive" | "document" | "other";

export function getFileCategory(key: string, contentType?: string): FileCategory {
  const ct = (contentType || "").toLowerCase();
  const ext = key.split(".").pop()?.toLowerCase() ?? "";

  if (
    ct.startsWith("image/") ||
    [
      "png",
      "apng",
      "jpg",
      "jpeg",
      "jpe",
      "jfif",
      "gif",
      "webp",
      "svg",
      "svgz",
      "avif",
      "ico",
      "bmp",
      "tif",
      "tiff",
      "heic",
      "heif",
      "jxl",
      "psd",
      "dng",
      "cr2",
      "cr3",
      "nef",
      "arw",
      "raf",
      "orf",
    ].includes(ext)
  ) {
    return "image";
  }
  if (
    ct.startsWith("video/") ||
    ct.includes("mpegurl") ||
    ct.includes("dash+xml") ||
    ["mp4", "m4v", "webm", "mov", "mkv", "avi", "ts", "m2ts", "m4s", "m3u8", "mpd", "ogv"].includes(ext)
  ) {
    return "video";
  }
  if (
    ct.startsWith("audio/") ||
    ["mp3", "wav", "ogg", "oga", "flac", "m4a", "aac", "opus", "weba", "aiff", "alac", "wma"].includes(ext)
  ) {
    return "audio";
  }
  if (ct === "application/pdf" || ext === "pdf") {
    return "pdf";
  }
  if (
    ct.startsWith("text/") ||
    ct.includes("json") ||
    ct.includes("xml") ||
    ct.includes("yaml") ||
    ct.includes("javascript") ||
    [
      "txt",
      "md",
      "json",
      "yaml",
      "yml",
      "toml",
      "ts",
      "tsx",
      "js",
      "jsx",
      "rs",
      "py",
      "go",
      "sh",
      "sql",
      "css",
      "html",
      "xml",
      "csv",
      "log",
      "env",
      "ini",
    ].includes(ext)
  ) {
    return "code";
  }
  if (["zip", "tar", "gz", "tgz", "7z", "rar", "zst", "bz2", "xz"].includes(ext)) {
    return "archive";
  }
  if (["doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt"].includes(ext)) {
    return "document";
  }
  return "other";
}

export function validateBucketName(name: string): string | null {
  if (!name) return "Bucket name is required";
  if (name.length < 3 || name.length > 63) return "Must be between 3 and 63 characters";
  if (!/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(name)) {
    return "Lowercase letters, numbers, hyphens, and dots only (must start & end with alphanumeric)";
  }
  if (name.includes("..")) return "Cannot contain consecutive periods";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(name)) return "Cannot be formatted as an IP address";
  return null;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const el = document.createElement("textarea");
      el.value = text;
      el.style.position = "fixed";
      el.style.opacity = "0";
      document.body.appendChild(el);
      el.select();
      document.execCommand("copy");
      document.body.removeChild(el);
      return true;
    } catch {
      return false;
    }
  }
}

export function isSelfHostedProfile(profile: string): boolean {
  return profile === "docker" || profile === "systemd";
}

export function deploymentProfileLabel(profile: string): string {
  switch (profile) {
    case "cloudflare-free":
      return "Cloudflare Free";
    case "cloudflare-free-r2":
      return "CF Free + Micro-R2";
    case "cloudflare-free-vps":
      return "CF Free + VPS Engine";
    case "cloudflare-paid":
      return "Cloudflare Paid";
    case "docker":
      return "Self-Hosted Docker";
    case "systemd":
      return "Self-Hosted (systemd)";
    default:
      return profile;
  }
}

export function cacheTierLabels(profile: string, databaseDialect: "sqlite" | "pg" = "sqlite") {
  if (isSelfHostedProfile(profile)) {
    const dbName = databaseDialect === "pg" ? "PostgreSQL" : "SQLite";
    return {
      isSelfHosted: true,
      dbName,
      short: "Local Cache",
      compactBadge: "Cache",
      hotBadge: "Local Hot",
      hotChunkBadge: "Local Cache + TG",
      title: "Local Cache",
      footprint: "Local Disk Cache Footprint",
      egressLabel: "Local Cache Egress",
      shareLabel: "Local Cache Share",
      maxShareLabel: "Max Local Cache Share (GiB)",
      tabLabel: "Deployment & Local Cache",
      controlsTitle: `Local Disk Cache & ${dbName} Controls`,
      controlsDesc: `Keep hot Telegram chunks in the local bounded LRU cache alongside ${dbName} inline storage under a hard byte cap.`,
      enableLabel: "Enable Local Disk Hot Cache",
      readyLabel: `Local LRU disk cache + ${dbName} ready`,
      unavailableLabel: "Local cache disabled",
      capHint: "Hard Local Cache Cap (0 – 9.5 GB)",
      purgeButton: "Purge Local Cache",
      purgeTitle: "Purge entire Local Disk Cache?",
      purgeDesc:
        "Clears all cached hot chunks from local disk to reclaim space. No object data is lost — chunks remain safely stored in Telegram and will re-warm on demand.",
      overviewSubtitle: `Live Telegram chunk storage, ${dbName} + local disk cache amplification, and bot fleet health.`,
      trafficSubtitle: "Ingress bytes vs Telegram origin egress & local disk hot-cache egress",
      adminSubtitle: `Manage instance users, invitations, local disk cache & ${dbName} settings, Rust processors, and audit logs.`,
      runtimeDesc: `Detected automatically from self-hosted ${profile === "systemd" ? "systemd / bare-metal" : "Docker"} runtime environment.`,
      wizardSubtitle: `Configure access policy, Telegram storage pool, local ${dbName} / disk cache, and initial S3 bucket.`,
      wizardStepTitle: "3. Local Disk Cache & PFENC1 Encryption",
      wizardStepDesc: `Accelerate Telegram chunk reads with bounded local disk LRU caching, ${dbName} inline storage for small files, and per-chunk AES-256-GCM encryption.`,
      wizardToggleTitle: "Local Disk Hot Cache Acceleration",
      wizardDetectedDesc: `Local disk LRU cache + ${dbName} inline storage detected on this self-hosted instance.`,
      wizardDisabledDesc: `Local disk cache disabled — PlaneFS will run in Pure Telegram + ${dbName} Inline mode.`,
      wizardSummaryLabel: "Local Disk Cache",
      coverageTitle: "Local Hot Cache Coverage",
      coverageSuffix: "chunks cached locally",
      authBlurb: "bounded local disk caching",
    };
  }
  return {
    isSelfHosted: false,
    dbName: "D1",
    short: "R2 Cached",
    compactBadge: "R2",
    hotBadge: "R2 Hot",
    hotChunkBadge: "R2 Hot + TG",
    title: "Micro-R2 Cache",
    footprint: "R2 Micro-Cache Footprint",
    egressLabel: "R2 Cache Egress",
    shareLabel: "R2 Hot Cache Share",
    maxShareLabel: "Max R2 Cache Share (GiB)",
    tabLabel: "Deployment & R2 Cache",
    controlsTitle: "R2 Micro-Cache Controls",
    controlsDesc:
      "Keep hot Telegram chunks in Cloudflare R2 under a hard byte cap to remain $0/mo on the 10 GB free tier.",
    enableLabel: "Enable R2 Micro-Cache",
    readyLabel: "R2 binding ready",
    unavailableLabel: "No R2 binding attached",
    capHint: "Hard Storage Cap (stays safely under 10 GB free)",
    purgeButton: "Purge R2 Cache",
    purgeTitle: "Purge entire R2 Micro-Cache?",
    purgeDesc:
      "Clears all cached hot chunks from Cloudflare R2 to reclaim space. No object data is lost — chunks remain safely stored in Telegram and will re-warm on demand.",
    overviewSubtitle: "Live Telegram chunk storage, Micro-R2 cache amplification, and bot fleet health.",
    trafficSubtitle: "Ingress bytes vs Telegram origin egress & Micro-R2 hot egress",
    adminSubtitle: "Manage instance users, invitations, R2 Micro-Cache caps, external VPS Rust processors, and audit logs.",
    runtimeDesc: "Detected automatically from Cloudflare Worker bindings or self-hosted runtime environment.",
    wizardSubtitle: "Configure access policy, Telegram storage pool, Micro-R2 cache, and initial S3 bucket.",
    wizardStepTitle: "3. Micro-R2 Hot Cache & PFENC1 Encryption",
    wizardStepDesc:
      "Amplify Cloudflare R2's free 10 GB tier into terabytes of Telegram storage with hot-chunk LRU caching and per-chunk AES-256-GCM encryption.",
    wizardToggleTitle: "R2 Micro-Cache Acceleration",
    wizardDetectedDesc: "Cloudflare R2 binding detected on this instance.",
    wizardDisabledDesc: "No R2 binding detected — PlaneFS will run in Pure Telegram + D1 Inline mode.",
    wizardSummaryLabel: "Micro-R2 Cache",
    coverageTitle: "Micro-R2 Hot Cache Coverage",
    coverageSuffix: "chunks hot in R2",
    authBlurb: "bounded Micro-R2 caching",
  };
}
