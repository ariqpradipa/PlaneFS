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

export function formatDurationSec(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return "0s";
  if (sec < 60) return `${Math.ceil(sec)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.ceil(sec % 60);
  return `${m}m ${s}s`;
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
    default:
      return profile;
  }
}
