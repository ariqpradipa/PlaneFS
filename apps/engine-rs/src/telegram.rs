//! Streaming Telegram Bot API / Local Bot API & In-Memory Chunk Processor.

use bytes::Bytes;
use reqwest::multipart;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::RwLock;

const FILE_PATH_CACHE_TTL: Duration = Duration::from_secs(45 * 60);
pub const PUBLIC_BOT_API_MAX_CHUNK_BYTES: usize = 16 * 1024 * 1024;
pub const PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT: usize = 20 * 1024 * 1024;
pub const DEFAULT_LOCAL_BOT_API_CHUNK_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_LOCAL_MEDIA_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap keeps 30 GB VPS safe
pub const DEFAULT_LOCAL_MEDIA_CACHE_MAX_AGE_SECS: u64 = 15 * 60; // 15 minutes

const SAFE_BOT_MEDIA_SUBDIRS: &[&str] = &[
    "documents",
    "temp",
    "videos",
    "photos",
    "audio",
    "voice",
    "animations",
    "stickers",
    "video_notes",
    "thumbnails",
];

const SAFE_ROOT_TEMP_SUBDIRS: &[&str] = &["tmp", "temp"];

/// Returns `true` ONLY when `canon_file` is an ephemeral media/temp file strictly inside `canon_root`:
///   - `<root>/tmp/<file...>` or `<root>/temp/<file...>` (depth >= 2), OR
///   - `<root>/<bot_dir>/<safe_media_subdir>/<file...>` (depth >= 3).
///
/// NEVER matches TDLib session databases (`td.binlog`, `db.sqlite*`) directly under `<root>/<bot_dir>/`.
pub fn is_safe_ephemeral_telegram_media_path(canon_root: &Path, canon_file: &Path) -> bool {
    let Ok(rel) = canon_file.strip_prefix(canon_root) else {
        return false;
    };
    let mut parts: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => parts.push(os.to_string_lossy().to_ascii_lowercase()),
            _ => return false,
        }
    }
    if parts.len() >= 2 && SAFE_ROOT_TEMP_SUBDIRS.contains(&parts[0].as_str()) {
        return true;
    }
    if parts.len() >= 3 && SAFE_BOT_MEDIA_SUBDIRS.contains(&parts[1].as_str()) {
        return true;
    }
    false
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalCachePruneReport {
    pub deleted_files: usize,
    pub freed_bytes: u64,
    pub remaining_bytes: u64,
}

/// Returns true when `api_base` points at Telegram's public Cloud Bot API (`api.telegram.org`).
pub fn is_public_telegram_api_base(api_base: &str) -> bool {
    let trimmed = api_base.trim();
    if trimmed.is_empty() {
        return true;
    }
    match url::Url::parse(trimmed) {
        Ok(parsed) => match parsed.host_str() {
            Some(host) => {
                let h = host.to_ascii_lowercase();
                h == "api.telegram.org" || h.ends_with(".api.telegram.org")
            }
            None => true,
        },
        Err(_) => trimmed.to_ascii_lowercase().contains("api.telegram.org"),
    }
}

/// Parses colon-separated allowlisted local directories for `telegram-bot-api --local` disk reads.
pub fn parse_local_files_dirs_from_env() -> Vec<PathBuf> {
    if let Ok(raw) = std::env::var("TELEGRAM_LOCAL_FILES_DIR") {
        let dirs: Vec<PathBuf> = raw
            .split(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        if !dirs.is_empty() {
            return dirs;
        }
    }
    vec![
        PathBuf::from("/var/lib/planefs/telegram-bot-api"),
        PathBuf::from("/var/lib/telegram-bot-api"),
        PathBuf::from("/tmp/telegram-bot-api"),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineMode {
    Telegram,
    Memory,
}

impl EngineMode {
    pub fn from_env() -> Self {
        match std::env::var("PLANEFS_ENGINE_MODE")
            .unwrap_or_else(|_| "telegram".to_string())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "memory" | "mem" | "test" => Self::Memory,
            _ => Self::Telegram,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadedChunkReceipt {
    pub message_id: i64,
    pub file_id: String,
    pub file_unique_id: String,
    pub dc_id: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotProbeResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    pub start: usize,
    pub end_inclusive: usize,
}

#[derive(Debug, Clone)]
pub struct DownloadedChunk {
    pub bytes: Bytes,
    pub total_size: usize,
    pub range: Option<ByteRange>,
}

#[derive(Debug)]
pub enum TelegramError {
    BadRequest(String),
    NotFound(String),
    RangeNotSatisfiable { total_size: usize },
    FloodWait { retry_after: u64, message: String },
    Upstream(String),
}

#[derive(Debug, Clone)]
struct MemoryChunkRecord {
    data: Bytes,
    file_id: String,
}

#[derive(Debug, Clone)]
struct CachedFilePath {
    file_path: String,
    expires_at: Instant,
}

pub struct TelegramEngine {
    mode: EngineMode,
    api_base: String,
    is_local_bot_api: bool,
    local_files_dirs: Vec<PathBuf>,
    http: reqwest::Client,
    mem_store: RwLock<HashMap<(String, i64), MemoryChunkRecord>>,
    mem_seq: AtomicI64,
    /// Maps `(chat_id, message_id)` -> `file_id` for chunks uploaded via this engine instance.
    message_file_ids: RwLock<HashMap<(String, i64), String>>,
    /// Maps `(bot_token_hash, file_id)` -> cached Telegram `file_path`.
    file_path_cache: RwLock<HashMap<(String, String), CachedFilePath>>,
}

#[derive(Debug, Deserialize)]
struct TgEnvelope<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<u16>,
    description: Option<String>,
    parameters: Option<TgErrorParams>,
}

#[derive(Debug, Deserialize)]
struct TgErrorParams {
    retry_after: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct TgSendDocumentResult {
    message_id: i64,
    document: Option<TgDocument>,
}

#[derive(Debug, Deserialize)]
struct TgDocument {
    file_id: String,
    file_unique_id: String,
}

#[derive(Debug, Deserialize)]
struct TgFileResult {
    file_path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TgBotUser {
    id: i64,
    username: Option<String>,
    first_name: Option<String>,
}

impl TelegramEngine {
    pub fn new(mode: EngineMode, api_base: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .expect("reqwest client");
        let normalized_base = api_base.trim_end_matches('/').to_string();
        let is_local_bot_api = !is_public_telegram_api_base(&normalized_base);
        Self {
            mode,
            api_base: normalized_base,
            is_local_bot_api,
            local_files_dirs: parse_local_files_dirs_from_env(),
            http,
            mem_store: RwLock::new(HashMap::new()),
            mem_seq: AtomicI64::new(1000),
            message_file_ids: RwLock::new(HashMap::new()),
            file_path_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_local_files_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.local_files_dirs = dirs;
        self
    }

    pub fn mode(&self) -> EngineMode {
        self.mode
    }

    pub fn is_local_bot_api(&self) -> bool {
        self.is_local_bot_api
    }

    pub fn effective_max_chunk_bytes(&self, max_body_bytes: usize, requested: Option<usize>) -> usize {
        if !self.is_local_bot_api {
            let cap = PUBLIC_BOT_API_MAX_CHUNK_BYTES;
            return requested
                .map(|r| r.clamp(64 * 1024, cap))
                .unwrap_or(cap);
        }
        let safe_ceiling = ((max_body_bytes as f64) * 0.95) as usize;
        let ceiling = safe_ceiling.clamp(PUBLIC_BOT_API_MAX_CHUNK_BYTES, 512 * 1024 * 1024);
        requested
            .unwrap_or(DEFAULT_LOCAL_BOT_API_CHUNK_BYTES)
            .clamp(64 * 1024, ceiling)
    }

    pub async fn upload_chunk(
        &self,
        bot_token: &str,
        chat_id: &str,
        filename: &str,
        data: Bytes,
    ) -> Result<UploadedChunkReceipt, TelegramError> {
        if bot_token.trim().is_empty() {
            return Err(TelegramError::BadRequest(
                "Missing x-planefs-bot-token header".to_string(),
            ));
        }
        if chat_id.trim().is_empty() {
            return Err(TelegramError::BadRequest(
                "Missing x-planefs-chat-id header".to_string(),
            ));
        }

        if self.mode == EngineMode::Memory {
            let msg_id = self.mem_seq.fetch_add(1, Ordering::Relaxed);
            let digest = hex::encode(Sha256::digest(&data));
            let file_id = format!("mem_fid_{}_{}", msg_id, &digest[..12]);
            let file_unique_id = format!("mem_uid_{}", &digest[..16]);

            let mut store = self.mem_store.write().await;
            store.insert(
                (chat_id.to_string(), msg_id),
                MemoryChunkRecord {
                    data,
                    file_id: file_id.clone(),
                },
            );
            drop(store);

            let mut map = self.message_file_ids.write().await;
            map.insert((chat_id.to_string(), msg_id), file_id.clone());

            return Ok(UploadedChunkReceipt {
                message_id: msg_id,
                file_id,
                file_unique_id,
                dc_id: 0,
            });
        }

        if !self.is_local_bot_api && data.len() > PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT {
            return Err(TelegramError::BadRequest(format!(
                "Chunk size ({} bytes) exceeds Telegram public Bot API 20 MiB getFile download limit; cap chunk size to 16 MiB or configure a Local Telegram Bot API Server via TELEGRAM_API_BASE.",
                data.len()
            )));
        }

        let safe_name = if filename.trim().is_empty() {
            "chunk.bin".to_string()
        } else {
            filename.to_string()
        };

        let part = multipart::Part::bytes(data.to_vec())
            .file_name(safe_name)
            .mime_str("application/octet-stream")
            .map_err(|e| TelegramError::Upstream(e.to_string()))?;

        let form = multipart::Form::new()
            .text("chat_id", chat_id.to_string())
            .text("disable_notification", "true")
            .part("document", part);

        let url = format!("{}/bot{}/sendDocument", self.api_base, bot_token);
        let resp = self
            .http
            .post(&url)
            .multipart(form)
            .send()
            .await
            .map_err(|e| TelegramError::Upstream(format!("sendDocument request failed: {e}")))?;

        let status = resp.status();
        let retry_header = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        let payload: TgEnvelope<TgSendDocumentResult> = resp
            .json()
            .await
            .map_err(|e| TelegramError::Upstream(format!("invalid Telegram JSON: {e}")))?;

        if !status.is_success() || !payload.ok {
            return Err(map_tg_error(status.as_u16(), retry_header, &payload));
        }

        let result = payload
            .result
            .ok_or_else(|| TelegramError::Upstream("missing sendDocument result".to_string()))?;
        let doc = result.document.ok_or_else(|| {
            TelegramError::Upstream("Telegram sendDocument did not return document".to_string())
        })?;

        let mut map = self.message_file_ids.write().await;
        map.insert((chat_id.to_string(), result.message_id), doc.file_id.clone());

        Ok(UploadedChunkReceipt {
            message_id: result.message_id,
            file_id: doc.file_id,
            file_unique_id: doc.file_unique_id,
            dc_id: 2,
        })
    }

    pub async fn download_chunk(
        &self,
        bot_token: &str,
        chat_id: &str,
        message_id: i64,
        file_id_header: Option<&str>,
        range_header: Option<&str>,
    ) -> Result<DownloadedChunk, TelegramError> {
        self.download_chunk_with_options(
            bot_token,
            chat_id,
            message_id,
            file_id_header,
            range_header,
            false,
        )
        .await
    }

    pub async fn download_chunk_with_options(
        &self,
        bot_token: &str,
        chat_id: &str,
        message_id: i64,
        file_id_header: Option<&str>,
        range_header: Option<&str>,
        ephemeral_local_read: bool,
    ) -> Result<DownloadedChunk, TelegramError> {
        if self.mode == EngineMode::Memory {
            let store = self.mem_store.read().await;
            let rec = store
                .get(&(chat_id.to_string(), message_id))
                .ok_or_else(|| {
                    TelegramError::NotFound(format!(
                        "Chunk ({chat_id}, {message_id}) not found in memory engine"
                    ))
                })?;

            // Optional file_id sanity check if supplied and non-empty
            let _ = (&rec.file_id, file_id_header);
            return slice_chunk_response(rec.data.clone(), range_header);
        }

        if bot_token.trim().is_empty() {
            return Err(TelegramError::BadRequest(
                "Missing x-planefs-bot-token header".to_string(),
            ));
        }

        let file_id = match file_id_header.filter(|s| !s.trim().is_empty()) {
            Some(fid) => fid.to_string(),
            None => {
                let map = self.message_file_ids.read().await;
                map.get(&(chat_id.to_string(), message_id))
                    .cloned()
                    .ok_or_else(|| {
                        TelegramError::BadRequest(
                            "Missing x-planefs-file-id header for Telegram chunk download"
                                .to_string(),
                        )
                    })?
            }
        };

        let mut file_path = self
            .resolve_file_path_opts(bot_token, &file_id, false, !ephemeral_local_read)
            .await?;

        // Fast O(1)-RAM local disk path for `telegram-bot-api --local` (returns absolute file_path on disk!)
        if self.is_local_bot_api && file_path.starts_with('/') {
            if let Some(local_chunk) = self.try_read_local_file(&file_path, range_header).await? {
                if ephemeral_local_read {
                    let _ = self.delete_ephemeral_local_file(&file_path).await;
                    self.invalidate_cached_file_path(bot_token, &file_id).await;
                }
                return Ok(local_chunk);
            }
            // Cached path may have been pruned; force a fresh getFile once so TDLib downloads it to disk
            let fresh_path = self
                .resolve_file_path_opts(bot_token, &file_id, true, !ephemeral_local_read)
                .await?;
            file_path = fresh_path;
            if file_path.starts_with('/') {
                if let Some(local_chunk) = self.try_read_local_file(&file_path, range_header).await? {
                    if ephemeral_local_read {
                        let _ = self.delete_ephemeral_local_file(&file_path).await;
                        self.invalidate_cached_file_path(bot_token, &file_id).await;
                    }
                    return Ok(local_chunk);
                }
            }
        }

        let mut resp = self.fetch_telegram_file(bot_token, &file_path, range_header).await?;

        // Refresh file_path once if cached path expired early
        if matches!(resp.status().as_u16(), 400 | 404) {
            let fresh_path = self
                .resolve_file_path_opts(bot_token, &file_id, true, !ephemeral_local_read)
                .await?;
            file_path = fresh_path;
            if self.is_local_bot_api && file_path.starts_with('/') {
                if let Some(local_chunk) = self.try_read_local_file(&file_path, range_header).await? {
                    if ephemeral_local_read {
                        let _ = self.delete_ephemeral_local_file(&file_path).await;
                        self.invalidate_cached_file_path(bot_token, &file_id).await;
                    }
                    return Ok(local_chunk);
                }
            }
            resp = self.fetch_telegram_file(bot_token, &file_path, range_header).await?;
        }

        if resp.status().as_u16() == 429 {
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5);
            return Err(TelegramError::FloodWait {
                retry_after,
                message: format!("Telegram file download rate-limited for {retry_after}s"),
            });
        }

        let status = resp.status();
        if status.as_u16() == 206 {
            let content_range = resp
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = resp
                .bytes()
                .await
                .map_err(|e| TelegramError::Upstream(format!("failed to stream range body: {e}")))?;

            if let Some((start, end, total)) = content_range.as_deref().and_then(parse_content_range) {
                return Ok(DownloadedChunk {
                    bytes: body,
                    total_size: total,
                    range: Some(ByteRange {
                        start,
                        end_inclusive: end,
                    }),
                });
            }

            let len = body.len();
            return Ok(DownloadedChunk {
                bytes: body,
                total_size: len,
                range: None,
            });
        }

        if !status.is_success() {
            if self.is_local_bot_api && file_path.starts_with('/') && status.as_u16() == 404 {
                return Err(TelegramError::Upstream(format!(
                    "Local Telegram Bot API returned absolute path '{file_path}' which is not served over HTTP (/file/bot...) and was not readable under TELEGRAM_LOCAL_FILES_DIR. Mount the shared data directory or configure TELEGRAM_LOCAL_FILES_DIR."
                )));
            }
            return Err(TelegramError::Upstream(format!(
                "Telegram file download failed with HTTP {}",
                status.as_u16()
            )));
        }

        let full_body = resp
            .bytes()
            .await
            .map_err(|e| TelegramError::Upstream(format!("failed to read Telegram file: {e}")))?;

        slice_chunk_response(full_body, range_header)
    }

    pub async fn delete_chunk(
        &self,
        bot_token: &str,
        chat_id: &str,
        message_id: i64,
    ) -> Result<bool, TelegramError> {
        if self.mode == EngineMode::Memory {
            let mut store = self.mem_store.write().await;
            let removed = store.remove(&(chat_id.to_string(), message_id)).is_some();
            drop(store);
            let mut map = self.message_file_ids.write().await;
            map.remove(&(chat_id.to_string(), message_id));
            return Ok(removed);
        }

        if bot_token.trim().is_empty() {
            return Err(TelegramError::BadRequest(
                "Missing x-planefs-bot-token header".to_string(),
            ));
        }

        let url = format!("{}/bot{}/deleteMessage", self.api_base, bot_token);
        let resp = self
            .http
            .post(&url)
            .json(&serde_json::json!({
                "chat_id": chat_id,
                "message_id": message_id
            }))
            .send()
            .await
            .map_err(|e| TelegramError::Upstream(format!("deleteMessage failed: {e}")))?;

        let status = resp.status();
        let retry_header = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let payload: TgEnvelope<bool> = resp
            .json()
            .await
            .map_err(|e| TelegramError::Upstream(format!("invalid deleteMessage JSON: {e}")))?;

        if status.as_u16() == 429 || payload.error_code == Some(429) {
            return Err(map_tg_error(status.as_u16(), retry_header, &payload));
        }

        let mut map = self.message_file_ids.write().await;
        map.remove(&(chat_id.to_string(), message_id));
        Ok(payload.ok)
    }

    pub async fn test_bot(&self, bot_token: &str) -> BotProbeResponse {
        let raw = bot_token.trim();
        let trimmed = raw
            .strip_prefix("bot")
            .or_else(|| raw.strip_prefix("BOT"))
            .filter(|rest| {
                rest.split_once(':')
                    .map(|(id, _)| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
                    .unwrap_or(false)
            })
            .unwrap_or(raw);
        if trimmed.is_empty() {
            return BotProbeResponse {
                ok: false,
                bot_id: None,
                username: None,
                first_name: None,
                error: Some("Missing bot token".to_string()),
            };
        }

        if self.mode == EngineMode::Memory {
            let prefix = trimmed.split(':').next().unwrap_or("999000");
            return BotProbeResponse {
                ok: true,
                bot_id: Some(prefix.to_string()),
                username: Some(format!("planefs_mem_{prefix}_bot")),
                first_name: Some("PlaneFS Memory Bot".to_string()),
                error: None,
            };
        }

        let url = format!("{}/bot{}/getMe", self.api_base, trimmed);
        let resp = match self.http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                return BotProbeResponse {
                    ok: false,
                    bot_id: None,
                    username: None,
                    first_name: None,
                    error: Some(format!("getMe request failed: {e}")),
                };
            }
        };

        let status = resp.status();
        let payload: TgEnvelope<TgBotUser> = match resp.json().await {
            Ok(p) => p,
            Err(e) => {
                return BotProbeResponse {
                    ok: false,
                    bot_id: None,
                    username: None,
                    first_name: None,
                    error: Some(format!("invalid getMe JSON: {e}")),
                };
            }
        };

        if !status.is_success() || !payload.ok {
            return BotProbeResponse {
                ok: false,
                bot_id: None,
                username: None,
                first_name: None,
                error: Some(
                    payload
                        .description
                        .unwrap_or_else(|| format!("HTTP {}", status.as_u16())),
                ),
            };
        }

        if let Some(user) = payload.result {
            BotProbeResponse {
                ok: true,
                bot_id: Some(user.id.to_string()),
                username: Some(user.username.unwrap_or_else(|| format!("bot_{}", user.id))),
                first_name: user.first_name,
                error: None,
            }
        } else {
            BotProbeResponse {
                ok: false,
                bot_id: None,
                username: None,
                first_name: None,
                error: Some("Telegram getMe returned empty result".to_string()),
            }
        }
    }

    async fn invalidate_cached_file_path(&self, bot_token: &str, file_id: &str) {
        let token_key = hex::encode(Sha256::digest(bot_token.as_bytes()));
        let mut guard = self.file_path_cache.write().await;
        guard.remove(&(token_key, file_id.to_string()));
    }

    async fn resolve_file_path_opts(
        &self,
        bot_token: &str,
        file_id: &str,
        force_refresh: bool,
        cache_result: bool,
    ) -> Result<String, TelegramError> {
        let token_key = hex::encode(Sha256::digest(bot_token.as_bytes()));
        let cache_key = (token_key, file_id.to_string());

        if !force_refresh {
            let guard = self.file_path_cache.read().await;
            if let Some(entry) = guard.get(&cache_key) {
                if entry.expires_at > Instant::now() {
                    return Ok(entry.file_path.clone());
                }
            }
        }

        let url = format!("{}/bot{}/getFile", self.api_base, bot_token);
        let resp = self
            .http
            .get(&url)
            .query(&[("file_id", file_id)])
            .send()
            .await
            .map_err(|e| TelegramError::Upstream(format!("getFile request failed: {e}")))?;

        let status = resp.status();
        let retry_header = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let payload: TgEnvelope<TgFileResult> = resp
            .json()
            .await
            .map_err(|e| TelegramError::Upstream(format!("invalid getFile JSON: {e}")))?;

        if !status.is_success() || !payload.ok {
            return Err(map_tg_error(status.as_u16(), retry_header, &payload));
        }

        let file_path = payload
            .result
            .and_then(|r| r.file_path)
            .ok_or_else(|| TelegramError::Upstream("getFile did not return file_path".to_string()))?;

        if cache_result {
            let mut guard = self.file_path_cache.write().await;
            guard.insert(
                cache_key,
                CachedFilePath {
                    file_path: file_path.clone(),
                    expires_at: Instant::now() + FILE_PATH_CACHE_TTL,
                },
            );
        }
        Ok(file_path)
    }

    /// Safely unlinks a single ephemeral local media/temp file written by `telegram-bot-api --local`
    /// right after reading it, strictly preserving TDLib session databases (`td.binlog`, `*.sqlite*`).
    pub async fn delete_ephemeral_local_file(&self, abs_path: &str) -> bool {
        if !self.is_local_bot_api || !abs_path.starts_with('/') {
            return false;
        }
        let Ok(canon_file) = tokio::fs::canonicalize(Path::new(abs_path)).await else {
            return false;
        };
        let mut safe = false;
        for root in &self.local_files_dirs {
            if let Ok(canon_root) = tokio::fs::canonicalize(root).await {
                if is_safe_ephemeral_telegram_media_path(&canon_root, &canon_file) {
                    safe = true;
                    break;
                }
            }
        }
        if !safe {
            return false;
        }
        match tokio::fs::metadata(&canon_file).await {
            Ok(m) if m.is_file() => tokio::fs::remove_file(&canon_file).await.is_ok(),
            _ => false,
        }
    }

    /// Enforces a strict disk-size LRU cap + max age on ephemeral `telegram-bot-api --local` media/temp
    /// files across `local_files_dirs`, NEVER touching TDLib session files (`td.binlog` / `*.sqlite*`).
    pub async fn prune_local_media_cache(
        &self,
        max_bytes: u64,
        max_age_secs: u64,
        min_protect_age_secs: u64,
    ) -> LocalCachePruneReport {
        if !self.is_local_bot_api {
            return LocalCachePruneReport::default();
        }
        let roots = self.local_files_dirs.clone();
        tokio::task::spawn_blocking(move || {
            prune_local_media_cache_sync(&roots, max_bytes, max_age_secs, min_protect_age_secs)
        })
        .await
        .unwrap_or_default()
    }

    /// Safely reads a local file written by `telegram-bot-api --local` if and only if its canonical
    /// path resides strictly inside an allowlisted directory in `self.local_files_dirs`.
    /// Supports O(1)-RAM disk seeking when `range_header` is supplied.
    pub async fn try_read_local_file(
        &self,
        abs_path: &str,
        range_header: Option<&str>,
    ) -> Result<Option<DownloadedChunk>, TelegramError> {
        if !self.is_local_bot_api || !abs_path.starts_with('/') {
            return Ok(None);
        }
        let candidate = Path::new(abs_path);
        let canon_file = match tokio::fs::canonicalize(candidate).await {
            Ok(p) => p,
            Err(_) => return Ok(None),
        };

        let mut allowed = false;
        for root in &self.local_files_dirs {
            if let Ok(canon_root) = tokio::fs::canonicalize(root).await {
                if canon_file.starts_with(&canon_root) {
                    allowed = true;
                    break;
                }
            }
        }
        if !allowed {
            return Ok(None);
        }

        let meta = match tokio::fs::metadata(&canon_file).await {
            Ok(m) if m.is_file() => m,
            _ => return Ok(None),
        };
        let total_size = meta.len() as usize;

        if let Some(raw_range) = range_header {
            let range = parse_http_range(raw_range, total_size)?;
            let want_len = range.end_inclusive - range.start + 1;
            let mut f = tokio::fs::File::open(&canon_file)
                .await
                .map_err(|e| TelegramError::Upstream(format!("open local telegram file failed: {e}")))?;
            f.seek(SeekFrom::Start(range.start as u64))
                .await
                .map_err(|e| TelegramError::Upstream(format!("seek local telegram file failed: {e}")))?;
            let mut buf = Vec::with_capacity(want_len);
            f.take(want_len as u64)
                .read_to_end(&mut buf)
                .await
                .map_err(|e| TelegramError::Upstream(format!("read local telegram range failed: {e}")))?;
            return Ok(Some(DownloadedChunk {
                bytes: Bytes::from(buf),
                total_size,
                range: Some(range),
            }));
        }

        let data = tokio::fs::read(&canon_file)
            .await
            .map_err(|e| TelegramError::Upstream(format!("read local telegram file failed: {e}")))?;
        Ok(Some(DownloadedChunk {
            bytes: Bytes::from(data),
            total_size,
            range: None,
        }))
    }

    async fn fetch_telegram_file(
        &self,
        bot_token: &str,
        file_path: &str,
        range_header: Option<&str>,
    ) -> Result<reqwest::Response, TelegramError> {
        let url = format!(
            "{}/file/bot{}/{}",
            self.api_base,
            bot_token,
            file_path.trim_start_matches('/')
        );
        let mut req = self.http.get(&url);
        if let Some(range) = range_header {
            req = req.header("Range", range);
        }
        req.send()
            .await
            .map_err(|e| TelegramError::Upstream(format!("file download failed: {e}")))
    }
}

fn map_tg_error<T>(
    http_status: u16,
    retry_header: Option<u64>,
    payload: &TgEnvelope<T>,
) -> TelegramError {
    if http_status == 429 || payload.error_code == Some(429) {
        let retry_after = payload
            .parameters
            .as_ref()
            .and_then(|p| p.retry_after)
            .or(retry_header)
            .unwrap_or(5);
        return TelegramError::FloodWait {
            retry_after,
            message: payload
                .description
                .clone()
                .unwrap_or_else(|| format!("Telegram FloodWait ({retry_after}s)")),
        };
    }

    TelegramError::Upstream(format!(
        "Telegram API error ({}): {}",
        payload.error_code.unwrap_or(http_status),
        payload
            .description
            .as_deref()
            .unwrap_or("unknown Telegram API error")
    ))
}

/// Parses an HTTP `Range: bytes=...` header (RFC 9110) against `total_size`.
pub fn parse_http_range(header_val: &str, total_size: usize) -> Result<ByteRange, TelegramError> {
    if total_size == 0 {
        return Err(TelegramError::RangeNotSatisfiable { total_size: 0 });
    }
    let trimmed = header_val.trim();
    let spec = trimmed
        .strip_prefix("bytes=")
        .ok_or_else(|| TelegramError::BadRequest(format!("Unsupported Range header: {trimmed}")))?;

    // Single range only (take first range if comma-separated)
    let first = spec.split(',').next().unwrap_or("").trim();
    let (start_str, end_str) = first
        .split_once('-')
        .ok_or_else(|| TelegramError::BadRequest(format!("Malformed Range header: {trimmed}")))?;

    if start_str.is_empty() {
        // Suffix range: bytes=-N
        let suffix: usize = end_str
            .trim()
            .parse()
            .map_err(|_| TelegramError::BadRequest(format!("Invalid suffix range: {trimmed}")))?;
        if suffix == 0 {
            return Err(TelegramError::RangeNotSatisfiable { total_size });
        }
        let start = total_size.saturating_sub(suffix);
        return Ok(ByteRange {
            start,
            end_inclusive: total_size - 1,
        });
    }

    let start: usize = start_str
        .trim()
        .parse()
        .map_err(|_| TelegramError::BadRequest(format!("Invalid range start: {trimmed}")))?;
    if start >= total_size {
        return Err(TelegramError::RangeNotSatisfiable { total_size });
    }

    let end_inclusive = if end_str.trim().is_empty() {
        total_size - 1
    } else {
        let parsed: usize = end_str
            .trim()
            .parse()
            .map_err(|_| TelegramError::BadRequest(format!("Invalid range end: {trimmed}")))?;
        parsed.min(total_size - 1)
    };

    if start > end_inclusive {
        return Err(TelegramError::RangeNotSatisfiable { total_size });
    }

    Ok(ByteRange {
        start,
        end_inclusive,
    })
}

fn slice_chunk_response(
    full_data: Bytes,
    range_header: Option<&str>,
) -> Result<DownloadedChunk, TelegramError> {
    let total_size = full_data.len();
    if let Some(raw_range) = range_header {
        let range = parse_http_range(raw_range, total_size)?;
        let sliced = full_data.slice(range.start..=range.end_inclusive);
        Ok(DownloadedChunk {
            bytes: sliced,
            total_size,
            range: Some(range),
        })
    } else {
        Ok(DownloadedChunk {
            bytes: full_data,
            total_size,
            range: None,
        })
    }
}

fn parse_content_range(val: &str) -> Option<(usize, usize, usize)> {
    let rest = val.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    Some((
        start_s.trim().parse().ok()?,
        end_s.trim().parse().ok()?,
        total_part.trim().parse().ok()?,
    ))
}

fn collect_safe_ephemeral_files(
    canon_root: &Path,
    dir: &Path,
    out: &mut Vec<(PathBuf, u64, SystemTime)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_safe_ephemeral_files(canon_root, &path, out);
        } else if ft.is_file() {
            if let Ok(canon_file) = std::fs::canonicalize(&path) {
                if is_safe_ephemeral_telegram_media_path(canon_root, &canon_file) {
                    if let Ok(meta) = entry.metadata() {
                        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                        out.push((canon_file, meta.len(), mtime));
                    }
                }
            }
        }
    }
}

fn prune_local_media_cache_sync(
    roots: &[PathBuf],
    max_bytes: u64,
    max_age_secs: u64,
    min_protect_age_secs: u64,
) -> LocalCachePruneReport {
    let now = SystemTime::now();
    let mut files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    let mut seen_roots: Vec<PathBuf> = Vec::new();

    for root in roots {
        let Ok(canon_root) = std::fs::canonicalize(root) else {
            continue;
        };
        if seen_roots.contains(&canon_root) {
            continue;
        }
        seen_roots.push(canon_root.clone());
        collect_safe_ephemeral_files(&canon_root, &canon_root, &mut files);
    }

    // Oldest files first so both age pruning and size-cap LRU eviction drop stalest data first
    files.sort_by_key(|(_, _, mtime)| *mtime);

    let mut deleted_files = 0usize;
    let mut freed_bytes = 0u64;
    let mut kept: Vec<(PathBuf, u64, SystemTime)> = Vec::with_capacity(files.len());
    let mut total_kept_bytes = 0u64;

    // Pass 1: Delete files older than `max_age_secs` (never touching files modified within `min_protect_age_secs`)
    for (path, size, mtime) in files {
        let age_secs = now
            .duration_since(mtime)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if age_secs >= min_protect_age_secs
            && age_secs >= max_age_secs
            && std::fs::remove_file(&path).is_ok()
        {
            deleted_files += 1;
            freed_bytes += size;
            continue;
        }
        total_kept_bytes += size;
        kept.push((path, size, mtime));
    }

    // Pass 2: Enforce `max_bytes` LRU cap on remaining media files (still skipping active in-flight transfers)
    if total_kept_bytes > max_bytes {
        for (path, size, mtime) in kept {
            if total_kept_bytes <= max_bytes {
                break;
            }
            let age_secs = now
                .duration_since(mtime)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if age_secs < min_protect_age_secs {
                continue;
            }
            if std::fs::remove_file(&path).is_ok() {
                deleted_files += 1;
                freed_bytes += size;
                total_kept_bytes = total_kept_bytes.saturating_sub(size);
            }
        }
    }

    LocalCachePruneReport {
        deleted_files,
        freed_bytes,
        remaining_bytes: total_kept_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_vs_local_api_base_detection() {
        assert!(is_public_telegram_api_base("https://api.telegram.org"));
        assert!(is_public_telegram_api_base("https://api.telegram.org/"));
        assert!(is_public_telegram_api_base(""));
        assert!(!is_public_telegram_api_base("http://127.0.0.1:8081"));
        assert!(!is_public_telegram_api_base("http://local-bot-api:8081"));
        assert!(!is_public_telegram_api_base("https://tg-api.internal.lan"));

        let pub_eng = TelegramEngine::new(EngineMode::Telegram, "https://api.telegram.org".to_string());
        assert!(!pub_eng.is_local_bot_api());
        assert_eq!(
            pub_eng.effective_max_chunk_bytes(512 * 1024 * 1024, Some(256 * 1024 * 1024)),
            PUBLIC_BOT_API_MAX_CHUNK_BYTES
        );

        let local_eng = TelegramEngine::new(EngineMode::Telegram, "http://127.0.0.1:8081".to_string());
        assert!(local_eng.is_local_bot_api());
        assert_eq!(
            local_eng.effective_max_chunk_bytes(512 * 1024 * 1024, None),
            DEFAULT_LOCAL_BOT_API_CHUNK_BYTES
        );
        assert_eq!(
            local_eng.effective_max_chunk_bytes(512 * 1024 * 1024, Some(128 * 1024 * 1024)),
            128 * 1024 * 1024
        );
    }

    #[tokio::test]
    async fn public_api_rejects_chunks_over_20_mib() {
        let eng = TelegramEngine::new(EngineMode::Telegram, "https://api.telegram.org".to_string());
        let oversized = Bytes::from(vec![0u8; PUBLIC_BOT_API_DOWNLOAD_HARD_LIMIT + 1]);
        let err = eng
            .upload_chunk("123:ABC", "-100123", "big.bin", oversized)
            .await
            .expect_err("must reject >20 MiB upload to public api.telegram.org");
        match err {
            TelegramError::BadRequest(msg) => {
                assert!(msg.contains("20 MiB"), "unexpected error: {msg}");
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn local_disk_reader_supports_ranges_and_blocks_traversal() {
        let allowed_dir = tempfile::tempdir().expect("allowed temp dir");
        let outside_dir = tempfile::tempdir().expect("outside temp dir");

        let allowed_file = allowed_dir.path().join("chunk_001.bin");
        let outside_file = outside_dir.path().join("secret.txt");
        tokio::fs::write(&allowed_file, b"0123456789ABCDEF").await.unwrap();
        tokio::fs::write(&outside_file, b"TOP_SECRET").await.unwrap();

        let eng = TelegramEngine::new(EngineMode::Telegram, "http://127.0.0.1:8081".to_string())
            .with_local_files_dirs(vec![allowed_dir.path().to_path_buf()]);

        // Full read inside allowlisted dir succeeds
        let full = eng
            .try_read_local_file(allowed_file.to_str().unwrap(), None)
            .await
            .unwrap()
            .expect("allowed file readable");
        assert_eq!(full.bytes.as_ref(), b"0123456789ABCDEF");
        assert_eq!(full.total_size, 16);

        // Partial byte-range seek reads only requested slice
        let partial = eng
            .try_read_local_file(allowed_file.to_str().unwrap(), Some("bytes=4-9"))
            .await
            .unwrap()
            .expect("range readable");
        assert_eq!(partial.bytes.as_ref(), b"456789");
        assert_eq!(partial.total_size, 16);
        assert_eq!(
            partial.range,
            Some(ByteRange {
                start: 4,
                end_inclusive: 9
            })
        );

        // File outside allowlisted dir MUST return None (blocked!)
        let blocked = eng
            .try_read_local_file(outside_file.to_str().unwrap(), None)
            .await
            .unwrap();
        assert!(blocked.is_none(), "outside file must never be read");

        // Traversal path MUST also return None
        let traversal = format!(
            "{}/../{}",
            allowed_dir.path().display(),
            outside_file.file_name().unwrap().to_str().unwrap()
        );
        assert!(eng.try_read_local_file(&traversal, None).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn ephemeral_deleter_and_pruner_protect_tdlib_session_files() {
        let root_dir = tempfile::tempdir().expect("tg root dir");
        let outside_dir = tempfile::tempdir().expect("outside dir");

        let bot_dir = root_dir.path().join("123456:BOT_SECRET");
        let docs_dir = bot_dir.join("documents");
        let tmp_dir = root_dir.path().join("tmp");
        tokio::fs::create_dir_all(&docs_dir).await.unwrap();
        tokio::fs::create_dir_all(&tmp_dir).await.unwrap();

        let td_binlog = bot_dir.join("td.binlog");
        let db_sqlite = bot_dir.join("db.sqlite");
        let doc_a = docs_dir.join("chunk_a.bin");
        let doc_b = docs_dir.join("chunk_b.bin");
        let doc_c = docs_dir.join("chunk_c.bin");
        let tmp_file = tmp_dir.join("multipart_1.tmp");
        let outside_file = outside_dir.path().join("keep.txt");

        tokio::fs::write(&td_binlog, b"TDLIB_SESSION").await.unwrap();
        tokio::fs::write(&db_sqlite, b"SQLITE_DB").await.unwrap();
        tokio::fs::write(&doc_a, vec![0xAAu8; 4096]).await.unwrap();
        tokio::fs::write(&doc_b, vec![0xBBu8; 4096]).await.unwrap();
        tokio::fs::write(&doc_c, vec![0xCCu8; 4096]).await.unwrap();
        tokio::fs::write(&tmp_file, vec![0xDDu8; 2048]).await.unwrap();
        tokio::fs::write(&outside_file, b"OUTSIDE").await.unwrap();

        let eng = TelegramEngine::new(EngineMode::Telegram, "http://127.0.0.1:8081".to_string())
            .with_local_files_dirs(vec![root_dir.path().to_path_buf()]);

        // Ephemeral deleter removes media/temp files cleanly
        assert!(eng.delete_ephemeral_local_file(doc_a.to_str().unwrap()).await);
        assert!(!doc_a.exists());
        assert!(eng.delete_ephemeral_local_file(tmp_file.to_str().unwrap()).await);
        assert!(!tmp_file.exists());

        // Ephemeral deleter strictly refuses TDLib session files & outside files
        assert!(!eng.delete_ephemeral_local_file(td_binlog.to_str().unwrap()).await);
        assert!(!eng.delete_ephemeral_local_file(db_sqlite.to_str().unwrap()).await);
        assert!(!eng.delete_ephemeral_local_file(outside_file.to_str().unwrap()).await);
        assert!(td_binlog.exists());
        assert!(db_sqlite.exists());
        assert!(outside_file.exists());

        // Size-capped pruner enforces max_bytes while preserving TDLib session DBs
        let report = eng.prune_local_media_cache(4096, 3600, 0).await;
        assert_eq!(report.deleted_files, 1);
        assert_eq!(report.freed_bytes, 4096);
        assert_eq!(report.remaining_bytes, 4096);
        assert!(td_binlog.exists());
        assert!(db_sqlite.exists());
    }
}
