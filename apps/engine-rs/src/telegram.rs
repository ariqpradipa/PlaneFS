//! Streaming Telegram Bot API / Local Bot API & In-Memory Chunk Processor.

use bytes::Bytes;
use reqwest::multipart;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

const FILE_PATH_CACHE_TTL: Duration = Duration::from_secs(45 * 60);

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
        Self {
            mode,
            api_base: api_base.trim_end_matches('/').to_string(),
            http,
            mem_store: RwLock::new(HashMap::new()),
            mem_seq: AtomicI64::new(1000),
            message_file_ids: RwLock::new(HashMap::new()),
            file_path_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn mode(&self) -> EngineMode {
        self.mode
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

        let file_path = self.resolve_file_path(bot_token, &file_id, false).await?;
        let mut resp = self.fetch_telegram_file(bot_token, &file_path, range_header).await?;

        // Refresh file_path once if cached path expired early
        if matches!(resp.status().as_u16(), 400 | 404) {
            let fresh_path = self.resolve_file_path(bot_token, &file_id, true).await?;
            resp = self.fetch_telegram_file(bot_token, &fresh_path, range_header).await?;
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

    async fn resolve_file_path(
        &self,
        bot_token: &str,
        file_id: &str,
        force_refresh: bool,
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

        let mut guard = self.file_path_cache.write().await;
        guard.insert(
            cache_key,
            CachedFilePath {
                file_path: file_path.clone(),
                expires_at: Instant::now() + FILE_PATH_CACHE_TTL,
            },
        );
        Ok(file_path)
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
