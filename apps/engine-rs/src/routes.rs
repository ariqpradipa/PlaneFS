//! Axum HTTP router for `planefs-engine`: health, chunk streaming (PUT/GET Range/DELETE),
//! bot probing, Reed-Solomon erasure coding, and ffmpeg/SVG/PNG thumbnail generation.

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine as _;
use bytes::Bytes;
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Instant;
use tokio::sync::mpsc;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::auth::{require_auth, JwksVerifier};
use crate::crypto::{
    decrypt_chunk_range_pfenc1, decrypt_pfenc1_partial_frames, plan_pfenc1_cipher_range,
    PfencContext, PFENC1_FRAME_SIZE,
};
use crate::erasure::{encode_stripe, reconstruct_stripe};
use crate::telegram::{
    EngineMode, TelegramEngine, TelegramError, DEFAULT_LOCAL_MEDIA_CACHE_MAX_AGE_SECS,
    DEFAULT_LOCAL_MEDIA_CACHE_MAX_BYTES,
};
use std::collections::VecDeque;

pub struct AppState {
    pub auth: Arc<JwksVerifier>,
    pub telegram: Arc<TelegramEngine>,
    pub started_at: Instant,
    pub max_body_bytes: usize,
    pub ffmpeg_available: bool,
}

impl AppState {
    pub fn new(
        auth: Arc<JwksVerifier>,
        telegram: Arc<TelegramEngine>,
        max_body_bytes: usize,
    ) -> Arc<Self> {
        let ffmpeg_available = detect_ffmpeg();
        Arc::new(Self {
            auth,
            telegram,
            started_at: Instant::now(),
            max_body_bytes,
            ffmpeg_available,
        })
    }
}

fn detect_ffmpeg() -> bool {
    std::process::Command::new("ffmpeg")
        .arg("-version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let protected = Router::new()
        .route("/v1/chunks", put(upload_chunk))
        .route(
            "/v1/chunks/{chat_id}/{message_id}",
            get(download_chunk).delete(delete_chunk),
        )
        .route("/v1/stream-object", post(stream_object))
        .route("/v1/bots/test", post(test_bot))
        .route("/v1/erasure/encode", post(erasure_encode))
        .route("/v1/erasure/reconstruct", post(erasure_reconstruct))
        .route("/v1/thumbnails", post(generate_thumbnail))
        .route("/v1/maintenance/prune-local-cache", post(prune_local_cache))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/health", get(health))
        .merge(protected)
        .layer(DefaultBodyLimit::max(state.max_body_bytes))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let memory_mode = state.telegram.mode() == EngineMode::Memory;
    let requested_chunk = std::env::var("PLANEFS_MAX_CHUNK_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok());
    let is_local_bot_api = state.telegram.is_local_bot_api();
    let max_chunk_bytes = state
        .telegram
        .effective_max_chunk_bytes(state.max_body_bytes, requested_chunk);
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "capabilities": {
            "mtproto_ready": true,
            "is_local_bot_api": is_local_bot_api,
            "max_chunk_bytes": max_chunk_bytes,
            "max_body_bytes": state.max_body_bytes,
            "range_seek": true,
            "multi_chunk_stream": true,
            "reed_solomon": true,
            "thumbnails": true,
            "ffmpeg_available": state.ffmpeg_available,
            "memory_mode": memory_mode,
            "vfs_ready": true,
            "nfs_v3_tls": true,
            "iscsi_target": true,
            "fuse_enabled": cfg!(feature = "fuse")
        },
        "security_posture": {
            "pqc_ready": true,
            "aes_256_gcm_pq_128bit": true,
            "pfenc1_pqc_wrapped_dek_compatible": true,
            "tls_rustls_tls13": true,
            "jwks_auth_enforced": !state.auth.is_dev_no_auth()
        },
        "uptime_secs": state.started_at.elapsed().as_secs()
    }))
}

async fn upload_chunk(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let bot_token = header_str(&headers, "x-planefs-bot-token").unwrap_or_default();
    let chat_id = header_str(&headers, "x-planefs-chat-id").unwrap_or_default();
    let filename = header_str(&headers, "x-planefs-filename").unwrap_or("chunk.bin");

    match state
        .telegram
        .upload_chunk(bot_token, chat_id, filename, body)
        .await
    {
        Ok(receipt) => (StatusCode::OK, Json(receipt)).into_response(),
        Err(err) => telegram_error_response(err),
    }
}

async fn download_chunk(
    State(state): State<Arc<AppState>>,
    Path((chat_id, message_id)): Path<(String, i64)>,
    headers: HeaderMap,
) -> Response {
    let bot_token = header_str(&headers, "x-planefs-bot-token").unwrap_or_default();
    let file_id = header_str(&headers, "x-planefs-file-id");
    let range_header = header_str(&headers, "range");
    let ephemeral_read = header_str(&headers, "x-planefs-ephemeral-read")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    match state
        .telegram
        .download_chunk_with_options(
            bot_token,
            &chat_id,
            message_id,
            file_id,
            range_header,
            ephemeral_read,
        )
        .await
    {
        Ok(chunk) => {
            let mut builder = Response::builder()
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_LENGTH, chunk.bytes.len());

            if let Some(range) = chunk.range {
                builder = builder.status(StatusCode::PARTIAL_CONTENT).header(
                    header::CONTENT_RANGE,
                    format!(
                        "bytes {}-{}/{}",
                        range.start, range.end_inclusive, chunk.total_size
                    ),
                );
            } else {
                builder = builder.status(StatusCode::OK);
            }

            builder
                .body(Body::from(chunk.bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(err) => telegram_error_response(err),
    }
}

async fn delete_chunk(
    State(state): State<Arc<AppState>>,
    Path((chat_id, message_id)): Path<(String, i64)>,
    headers: HeaderMap,
) -> Response {
    let bot_token = header_str(&headers, "x-planefs-bot-token").unwrap_or_default();

    match state
        .telegram
        .delete_chunk(bot_token, &chat_id, message_id)
        .await
    {
        Ok(deleted) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "deleted": deleted })),
        )
            .into_response(),
        Err(err) => telegram_error_response(err),
    }
}

#[derive(Debug, Deserialize)]
struct TestBotBody {
    token: Option<String>,
}

async fn test_bot(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let token = header_str(&headers, "x-planefs-bot-token")
        .map(str::to_string)
        .or_else(|| {
            serde_json::from_slice::<TestBotBody>(&body)
                .ok()
                .and_then(|b| b.token)
        })
        .unwrap_or_default();

    let result = state.telegram.test_bot(&token).await;
    (StatusCode::OK, Json(result))
}

#[derive(Debug, Deserialize)]
struct ErasureEncodeRequest {
    data_base64: String,
    data_shards: usize,
    parity_shards: usize,
}

#[derive(Debug, Serialize)]
struct ErasureEncodeResponse {
    data_shards: usize,
    parity_shards: usize,
    original_size: usize,
    shard_size: usize,
    shards_base64: Vec<String>,
}

async fn erasure_encode(Json(req): Json<ErasureEncodeRequest>) -> Response {
    let raw = match base64::engine::general_purpose::STANDARD.decode(&req.data_base64) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid base64 payload: {e}") })),
            )
                .into_response();
        }
    };

    match encode_stripe(&raw, req.data_shards, req.parity_shards) {
        Ok(stripe) => {
            let shards_base64 = stripe
                .shards
                .iter()
                .map(|s| base64::engine::general_purpose::STANDARD.encode(s))
                .collect();
            (
                StatusCode::OK,
                Json(ErasureEncodeResponse {
                    data_shards: stripe.data_shards,
                    parity_shards: stripe.parity_shards,
                    original_size: stripe.original_size,
                    shard_size: stripe.shard_size,
                    shards_base64,
                }),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ErasureReconstructRequest {
    data_shards: usize,
    parity_shards: usize,
    original_size: usize,
    shards_base64: Vec<Option<String>>,
}

#[derive(Debug, Serialize)]
struct ErasureReconstructResponse {
    original_size: usize,
    data_base64: String,
}

async fn erasure_reconstruct(Json(req): Json<ErasureReconstructRequest>) -> Response {
    let mut decoded_shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(req.shards_base64.len());
    for opt in req.shards_base64 {
        match opt {
            Some(b64) => match base64::engine::general_purpose::STANDARD.decode(&b64) {
                Ok(bytes) => decoded_shards.push(Some(bytes)),
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "error": format!("Invalid shard base64: {e}") })),
                    )
                        .into_response();
                }
            },
            None => decoded_shards.push(None),
        }
    }

    match reconstruct_stripe(
        decoded_shards,
        req.data_shards,
        req.parity_shards,
        req.original_size,
    ) {
        Ok(data) => (
            StatusCode::OK,
            Json(ErasureReconstructResponse {
                original_size: data.len(),
                data_base64: base64::engine::general_purpose::STANDARD.encode(&data),
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize, Default)]
struct ThumbnailQuery {
    filename: Option<String>,
    content_type: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    format: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ThumbnailJsonRequest {
    filename: Option<String>,
    content_type: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    format: Option<String>,
    data_base64: Option<String>,
}

async fn generate_thumbnail(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ThumbnailQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let is_json = header_str(&headers, "content-type")
        .map(|ct| ct.contains("application/json"))
        .unwrap_or(false);

    let (filename, content_type, width, height, format, media_bytes) = if is_json {
        let req = match serde_json::from_slice::<ThumbnailJsonRequest>(&body) {
            Ok(r) => r,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Invalid thumbnail JSON: {e}") })),
                )
                    .into_response();
            }
        };
        let raw = req
            .data_base64
            .as_deref()
            .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
            .unwrap_or_default();
        (
            req.filename.or(query.filename).unwrap_or_else(|| "object".to_string()),
            req.content_type
                .or(query.content_type)
                .unwrap_or_else(|| "application/octet-stream".to_string()),
            req.width.or(query.width).unwrap_or(320).clamp(32, 1280),
            req.height.or(query.height).unwrap_or(180).clamp(32, 1280),
            req.format.or(query.format).unwrap_or_else(|| "svg".to_string()),
            raw,
        )
    } else {
        (
            query.filename.unwrap_or_else(|| "object".to_string()),
            query
                .content_type
                .or_else(|| header_str(&headers, "x-planefs-content-type").map(str::to_string))
                .unwrap_or_else(|| "application/octet-stream".to_string()),
            query.width.unwrap_or(320).clamp(32, 1280),
            query.height.unwrap_or(180).clamp(32, 1280),
            query.format.unwrap_or_else(|| "svg".to_string()),
            body.to_vec(),
        )
    };

    // If ffmpeg is installed and raw media bytes were provided, attempt real frame extraction.
    if state.ffmpeg_available && !media_bytes.is_empty() {
        if let Some(png_bytes) = run_ffmpeg_thumbnail(&media_bytes, width, height).await {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "image/png")
                .header("x-planefs-thumbnail-engine", "ffmpeg")
                .body(Body::from(png_bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    }

    if format.eq_ignore_ascii_case("png") {
        let png = render_placeholder_png(width.min(256), height.min(256));
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "image/png")
            .header("x-planefs-thumbnail-engine", "placeholder-png")
            .body(Body::from(png))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let svg = render_placeholder_svg(&filename, &content_type, width, height);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")
        .header("x-planefs-thumbnail-engine", "placeholder-svg")
        .body(Body::from(svg))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn run_ffmpeg_thumbnail(input_bytes: &[u8], width: u32, height: u32) -> Option<Vec<u8>> {
    let unique = rand::random::<u64>();
    let dir = std::env::temp_dir();
    let in_path = dir.join(format!("planefs_thumb_in_{unique}.bin"));
    let out_path = dir.join(format!("planefs_thumb_out_{unique}.png"));

    if tokio::fs::write(&in_path, input_bytes).await.is_err() {
        return None;
    }

    let scale_filter = format!(
        "scale='min({width},iw)':'min({height},ih)':force_original_aspect_ratio=decrease"
    );
    let status = tokio::process::Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-i"])
        .arg(&in_path)
        .args(["-frames:v", "1", "-vf", &scale_filter, "-f", "image2", "-vcodec", "png"])
        .arg(&out_path)
        .status()
        .await
        .ok();

    let result = match status {
        Some(s) if s.success() => tokio::fs::read(&out_path).await.ok(),
        _ => None,
    };

    let _ = tokio::fs::remove_file(&in_path).await;
    let _ = tokio::fs::remove_file(&out_path).await;
    result.filter(|b| !b.is_empty())
}

fn render_placeholder_svg(filename: &str, content_type: &str, width: u32, height: u32) -> String {
    let badge = content_type
        .split('/')
        .next()
        .unwrap_or("file")
        .to_ascii_uppercase();
    let safe_name = escape_xml(filename);
    let safe_ct = escape_xml(content_type);
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0f172a"/>
      <stop offset="100%" stop-color="#1e293b"/>
    </linearGradient>
  </defs>
  <rect width="{width}" height="{height}" rx="12" fill="url(#bg)"/>
  <rect x="16" y="16" width="84" height="24" rx="6" fill="#0ea5e9" fill-opacity="0.2" stroke="#38bdf8" stroke-width="1"/>
  <text x="58" y="32" text-anchor="middle" fill="#38bdf8" font-family="ui-monospace, monospace" font-size="11" font-weight="600">{badge}</text>
  <text x="16" y="{mid_y}" fill="#f8fafc" font-family="system-ui, sans-serif" font-size="14" font-weight="600">{safe_name}</text>
  <text x="16" y="{sub_y}" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="11">{safe_ct}</text>
</svg>"##,
        mid_y = (height / 2).max(60),
        sub_y = (height / 2 + 22).max(82),
    )
}

fn escape_xml(input: &str) -> String {
    let truncated: String = input.chars().take(48).collect();
    truncated
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Generates a minimal standards-compliant RGB PNG placeholder (uncompressed DEFLATE stored blocks).
fn render_placeholder_png(width: u32, height: u32) -> Vec<u8> {
    let w = width.clamp(1, 256);
    let h = height.clamp(1, 256);

    // Build raw scanlines: filter byte (0) + RGB pixels
    let row_len = 1 + (w as usize) * 3;
    let mut raw = Vec::with_capacity(row_len * (h as usize));
    for y in 0..h {
        raw.push(0u8); // filter type: None
        for x in 0..w {
            let r = (15 + (x * 20 / w.max(1))) as u8;
            let g = (23 + (y * 30 / h.max(1))) as u8;
            let b = (42 + ((x + y) * 35 / (w + h).max(1))) as u8;
            raw.extend_from_slice(&[r, g, b]);
        }
    }

    // Wrap raw scanlines in valid zlib stream using uncompressed DEFLATE stored blocks
    let mut zlib = Vec::with_capacity(raw.len() + 32);
    zlib.extend_from_slice(&[0x78, 0x01]); // zlib header (no compression)
    let chunks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let is_final = if i + 1 == chunks.len() { 1u8 } else { 0u8 };
        zlib.push(is_final);
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + b as u32) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

#[derive(Debug, Deserialize)]
struct StreamReplicaSpec {
    bot_token: String,
    chat_id: String,
    message_id: i64,
    #[serde(default)]
    file_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StreamChunkSpec {
    replicas: Vec<StreamReplicaSpec>,
    cipher_spec: String,
    #[serde(default)]
    dek_b64: Option<String>,
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    bucket_id: String,
    #[serde(default)]
    object_id: String,
    #[serde(default)]
    chunk_index: u32,
    #[serde(default)]
    plaintext_size: Option<usize>,
    slice_start: usize,
    slice_end_inclusive: usize,
}

#[derive(Debug, Deserialize)]
struct StreamObjectRequest {
    chunks: Vec<StreamChunkSpec>,
    #[serde(default)]
    ephemeral_read: bool,
    #[serde(default)]
    prefetch_concurrency: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
struct PruneLocalCacheRequest {
    max_bytes: Option<u64>,
    min_age_secs: Option<u64>,
}

async fn prune_local_cache(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> impl IntoResponse {
    let req: PruneLocalCacheRequest = if body.is_empty() {
        PruneLocalCacheRequest::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };
    let max_bytes = req.max_bytes.unwrap_or(DEFAULT_LOCAL_MEDIA_CACHE_MAX_BYTES);
    let max_age_secs = req
        .min_age_secs
        .unwrap_or(DEFAULT_LOCAL_MEDIA_CACHE_MAX_AGE_SECS);
    // Keep a short 10s protection window so active in-flight telegram-bot-api writes are never disturbed
    let min_protect_secs = max_age_secs.min(10);
    let report = state
        .telegram
        .prune_local_media_cache(max_bytes, max_age_secs, min_protect_secs)
        .await;
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "deleted_files": report.deleted_files,
            "freed_bytes": report.freed_bytes,
            "remaining_bytes": report.remaining_bytes,
        })),
    )
}

struct MpscByteStream {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl Stream for MpscByteStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

async fn fetch_and_decrypt_stream_chunk(
    telegram: Arc<TelegramEngine>,
    chunk: StreamChunkSpec,
    ephemeral_read: bool,
) -> Result<Bytes, std::io::Error> {
    if chunk.slice_end_inclusive < chunk.slice_start {
        return Ok(Bytes::new());
    }

    let is_pfenc1 = chunk.cipher_spec == "PFENC1-AES256GCM";
    let slice_len = chunk.slice_end_inclusive - chunk.slice_start + 1;
    let use_partial_seek = is_pfenc1
        && chunk
            .plaintext_size
            .map(|total| total > 256 * 1024 && slice_len * 2 <= total)
            .unwrap_or(false);

    let mut dek = [0u8; 32];
    if is_pfenc1 {
        let dek_vec = chunk
            .dek_b64
            .as_deref()
            .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
            .filter(|v| v.len() == 32)
            .ok_or_else(|| std::io::Error::other("Invalid PFENC1 DEK"))?;
        dek.copy_from_slice(&dek_vec);
    }

    let ctx = PfencContext {
        tenant_id: chunk.tenant_id,
        bucket_id: chunk.bucket_id,
        object_id: chunk.object_id,
        chunk_index: chunk.chunk_index,
    };

    // Partial-frame range seek fast path: downloads ONLY 32B header + exact 64 KiB encrypted frames!
    if use_partial_seek && !ephemeral_read {
        if let Some(plaintext_total) = chunk.plaintext_size {
            let plan = plan_pfenc1_cipher_range(
                chunk.slice_start,
                chunk.slice_end_inclusive,
                plaintext_total,
                PFENC1_FRAME_SIZE,
            );
            let frames_range = format!("bytes={}-{}", plan.cipher_start, plan.cipher_end);
            for rep in &chunk.replicas {
                let hdr_res = telegram
                    .download_chunk(
                        &rep.bot_token,
                        &rep.chat_id,
                        rep.message_id,
                        rep.file_id.as_deref(),
                        Some("bytes=0-31"),
                    )
                    .await;
                let frames_res = telegram
                    .download_chunk(
                        &rep.bot_token,
                        &rep.chat_id,
                        rep.message_id,
                        rep.file_id.as_deref(),
                        Some(&frames_range),
                    )
                    .await;
                if let (Ok(hdr), Ok(frames)) = (hdr_res, frames_res) {
                    if let Ok(plain) = decrypt_pfenc1_partial_frames(
                        &dek,
                        &hdr.bytes,
                        &frames.bytes,
                        plaintext_total,
                        &ctx,
                        chunk.slice_start,
                        chunk.slice_end_inclusive,
                    ) {
                        return Ok(Bytes::from(plain));
                    }
                }
            }
        }
    }

    let mut downloaded: Option<Bytes> = None;
    let mut last_err: Option<String> = None;
    for rep in &chunk.replicas {
        match telegram
            .download_chunk_with_options(
                &rep.bot_token,
                &rep.chat_id,
                rep.message_id,
                rep.file_id.as_deref(),
                None,
                ephemeral_read,
            )
            .await
        {
            Ok(res) => {
                downloaded = Some(res.bytes);
                break;
            }
            Err(err) => {
                last_err = Some(format!("{err:?}"));
            }
        }
    }

    let Some(raw_bytes) = downloaded else {
        return Err(std::io::Error::other(
            last_err.unwrap_or_else(|| "All Telegram chunk replicas failed".to_string()),
        ));
    };

    if is_pfenc1 {
        let plain = decrypt_chunk_range_pfenc1(
            &dek,
            &raw_bytes,
            &ctx,
            chunk.slice_start,
            Some(chunk.slice_end_inclusive),
        )
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Bytes::from(plain))
    } else {
        let end_excl = (chunk.slice_end_inclusive + 1).min(raw_bytes.len());
        let start = chunk.slice_start.min(end_excl);
        Ok(Bytes::copy_from_slice(&raw_bytes[start..end_excl]))
    }
}

/// Streams arbitrarily many Telegram chunks (e.g. a 10+ GB movie or archive) in ONE single HTTP
/// response with a 3-chunk concurrent prefetch pipeline, partial-frame PFENC1 seek decryption,
/// and bounded O(1) memory backpressure!
async fn stream_object(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<StreamObjectRequest>,
) -> Response {
    let ephemeral_read = req.ephemeral_read
        || header_str(&headers, "x-planefs-ephemeral-read")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
    let prefetch_concurrency = req
        .prefetch_concurrency
        .unwrap_or(if ephemeral_read { 1 } else { 3 })
        .clamp(1, 3);
    let channel_cap = if ephemeral_read { 1 } else { 2 };
    let total_len: usize = req
        .chunks
        .iter()
        .map(|c| {
            if c.slice_end_inclusive >= c.slice_start {
                c.slice_end_inclusive - c.slice_start + 1
            } else {
                0
            }
        })
        .sum();

    // Validate DEK base64 before committing HTTP 200 streaming response headers
    for c in &req.chunks {
        if c.replicas.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Every chunk must specify at least one Telegram replica" })),
            )
                .into_response();
        }
        if c.cipher_spec == "PFENC1-AES256GCM" {
            let valid_dek = c
                .dek_b64
                .as_deref()
                .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
                .map(|b| b.len() == 32)
                .unwrap_or(false);
            if !valid_dek {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Invalid or missing 32-byte base64 dek_b64 for PFENC1 chunk" })),
                )
                    .into_response();
            }
        }
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(channel_cap);
    let telegram = state.telegram.clone();

    tokio::spawn(async move {
        let mut iter = req.chunks.into_iter();
        let mut inflight: VecDeque<tokio::task::JoinHandle<Result<Bytes, std::io::Error>>> =
            VecDeque::with_capacity(prefetch_concurrency);

        for _ in 0..prefetch_concurrency {
            if let Some(chunk) = iter.next() {
                let tg = telegram.clone();
                inflight.push_back(tokio::spawn(fetch_and_decrypt_stream_chunk(
                    tg,
                    chunk,
                    ephemeral_read,
                )));
            }
        }

        while let Some(handle) = inflight.pop_front() {
            if let Some(next_chunk) = iter.next() {
                let tg = telegram.clone();
                inflight.push_back(tokio::spawn(fetch_and_decrypt_stream_chunk(
                    tg,
                    next_chunk,
                    ephemeral_read,
                )));
            }

            let res = match handle.await {
                Ok(inner) => inner,
                Err(join_err) => Err(std::io::Error::other(format!("prefetch task failed: {join_err}"))),
            };

            match res {
                Ok(bytes) => {
                    if !bytes.is_empty() && tx.send(Ok(bytes)).await.is_err() {
                        // Client scrubbed away or disconnected: abort remaining prefetch tasks immediately!
                        for pending in inflight {
                            pending.abort();
                        }
                        return;
                    }
                }
                Err(e) => {
                    for pending in inflight {
                        pending.abort();
                    }
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, total_len)
        .body(Body::from_stream(MpscByteStream { rx }))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn telegram_error_response(err: TelegramError) -> Response {
    match err {
        TelegramError::BadRequest(msg) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
        TelegramError::NotFound(msg) => {
            (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))).into_response()
        }
        TelegramError::RangeNotSatisfiable { total_size } => {
            let mut resp = (
                StatusCode::RANGE_NOT_SATISFIABLE,
                Json(json!({ "error": "Range Not Satisfiable" })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
                resp.headers_mut().insert(header::CONTENT_RANGE, val);
            }
            resp
        }
        TelegramError::FloodWait {
            retry_after,
            message,
        } => {
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": message, "retry_after": retry_after })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            resp
        }
        TelegramError::Upstream(msg) => {
            (StatusCode::BAD_GATEWAY, Json(json!({ "error": msg }))).into_response()
        }
    }
}
