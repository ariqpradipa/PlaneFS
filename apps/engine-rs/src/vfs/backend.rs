//! Pluggable async VFS backends:
//! - `PlaneFsHttpBackend`: communicates strictly over HTTP/HTTPS with PlaneFS Management API
//!   (`/_planefs/api/v1/buckets/:bucket/...`) & presigned S3 endpoints using `Authorization: Bearer <token>`.
//!   Zero `MASTER_ENCRYPTION_KEY` or Telegram bot tokens ever touch the VFS daemon.
//! - `MemoryVfsBackend`: full deterministic in-memory backend with `FloodWait` injection & read telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use reqwest::{header, Client, StatusCode};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Notify;

use crate::vfs::inode::Timestamp;
use crate::vfs::{DirEntry, EntryKind, ObjectStat, VfsError, VfsResult};

/// Lightweight cooperative cancellation token for in-flight background VFS uploads.
/// Allows `unlink()`, `O_TRUNC`, or `rename()` to abort a multi-GB multipart upload in `< 50 ms`
/// and cleanly call `POST /_planefs/api/v1/uploads/abort` instead of leaving orphan parts/objects.
#[derive(Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if !self.flag.swap(true, Ordering::SeqCst) {
            self.notify.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    pub async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
            if self.is_cancelled() {
                return;
            }
        }
    }

    pub fn same_token(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.flag, &other.flag)
    }
}

#[derive(Debug, Clone)]
pub struct ByteRangePatch {
    pub offset: u64,
    pub data: Bytes,
}

#[async_trait]
pub trait VfsBackend: Send + Sync {
    async fn list_dir(&self, prefix: &str) -> VfsResult<Vec<DirEntry>>;
    async fn stat(&self, path: &str) -> VfsResult<ObjectStat>;
    async fn read_range(&self, path: &str, offset: u64, len: u64) -> VfsResult<Bytes>;
    async fn put_object(
        &self,
        path: &str,
        data: Bytes,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat>;
    async fn put_object_from_file(
        &self,
        path: &str,
        file_path: &Path,
        total_size: u64,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat>;
    /// Cancellable variant of `put_object_from_file`. Backends supporting multipart uploads
    /// override this to abort in-flight uploads cleanly via `uploads/abort` when `cancel` fires.
    async fn put_object_from_file_cancellable(
        &self,
        path: &str,
        file_path: &Path,
        total_size: u64,
        content_type: Option<&str>,
        cancel: Option<CancelToken>,
    ) -> VfsResult<ObjectStat> {
        if let Some(tok) = cancel {
            if tok.is_cancelled() {
                return Err(VfsError::Cancelled);
            }
            tokio::select! {
                _ = tok.cancelled() => Err(VfsError::Cancelled),
                res = self.put_object_from_file(path, file_path, total_size, content_type) => res,
            }
        } else {
            self.put_object_from_file(path, file_path, total_size, content_type)
                .await
        }
    }
    async fn patch_object(
        &self,
        path: &str,
        new_size: u64,
        patches: Vec<ByteRangePatch>,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat>;
    async fn delete_object(&self, path: &str) -> VfsResult<()>;
    async fn copy_object(&self, src_path: &str, dst_path: &str) -> VfsResult<ObjectStat>;
    async fn rename_prefix(&self, old_prefix: &str, new_prefix: &str) -> VfsResult<u64>;
    async fn mkdir(&self, path: &str) -> VfsResult<ObjectStat>;
}

// ============================================================================
// PlaneFsHttpBackend
// ============================================================================

#[derive(Debug, Clone)]
pub struct PlaneFsHttpBackendConfig {
    pub base_url: String,
    pub bearer_token: String,
    pub bucket: String,
    pub timeout: Duration,
}

pub struct PlaneFsHttpBackend {
    client: Client,
    base_url: String,
    bearer_token: String,
    bucket: String,
}

#[derive(Debug, Deserialize)]
struct ListObjectsResponse {
    #[serde(default)]
    folders: Vec<ListFolderItem>,
    #[serde(default)]
    objects: Vec<ListObjectItem>,
}

#[derive(Debug, Deserialize)]
struct ListFolderItem {
    prefix: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListObjectItem {
    key: String,
    name: String,
    size: u64,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ObjectDetailResponse {
    key: String,
    size: u64,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PresignResponse {
    url: String,
}

#[derive(Debug, Deserialize)]
struct InlineContentResponse {
    content: String,
    #[serde(default)]
    encoding: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PrefixRenameResponse {
    #[serde(default)]
    moved_count: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchObjectResponse {
    size: u64,
    #[serde(default)]
    etag: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitiateUploadResponse {
    mode: String,
    #[serde(default)]
    put_url: Option<String>,
    #[serde(default)]
    upload_id: Option<String>,
    #[serde(default)]
    part_size: u64,
}

#[derive(Debug, Deserialize)]
struct PresignPartsResponse {
    urls: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompleteUploadResponse {
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    size: u64,
}

fn read_file_window_zero_padded(file_path: &Path, offset: u64, len: usize) -> VfsResult<Bytes> {
    let mut buf = vec![0u8; len];
    if len == 0 {
        return Ok(Bytes::new());
    }
    if let Ok(mut f) = OpenOptions::new().read(true).open(file_path) {
        let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if offset < file_len {
            let to_read = ((file_len - offset) as usize).min(len);
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| VfsError::Io(e.to_string()))?;
            let mut filled = 0usize;
            while filled < to_read {
                let n = f
                    .read(&mut buf[filled..to_read])
                    .map_err(|e| VfsError::Io(e.to_string()))?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
        }
    }
    Ok(Bytes::from(buf))
}

impl PlaneFsHttpBackend {
    pub fn new(config: PlaneFsHttpBackendConfig) -> VfsResult<Self> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(config.timeout)
            .build()
            .map_err(|e| VfsError::Backend(format!("failed to construct HTTP client: {e}")))?;
        Ok(Self {
            client,
            base_url: config.base_url.trim_end_matches('/').to_string(),
            bearer_token: config.bearer_token,
            bucket: config.bucket,
        })
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.bearer_token)
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}/_planefs/api/v1{}", self.base_url, path)
    }

    async fn check_status(resp: reqwest::Response) -> VfsResult<reqwest::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let retry_after = resp
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(5);
        let body_text = resp.text().await.unwrap_or_default();

        match status {
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
                Err(VfsError::RateLimited {
                    retry_after_secs: retry_after.max(1),
                    message: if body_text.is_empty() {
                        format!("Upstream returned HTTP {}", status.as_u16())
                    } else {
                        body_text
                    },
                })
            }
            StatusCode::NOT_FOUND => Err(VfsError::NotFound(body_text)),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err(VfsError::PermissionDenied(body_text))
            }
            StatusCode::CONFLICT => Err(VfsError::AlreadyExists(body_text)),
            StatusCode::BAD_REQUEST => Err(VfsError::InvalidArgument(body_text)),
            _ => Err(VfsError::Backend(format!(
                "PlaneFS HTTP {}: {}",
                status.as_u16(),
                body_text
            ))),
        }
    }

    async fn presign(&self, key: &str, method: &str) -> VfsResult<String> {
        let resp = self
            .client
            .post(self.api_url("/objects/presign"))
            .header(header::AUTHORIZATION, self.auth_header())
            .json(&json!({
                "bucket": self.bucket,
                "key": key,
                "method": method,
                "expiresSeconds": 900
            }))
            .send()
            .await
            .map_err(|e| VfsError::Backend(format!("presign request failed: {e}")))?;
        let resp = Self::check_status(resp).await?;
        let parsed: PresignResponse = resp
            .json()
            .await
            .map_err(|e| VfsError::Backend(format!("invalid presign response: {e}")))?;
        Ok(parsed.url)
    }

    fn parse_iso_timestamp(_iso: Option<&str>) -> Timestamp {
        // Fallback to current timestamp if RFC3339 parsing is omitted; preserves monotonic metadata
        Timestamp::now()
    }
}

#[async_trait]
impl VfsBackend for PlaneFsHttpBackend {
    async fn list_dir(&self, prefix: &str) -> VfsResult<Vec<DirEntry>> {
        let clean = prefix.trim_matches('/');
        let query_prefix = if clean.is_empty() {
            String::new()
        } else {
            format!("{clean}/")
        };

        let mut url = url::Url::parse(&self.api_url(&format!("/buckets/{}/objects", self.bucket)))
            .map_err(|e| VfsError::Backend(format!("invalid API URL: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("prefix", &query_prefix);
            pairs.append_pair("delimiter", "/");
        }

        let resp = self
            .client
            .get(url)
            .header(header::AUTHORIZATION, self.auth_header())
            .send()
            .await
            .map_err(|e| VfsError::Backend(format!("list_dir request failed: {e}")))?;
        let resp = Self::check_status(resp).await?;
        let parsed: ListObjectsResponse = resp
            .json()
            .await
            .map_err(|e| VfsError::Backend(format!("invalid list_dir JSON: {e}")))?;

        let now = Timestamp::now();
        let mut entries = Vec::with_capacity(parsed.folders.len() + parsed.objects.len());
        let mut seen = BTreeSet::new();

        for folder in parsed.folders {
            let name = folder.name.trim_matches('/').to_string();
            if name.is_empty() || !seen.insert(name.clone()) {
                continue;
            }
            entries.push(DirEntry {
                name,
                path: folder.prefix.trim_matches('/').to_string(),
                kind: EntryKind::Directory,
                size: 4096,
                mtime: now,
                etag: None,
            });
        }

        for obj in parsed.objects {
            if obj.key.ends_with('/') && obj.size == 0 {
                continue;
            }
            let name = obj.name.trim_matches('/').to_string();
            if name.is_empty() || !seen.insert(name.clone()) {
                continue;
            }
            entries.push(DirEntry {
                name,
                path: obj.key,
                kind: EntryKind::RegularFile,
                size: obj.size,
                mtime: Self::parse_iso_timestamp(obj.last_modified.as_deref()),
                etag: obj.etag,
            });
        }

        Ok(entries)
    }

    async fn stat(&self, path: &str) -> VfsResult<ObjectStat> {
        let clean = path.trim_matches('/');
        if clean.is_empty() {
            return Ok(ObjectStat {
                path: String::new(),
                kind: EntryKind::Directory,
                size: 4096,
                mtime: Timestamp::now(),
                etag: None,
                content_type: Some("application/x-directory".to_string()),
            });
        }

        let mut url =
            url::Url::parse(&self.api_url(&format!("/buckets/{}/object-detail", self.bucket)))
                .map_err(|e| VfsError::Backend(format!("invalid API URL: {e}")))?;
        url.query_pairs_mut().append_pair("key", clean);

        let resp = self
            .client
            .get(url)
            .header(header::AUTHORIZATION, self.auth_header())
            .send()
            .await
            .map_err(|e| VfsError::Backend(format!("stat request failed: {e}")))?;

        if resp.status() == StatusCode::NOT_FOUND {
            // Check if it is a virtual directory prefix
            let children = self.list_dir(clean).await?;
            if !children.is_empty() {
                return Ok(ObjectStat {
                    path: clean.to_string(),
                    kind: EntryKind::Directory,
                    size: 4096,
                    mtime: Timestamp::now(),
                    etag: None,
                    content_type: Some("application/x-directory".to_string()),
                });
            }
            return Err(VfsError::NotFound(clean.to_string()));
        }

        let resp = Self::check_status(resp).await?;
        let detail: ObjectDetailResponse = resp
            .json()
            .await
            .map_err(|e| VfsError::Backend(format!("invalid object-detail JSON: {e}")))?;

        let is_dir = detail.key.ends_with('/')
            || detail.content_type.as_deref() == Some("application/x-directory");
        Ok(ObjectStat {
            path: detail.key.trim_matches('/').to_string(),
            kind: if is_dir {
                EntryKind::Directory
            } else {
                EntryKind::RegularFile
            },
            size: if is_dir { 4096 } else { detail.size },
            mtime: Self::parse_iso_timestamp(detail.last_modified.as_deref()),
            etag: detail.etag,
            content_type: detail.content_type,
        })
    }

    async fn read_range(&self, path: &str, offset: u64, len: u64) -> VfsResult<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let clean = path.trim_matches('/');
        let end_inclusive = offset.saturating_add(len).saturating_sub(1);

        // Prefer presigned S3 GET streaming with exact HTTP Range header
        match self.presign(clean, "GET").await {
            Ok(presigned_url) => {
                let resp = self
                    .client
                    .get(&presigned_url)
                    .header(header::RANGE, format!("bytes={offset}-{end_inclusive}"))
                    .send()
                    .await
                    .map_err(|e| VfsError::Backend(format!("presigned GET failed: {e}")))?;
                if resp.status() == StatusCode::RANGE_NOT_SATISFIABLE {
                    return Ok(Bytes::new());
                }
                let resp = Self::check_status(resp).await?;
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| VfsError::Backend(format!("reading GET body failed: {e}")))?;
                Ok(bytes)
            }
            Err(VfsError::RateLimited {
                retry_after_secs,
                message,
            }) => Err(VfsError::RateLimited {
                retry_after_secs,
                message,
            }),
            Err(_) => {
                // Fallback to inline object-content API
                let mut url = url::Url::parse(
                    &self.api_url(&format!("/buckets/{}/object-content", self.bucket)),
                )
                .map_err(|e| VfsError::Backend(format!("invalid API URL: {e}")))?;
                {
                    let mut pairs = url.query_pairs_mut();
                    pairs.append_pair("key", clean);
                    pairs.append_pair("encoding", "base64");
                }
                let resp = self
                    .client
                    .get(url)
                    .header(header::AUTHORIZATION, self.auth_header())
                    .send()
                    .await
                    .map_err(|e| VfsError::Backend(format!("object-content GET failed: {e}")))?;
                let resp = Self::check_status(resp).await?;
                let parsed: InlineContentResponse = resp
                    .json()
                    .await
                    .map_err(|e| VfsError::Backend(format!("invalid object-content JSON: {e}")))?;
                let full = if parsed.encoding == "base64" {
                    base64::engine::general_purpose::STANDARD
                        .decode(&parsed.content)
                        .map_err(|e| VfsError::Backend(format!("invalid base64 payload: {e}")))?
                } else {
                    parsed.content.into_bytes()
                };
                let start = (offset as usize).min(full.len());
                let end = (start.saturating_add(len as usize)).min(full.len());
                Ok(Bytes::copy_from_slice(&full[start..end]))
            }
        }
    }

    async fn put_object(
        &self,
        path: &str,
        data: Bytes,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat> {
        let clean = path.trim_matches('/');
        let ct = content_type.unwrap_or("application/octet-stream");
        let size = data.len() as u64;

        match self.presign(clean, "PUT").await {
            Ok(presigned_url) => {
                let resp = self
                    .client
                    .put(&presigned_url)
                    .header(header::CONTENT_TYPE, ct)
                    .body(data)
                    .send()
                    .await
                    .map_err(|e| VfsError::Backend(format!("presigned PUT failed: {e}")))?;
                let resp = Self::check_status(resp).await?;
                let etag = resp
                    .headers()
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                Ok(ObjectStat {
                    path: clean.to_string(),
                    kind: EntryKind::RegularFile,
                    size,
                    mtime: Timestamp::now(),
                    etag,
                    content_type: Some(ct.to_string()),
                })
            }
            Err(VfsError::RateLimited {
                retry_after_secs,
                message,
            }) => Err(VfsError::RateLimited {
                retry_after_secs,
                message,
            }),
            Err(_) => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                let resp = self
                    .client
                    .put(self.api_url(&format!("/buckets/{}/object-content", self.bucket)))
                    .header(header::AUTHORIZATION, self.auth_header())
                    .json(&json!({
                        "key": clean,
                        "content": b64,
                        "encoding": "base64",
                        "contentType": ct
                    }))
                    .send()
                    .await
                    .map_err(|e| VfsError::Backend(format!("object-content PUT failed: {e}")))?;
                let _ = Self::check_status(resp).await?;
                Ok(ObjectStat {
                    path: clean.to_string(),
                    kind: EntryKind::RegularFile,
                    size,
                    mtime: Timestamp::now(),
                    etag: None,
                    content_type: Some(ct.to_string()),
                })
            }
        }
    }

    async fn put_object_from_file(
        &self,
        path: &str,
        file_path: &Path,
        total_size: u64,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat> {
        self.put_object_from_file_cancellable(path, file_path, total_size, content_type, None)
            .await
    }

    async fn put_object_from_file_cancellable(
        &self,
        path: &str,
        file_path: &Path,
        total_size: u64,
        content_type: Option<&str>,
        cancel: Option<CancelToken>,
    ) -> VfsResult<ObjectStat> {
        let check_cancel = || -> VfsResult<()> {
            if cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
                Err(VfsError::Cancelled)
            } else {
                Ok(())
            }
        };
        check_cancel()?;

        let clean = path.trim_matches('/');
        let ct = content_type.unwrap_or("application/octet-stream");

        let init_fut = self
            .client
            .post(self.api_url("/uploads/initiate"))
            .header(header::AUTHORIZATION, self.auth_header())
            .json(&json!({
                "bucket": self.bucket,
                "key": clean,
                "contentType": ct,
                "size": total_size
            }))
            .send();
        let init_resp = match cancel {
            Some(ref tok) => tokio::select! {
                _ = tok.cancelled() => return Err(VfsError::Cancelled),
                res = init_fut => res.map_err(|e| VfsError::Backend(format!("uploads/initiate failed: {e}")))?,
            },
            None => init_fut
                .await
                .map_err(|e| VfsError::Backend(format!("uploads/initiate failed: {e}")))?,
        };
        let init_resp = Self::check_status(init_resp).await?;
        let init: InitiateUploadResponse = init_resp
            .json()
            .await
            .map_err(|e| VfsError::Backend(format!("invalid uploads/initiate JSON: {e}")))?;

        if init.mode == "single" {
            check_cancel()?;
            let payload = read_file_window_zero_padded(file_path, 0, total_size as usize)?;
            if let Some(put_url) = init.put_url {
                let put_fut = self
                    .client
                    .put(&put_url)
                    .header(header::CONTENT_TYPE, ct)
                    .body(payload)
                    .send();
                let resp = match cancel {
                    Some(ref tok) => tokio::select! {
                        _ = tok.cancelled() => return Err(VfsError::Cancelled),
                        res = put_fut => res.map_err(|e| VfsError::Backend(format!("single presigned PUT failed: {e}")))?,
                    },
                    None => put_fut
                        .await
                        .map_err(|e| VfsError::Backend(format!("single presigned PUT failed: {e}")))?,
                };
                let resp = Self::check_status(resp).await?;
                let etag = resp
                    .headers()
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                return Ok(ObjectStat {
                    path: clean.to_string(),
                    kind: EntryKind::RegularFile,
                    size: total_size,
                    mtime: Timestamp::now(),
                    etag,
                    content_type: Some(ct.to_string()),
                });
            }
            return self.put_object(clean, payload, Some(ct)).await;
        }

        // Streaming constant-RAM S3 Multipart Upload for large / multi-GB files!
        let upload_id = init.upload_id.ok_or_else(|| {
            VfsError::Backend("uploads/initiate returned multipart mode without uploadId".into())
        })?;
        let part_size = init.part_size.max(5 * 1024 * 1024);
        let total_parts = total_size.div_ceil(part_size).max(1);

        let upload_result: VfsResult<ObjectStat> = async {
            let mut completed_parts: Vec<serde_json::Value> =
                Vec::with_capacity(total_parts as usize);
            let mut part_num: u64 = 1;
            const PRESIGN_BATCH: u64 = 16;

            while part_num <= total_parts {
                check_cancel()?;
                let batch_end = (part_num + PRESIGN_BATCH - 1).min(total_parts);
                let part_numbers: Vec<u64> = (part_num..=batch_end).collect();

                let ps_fut = self
                    .client
                    .post(self.api_url("/uploads/presign-parts"))
                    .header(header::AUTHORIZATION, self.auth_header())
                    .json(&json!({
                        "bucket": self.bucket,
                        "key": clean,
                        "uploadId": upload_id,
                        "partNumbers": part_numbers
                    }))
                    .send();
                let ps_resp = match cancel {
                    Some(ref tok) => tokio::select! {
                        _ = tok.cancelled() => return Err(VfsError::Cancelled),
                        res = ps_fut => res.map_err(|e| VfsError::Backend(format!("uploads/presign-parts failed: {e}")))?,
                    },
                    None => ps_fut
                        .await
                        .map_err(|e| VfsError::Backend(format!("uploads/presign-parts failed: {e}")))?,
                };
                let ps_resp = Self::check_status(ps_resp).await?;
                let ps: PresignPartsResponse = ps_resp.json().await.map_err(|e| {
                    VfsError::Backend(format!("invalid uploads/presign-parts JSON: {e}"))
                })?;

                for pn in part_num..=batch_end {
                    check_cancel()?;
                    let offset = (pn - 1) * part_size;
                    let len = (total_size.saturating_sub(offset)).min(part_size) as usize;
                    let chunk = read_file_window_zero_padded(file_path, offset, len)?;
                    let part_url = ps.urls.get(&pn.to_string()).ok_or_else(|| {
                        VfsError::Backend(format!("missing presigned URL for part {pn}"))
                    })?;

                    let put_fut = self.client.put(part_url).body(chunk).send();
                    let put_resp = match cancel {
                        Some(ref tok) => tokio::select! {
                            _ = tok.cancelled() => return Err(VfsError::Cancelled),
                            res = put_fut => res.map_err(|e| VfsError::Backend(format!("multipart part {pn} PUT failed: {e}")))?,
                        },
                        None => put_fut.await.map_err(|e| {
                            VfsError::Backend(format!("multipart part {pn} PUT failed: {e}"))
                        })?,
                    };
                    let put_resp = Self::check_status(put_resp).await?;
                    let etag = put_resp
                        .headers()
                        .get(header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.trim_matches('"').to_string())
                        .ok_or_else(|| {
                            VfsError::Backend(format!("missing ETag on uploaded part {pn}"))
                        })?;
                    completed_parts.push(json!({ "partNumber": pn, "etag": etag }));
                }
                part_num = batch_end + 1;
            }

            // Final cancellation check right before committing the multipart object!
            check_cancel()?;

            let comp_resp = self
                .client
                .post(self.api_url("/uploads/complete"))
                .header(header::AUTHORIZATION, self.auth_header())
                .json(&json!({
                    "bucket": self.bucket,
                    "uploadId": upload_id,
                    "parts": completed_parts
                }))
                .send()
                .await
                .map_err(|e| VfsError::Backend(format!("uploads/complete failed: {e}")))?;
            let comp_resp = Self::check_status(comp_resp).await?;
            let comp: CompleteUploadResponse = comp_resp
                .json()
                .await
                .map_err(|e| VfsError::Backend(format!("invalid uploads/complete JSON: {e}")))?;

            Ok(ObjectStat {
                path: clean.to_string(),
                kind: EntryKind::RegularFile,
                size: if comp.size > 0 { comp.size } else { total_size },
                mtime: Timestamp::now(),
                etag: comp.etag,
                content_type: Some(ct.to_string()),
            })
        }
        .await;

        if upload_result.is_err() {
            let _ = self
                .client
                .post(self.api_url("/uploads/abort"))
                .header(header::AUTHORIZATION, self.auth_header())
                .json(&json!({
                    "bucket": self.bucket,
                    "uploadId": upload_id
                }))
                .send()
                .await;
        }
        upload_result
    }

    async fn patch_object(
        &self,
        path: &str,
        new_size: u64,
        patches: Vec<ByteRangePatch>,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat> {
        let clean = path.trim_matches('/');
        let encoded_patches: Vec<serde_json::Value> = patches
            .iter()
            .map(|p| {
                json!({
                    "offset": p.offset,
                    "dataBase64": base64::engine::general_purpose::STANDARD.encode(&p.data)
                })
            })
            .collect();

        let resp = self
            .client
            .post(self.api_url(&format!("/buckets/{}/object-patch", self.bucket)))
            .header(header::AUTHORIZATION, self.auth_header())
            .json(&json!({
                "key": clean,
                "newSize": new_size,
                "patches": encoded_patches,
                "contentType": content_type
            }))
            .send()
            .await
            .map_err(|e| VfsError::Backend(format!("patch_object failed: {e}")))?;
        let resp = Self::check_status(resp).await?;
        let parsed: PatchObjectResponse = resp
            .json()
            .await
            .map_err(|e| VfsError::Backend(format!("invalid patch_object JSON: {e}")))?;
        Ok(ObjectStat {
            path: clean.to_string(),
            kind: EntryKind::RegularFile,
            size: parsed.size,
            mtime: Timestamp::now(),
            etag: parsed.etag,
            content_type: content_type.map(str::to_string),
        })
    }

    async fn delete_object(&self, path: &str) -> VfsResult<()> {
        // Preserve trailing '/' when deleting 0-byte `application/x-directory` folder markers (e.g. "dir/")!
        let clean = path.trim_start_matches('/');
        if clean.is_empty() {
            return Ok(());
        }
        let resp = self
            .client
            .delete(self.api_url(&format!("/buckets/{}/objects", self.bucket)))
            .header(header::AUTHORIZATION, self.auth_header())
            .json(&json!({ "keys": [clean] }))
            .send()
            .await
            .map_err(|e| VfsError::Backend(format!("delete_object failed: {e}")))?;
        let _ = Self::check_status(resp).await?;
        Ok(())
    }

    async fn copy_object(&self, src_path: &str, dst_path: &str) -> VfsResult<ObjectStat> {
        let src = src_path.trim_matches('/');
        let dst = dst_path.trim_matches('/');
        let resp = self
            .client
            .post(self.api_url(&format!("/buckets/{}/object-copy", self.bucket)))
            .header(header::AUTHORIZATION, self.auth_header())
            .json(&json!({
                "sourceKey": src,
                "destBucket": self.bucket,
                "destKey": dst
            }))
            .send()
            .await
            .map_err(|e| VfsError::Backend(format!("copy_object failed: {e}")))?;
        let _ = Self::check_status(resp).await?;
        self.stat(dst).await
    }

    async fn rename_prefix(&self, old_prefix: &str, new_prefix: &str) -> VfsResult<u64> {
        let src = format!("{}/", old_prefix.trim_matches('/'));
        let dst = format!("{}/", new_prefix.trim_matches('/'));
        let resp = self
            .client
            .post(self.api_url(&format!("/buckets/{}/prefix-rename", self.bucket)))
            .header(header::AUTHORIZATION, self.auth_header())
            .json(&json!({
                "sourcePrefix": src,
                "destPrefix": dst,
                "overwrite": true
            }))
            .send()
            .await
            .map_err(|e| VfsError::Backend(format!("rename_prefix failed: {e}")))?;
        let resp = Self::check_status(resp).await?;
        let parsed: PrefixRenameResponse = resp
            .json()
            .await
            .map_err(|e| VfsError::Backend(format!("invalid rename_prefix JSON: {e}")))?;
        Ok(parsed.moved_count)
    }

    async fn mkdir(&self, path: &str) -> VfsResult<ObjectStat> {
        let clean = path.trim_matches('/');
        let prefix = format!("{clean}/");
        let resp = self
            .client
            .post(self.api_url(&format!("/buckets/{}/folder", self.bucket)))
            .header(header::AUTHORIZATION, self.auth_header())
            .json(&json!({ "prefix": prefix }))
            .send()
            .await
            .map_err(|e| VfsError::Backend(format!("mkdir failed: {e}")))?;
        let _ = Self::check_status(resp).await?;
        Ok(ObjectStat {
            path: clean.to_string(),
            kind: EntryKind::Directory,
            size: 4096,
            mtime: Timestamp::now(),
            etag: None,
            content_type: Some("application/x-directory".to_string()),
        })
    }
}

// ============================================================================
// MemoryVfsBackend (Deterministic In-Memory Backend + FloodWait Injection)
// ============================================================================

#[derive(Debug, Clone)]
struct MemoryObject {
    data: Bytes,
    kind: EntryKind,
    mtime: Timestamp,
    etag: String,
    content_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedRead {
    pub path: String,
    pub offset: u64,
    pub len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedPatch {
    pub path: String,
    pub new_size: u64,
    pub patch_count: usize,
    pub uploaded_bytes: u64,
}

#[derive(Default)]
struct MemoryBackendInner {
    objects: BTreeMap<String, MemoryObject>,
    dirs: BTreeSet<String>,
    rate_limit_remaining: usize,
    rate_limit_retry_after: u64,
    persistent_rate_limit: Option<u64>,
    recorded_reads: Vec<RecordedRead>,
    recorded_patches: Vec<RecordedPatch>,
    recorded_prefix_renames: Vec<(String, String)>,
    recorded_stream_puts: Vec<(String, u64)>,
}

#[derive(Clone, Default)]
pub struct MemoryVfsBackend {
    inner: Arc<RwLock<MemoryBackendInner>>,
}

impl MemoryVfsBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects `count` simulated Telegram FloodWait (`RateLimited`) responses.
    pub fn inject_rate_limit(&self, count: usize, retry_after_secs: u64) {
        let mut guard = self.inner.write().unwrap();
        guard.rate_limit_remaining = count;
        guard.rate_limit_retry_after = retry_after_secs.max(1);
    }

    /// Toggles persistent `RateLimited` mode (e.g., for deterministic `NFS3ERR_JUKEBOX` testing).
    pub fn set_persistent_rate_limit(&self, retry_after_secs: Option<u64>) {
        let mut guard = self.inner.write().unwrap();
        guard.persistent_rate_limit = retry_after_secs;
    }

    pub fn recorded_reads(&self) -> Vec<RecordedRead> {
        self.inner.read().unwrap().recorded_reads.clone()
    }

    pub fn clear_recorded_reads(&self) {
        self.inner.write().unwrap().recorded_reads.clear();
    }

    pub fn recorded_patches(&self) -> Vec<RecordedPatch> {
        self.inner.read().unwrap().recorded_patches.clone()
    }

    pub fn recorded_prefix_renames(&self) -> Vec<(String, String)> {
        self.inner.read().unwrap().recorded_prefix_renames.clone()
    }

    pub fn recorded_stream_puts(&self) -> Vec<(String, u64)> {
        self.inner.read().unwrap().recorded_stream_puts.clone()
    }

    pub fn put_sync(&self, path: &str, data: impl Into<Bytes>) {
        let clean = path.trim_matches('/').to_string();
        let bytes = data.into();
        let mut guard = self.inner.write().unwrap();
        let etag = format!("\"{:016x}\"", crc32c::crc32c(&bytes));
        guard.objects.insert(
            clean,
            MemoryObject {
                data: bytes,
                kind: EntryKind::RegularFile,
                mtime: Timestamp::now(),
                etag,
                content_type: "application/octet-stream".to_string(),
            },
        );
    }

    pub fn get_sync(&self, path: &str) -> Option<Bytes> {
        let clean = path.trim_matches('/');
        self.inner
            .read()
            .unwrap()
            .objects
            .get(clean)
            .map(|o| o.data.clone())
    }

    fn check_rate_limit(&self) -> VfsResult<()> {
        let mut guard = self.inner.write().unwrap();
        if let Some(secs) = guard.persistent_rate_limit {
            return Err(VfsError::RateLimited {
                retry_after_secs: secs.max(1),
                message: format!("Simulated Telegram FloodWait ({secs}s)"),
            });
        }
        if guard.rate_limit_remaining > 0 {
            guard.rate_limit_remaining -= 1;
            let secs = guard.rate_limit_retry_after;
            return Err(VfsError::RateLimited {
                retry_after_secs: secs,
                message: format!("Simulated Telegram FloodWait ({secs}s)"),
            });
        }
        Ok(())
    }
}

#[async_trait]
impl VfsBackend for MemoryVfsBackend {
    async fn list_dir(&self, prefix: &str) -> VfsResult<Vec<DirEntry>> {
        self.check_rate_limit()?;
        let guard = self.inner.read().unwrap();
        let clean = prefix.trim_matches('/');
        let dir_prefix = if clean.is_empty() {
            String::new()
        } else {
            format!("{clean}/")
        };

        let mut folders: BTreeSet<String> = BTreeSet::new();
        let mut entries: BTreeMap<String, DirEntry> = BTreeMap::new();
        let now = Timestamp::now();

        for d in &guard.dirs {
            if !d.starts_with(&dir_prefix) || d == clean {
                continue;
            }
            let rest = &d[dir_prefix.len()..];
            if let Some(slash) = rest.find('/') {
                folders.insert(rest[..slash].to_string());
            } else if !rest.is_empty() {
                folders.insert(rest.to_string());
            }
        }

        for (key, obj) in &guard.objects {
            if !key.starts_with(&dir_prefix) {
                continue;
            }
            let rest = &key[dir_prefix.len()..];
            if rest.is_empty() {
                continue;
            }
            if let Some(slash) = rest.find('/') {
                folders.insert(rest[..slash].to_string());
            } else {
                entries.insert(
                    rest.to_string(),
                    DirEntry {
                        name: rest.to_string(),
                        path: key.clone(),
                        kind: obj.kind,
                        size: obj.data.len() as u64,
                        mtime: obj.mtime,
                        etag: Some(obj.etag.clone()),
                    },
                );
            }
        }

        for folder in folders {
            let folder_path = if dir_prefix.is_empty() {
                folder.clone()
            } else {
                format!("{dir_prefix}{folder}")
            };
            entries.entry(folder.clone()).or_insert(DirEntry {
                name: folder,
                path: folder_path,
                kind: EntryKind::Directory,
                size: 4096,
                mtime: now,
                etag: None,
            });
        }

        Ok(entries.into_values().collect())
    }

    async fn stat(&self, path: &str) -> VfsResult<ObjectStat> {
        self.check_rate_limit()?;
        let guard = self.inner.read().unwrap();
        let clean = path.trim_matches('/');
        if clean.is_empty() {
            return Ok(ObjectStat {
                path: String::new(),
                kind: EntryKind::Directory,
                size: 4096,
                mtime: Timestamp::now(),
                etag: None,
                content_type: Some("application/x-directory".to_string()),
            });
        }

        if let Some(obj) = guard.objects.get(clean) {
            return Ok(ObjectStat {
                path: clean.to_string(),
                kind: obj.kind,
                size: obj.data.len() as u64,
                mtime: obj.mtime,
                etag: Some(obj.etag.clone()),
                content_type: Some(obj.content_type.clone()),
            });
        }

        let dir_prefix = format!("{clean}/");
        if guard.dirs.contains(clean)
            || guard.objects.keys().any(|k| k.starts_with(&dir_prefix))
            || guard.dirs.iter().any(|d| d.starts_with(&dir_prefix))
        {
            return Ok(ObjectStat {
                path: clean.to_string(),
                kind: EntryKind::Directory,
                size: 4096,
                mtime: Timestamp::now(),
                etag: None,
                content_type: Some("application/x-directory".to_string()),
            });
        }

        Err(VfsError::NotFound(clean.to_string()))
    }

    async fn read_range(&self, path: &str, offset: u64, len: u64) -> VfsResult<Bytes> {
        self.check_rate_limit()?;
        let clean = path.trim_matches('/');
        let mut guard = self.inner.write().unwrap();
        guard.recorded_reads.push(RecordedRead {
            path: clean.to_string(),
            offset,
            len,
        });
        let obj = guard
            .objects
            .get(clean)
            .ok_or_else(|| VfsError::NotFound(clean.to_string()))?;
        if offset as usize >= obj.data.len() || len == 0 {
            return Ok(Bytes::new());
        }
        let start = offset as usize;
        let end = start.saturating_add(len as usize).min(obj.data.len());
        Ok(obj.data.slice(start..end))
    }

    async fn put_object(
        &self,
        path: &str,
        data: Bytes,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat> {
        self.check_rate_limit()?;
        let clean = path.trim_matches('/').to_string();
        if clean.is_empty() {
            return Err(VfsError::InvalidArgument("empty object path".into()));
        }
        let now = Timestamp::now();
        let etag = format!("\"{:016x}\"", crc32c::crc32c(&data));
        let size = data.len() as u64;
        let ct = content_type
            .unwrap_or("application/octet-stream")
            .to_string();
        let mut guard = self.inner.write().unwrap();
        guard.objects.insert(
            clean.clone(),
            MemoryObject {
                data,
                kind: EntryKind::RegularFile,
                mtime: now,
                etag: etag.clone(),
                content_type: ct.clone(),
            },
        );
        Ok(ObjectStat {
            path: clean,
            kind: EntryKind::RegularFile,
            size,
            mtime: now,
            etag: Some(etag),
            content_type: Some(ct),
        })
    }

    async fn put_object_from_file(
        &self,
        path: &str,
        file_path: &Path,
        total_size: u64,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat> {
        self.check_rate_limit()?;
        let data = read_file_window_zero_padded(file_path, 0, total_size as usize)?;
        {
            let mut guard = self.inner.write().unwrap();
            guard
                .recorded_stream_puts
                .push((path.trim_matches('/').to_string(), total_size));
        }
        self.put_object(path, data, content_type).await
    }

    async fn patch_object(
        &self,
        path: &str,
        new_size: u64,
        patches: Vec<ByteRangePatch>,
        content_type: Option<&str>,
    ) -> VfsResult<ObjectStat> {
        self.check_rate_limit()?;
        let clean = path.trim_matches('/').to_string();
        if clean.is_empty() {
            return Err(VfsError::InvalidArgument("empty object path".into()));
        }
        let mut guard = self.inner.write().unwrap();
        let existing_bytes = guard
            .objects
            .get(&clean)
            .map(|o| o.data.clone())
            .unwrap_or_default();
        let ct = content_type
            .map(str::to_string)
            .or_else(|| guard.objects.get(&clean).map(|o| o.content_type.clone()))
            .unwrap_or_else(|| "application/octet-stream".to_string());

        let mut out = vec![0u8; new_size as usize];
        let copy_len = existing_bytes.len().min(out.len());
        out[..copy_len].copy_from_slice(&existing_bytes[..copy_len]);

        let mut uploaded_bytes = 0u64;
        for p in &patches {
            let start = p.offset as usize;
            let end = start.saturating_add(p.data.len());
            if end > out.len() {
                return Err(VfsError::InvalidArgument(format!(
                    "patch range {start}..{end} exceeds new_size {new_size}"
                )));
            }
            out[start..end].copy_from_slice(&p.data);
            uploaded_bytes = uploaded_bytes.saturating_add(p.data.len() as u64);
        }

        let now = Timestamp::now();
        let etag = format!("\"{:016x}\"", crc32c::crc32c(&out));
        let bytes = Bytes::from(out);
        guard.recorded_patches.push(RecordedPatch {
            path: clean.clone(),
            new_size,
            patch_count: patches.len(),
            uploaded_bytes,
        });
        guard.objects.insert(
            clean.clone(),
            MemoryObject {
                data: bytes,
                kind: EntryKind::RegularFile,
                mtime: now,
                etag: etag.clone(),
                content_type: ct.clone(),
            },
        );
        Ok(ObjectStat {
            path: clean,
            kind: EntryKind::RegularFile,
            size: new_size,
            mtime: now,
            etag: Some(etag),
            content_type: Some(ct),
        })
    }

    async fn delete_object(&self, path: &str) -> VfsResult<()> {
        self.check_rate_limit()?;
        let clean_keep_slash = path.trim_start_matches('/');
        let clean_no_slash = path.trim_matches('/');
        let mut guard = self.inner.write().unwrap();
        guard.objects.remove(clean_keep_slash);
        guard.objects.remove(clean_no_slash);
        guard.dirs.remove(clean_no_slash);
        Ok(())
    }

    async fn copy_object(&self, src_path: &str, dst_path: &str) -> VfsResult<ObjectStat> {
        self.check_rate_limit()?;
        let src = src_path.trim_matches('/');
        let dst = dst_path.trim_matches('/').to_string();
        let mut guard = self.inner.write().unwrap();
        let existing = guard
            .objects
            .get(src)
            .cloned()
            .ok_or_else(|| VfsError::NotFound(src.to_string()))?;
        let now = Timestamp::now();
        let stat = ObjectStat {
            path: dst.clone(),
            kind: existing.kind,
            size: existing.data.len() as u64,
            mtime: now,
            etag: Some(existing.etag.clone()),
            content_type: Some(existing.content_type.clone()),
        };
        let mut moved = existing;
        moved.mtime = now;
        guard.objects.insert(dst, moved);
        Ok(stat)
    }

    async fn rename_prefix(&self, old_prefix: &str, new_prefix: &str) -> VfsResult<u64> {
        self.check_rate_limit()?;
        let old_clean = old_prefix.trim_matches('/').to_string();
        let new_clean = new_prefix.trim_matches('/').to_string();
        if old_clean.is_empty() || new_clean.is_empty() {
            return Err(VfsError::InvalidArgument("empty prefix".into()));
        }
        let old_slash = format!("{old_clean}/");
        let new_slash = format!("{new_clean}/");

        let mut guard = self.inner.write().unwrap();
        let obj_keys: Vec<String> = guard
            .objects
            .keys()
            .filter(|k| *k == &old_clean || k.starts_with(&old_slash))
            .cloned()
            .collect();
        let dir_keys: Vec<String> = guard
            .dirs
            .iter()
            .filter(|d| *d == &old_clean || d.starts_with(&old_slash))
            .cloned()
            .collect();

        if obj_keys.is_empty() && dir_keys.is_empty() {
            return Err(VfsError::NotFound(old_clean));
        }

        let mut moved_count = 0u64;
        for k in obj_keys {
            if let Some(obj) = guard.objects.remove(&k) {
                let target = if k == old_clean {
                    new_clean.clone()
                } else {
                    format!("{new_slash}{}", &k[old_slash.len()..])
                };
                guard.objects.insert(target, obj);
                moved_count += 1;
            }
        }
        for d in dir_keys {
            guard.dirs.remove(&d);
            let target = if d == old_clean {
                new_clean.clone()
            } else {
                format!("{new_slash}{}", &d[old_slash.len()..])
            };
            guard.dirs.insert(target);
            moved_count += 1;
        }
        guard.dirs.insert(new_clean.clone());
        guard
            .recorded_prefix_renames
            .push((old_clean, new_clean));
        Ok(moved_count)
    }

    async fn mkdir(&self, path: &str) -> VfsResult<ObjectStat> {
        self.check_rate_limit()?;
        let clean = path.trim_matches('/').to_string();
        let mut guard = self.inner.write().unwrap();
        guard.dirs.insert(clean.clone());
        Ok(ObjectStat {
            path: clean,
            kind: EntryKind::Directory,
            size: 4096,
            mtime: Timestamp::now(),
            etag: None,
            content_type: Some("application/x-directory".to_string()),
        })
    }
}
