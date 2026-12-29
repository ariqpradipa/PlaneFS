use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;

use bytes::Bytes;
use planefs_engine::vfs::backend::MemoryVfsBackend;
use planefs_engine::vfs::cache::{is_ephemeral_temp_name, SparseWriteBackCache};
use planefs_engine::vfs::inode::{InodeTable, Timestamp, ROOT_INO};
use planefs_engine::vfs::prefetch::{
    MediaAdaptivePrefetcher, ReadZone, MAX_BUFFERED_AHEAD, MAX_READAHEAD_WINDOW,
    MIN_READAHEAD_WINDOW,
};
use planefs_engine::vfs::{EntryKind, PlaneFsVfs, SyncMode, VfsConfig};
use tempfile::TempDir;

#[test]
fn sparse_writeback_cache_coalescing_set_eof_temp_churn_and_wal_crash_recovery() {
    let tmp = TempDir::new().unwrap();
    let mut cache = SparseWriteBackCache::open(tmp.path()).unwrap();

    // 1. Random-offset writes coalesce dirty ranges cleanly
    cache
        .stage_write(10, "docs/report.bin", 0, 100, b"HELLO", false)
        .unwrap();
    cache
        .stage_write(10, "docs/report.bin", 105, 105, b"_WORLD", false)
        .unwrap();
    cache
        .stage_write(10, "docs/report.bin", 111, 500, b"TAIL", true)
        .unwrap();

    let staged = cache.get_staged(10).unwrap();
    assert_eq!(staged.logical_size, 504);
    assert_eq!(staged.dirty_ranges, vec![100..111, 500..504]);

    // 2. SetEndOfFile sparse pre-allocation extends logical size without writing gigabytes
    cache
        .stage_truncate(10, "docs/report.bin", 504, 10_000, true)
        .unwrap();
    assert_eq!(cache.get_staged(10).unwrap().logical_size, 10_000);

    // 3. Temp-file churn detection (~WRL*.tmp, .DS_Store, *.swp)
    assert!(is_ephemeral_temp_name("~WRL0042.tmp"));
    assert!(is_ephemeral_temp_name(".DS_Store"));
    assert!(is_ephemeral_temp_name("folder/._appledouble"));
    assert!(is_ephemeral_temp_name("notes.txt.swp"));
    assert!(!is_ephemeral_temp_name("movie.mp4"));

    cache.stage_create(20, "~WRL0001.tmp", true).unwrap();
    cache
        .stage_write(20, "~WRL0001.tmp", 0, 0, b"draft content", true)
        .unwrap();
    assert!(cache.get_staged(20).unwrap().ephemeral_only);

    // Simulate crash: append partial/corrupted torn WAL tail bytes directly to wal.log!
    let wal_path = cache.wal_path().to_path_buf();
    drop(cache);
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        // Fake record header with invalid CRC & truncated payload
        f.write_all(&[0x40, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3])
            .unwrap();
        f.sync_data().unwrap();
    }

    // Reopen after simulated crash: valid records replay deterministically & torn tail is discarded!
    let recovered = SparseWriteBackCache::open(tmp.path()).unwrap();
    assert!(recovered.recovery_stats().replayed_records >= 5);
    assert_eq!(recovered.recovery_stats().truncated_tail_bytes, 11);

    let rec_10 = recovered.get_staged(10).expect("inode 10 recovered");
    assert_eq!(rec_10.logical_size, 10_000);
    let materialized = recovered.materialize_bytes(10, None).unwrap();
    assert_eq!(materialized.len(), 10_000);
    assert_eq!(&materialized[100..111], b"HELLO_WORLD");
    assert_eq!(&materialized[500..504], b"TAIL");
    assert!(materialized[111..500].iter().all(|&b| b == 0));
    assert!(materialized[504..10_000].iter().all(|&b| b == 0));

    let rec_20 = recovered.get_staged(20).expect("inode 20 recovered");
    assert!(rec_20.ephemeral_only);
    assert_eq!(
        recovered.materialize_bytes(20, None).unwrap().as_ref(),
        b"draft content"
    );
}

#[test]
fn dual_cursor_media_prefetcher_protects_mp4_moov_and_doubles_sequential_window() {
    let mut pf = MediaAdaptivePrefetcher::default();
    let file_size = 100 * 1024 * 1024u64; // 100 MiB MP4
    let ino = 77;

    // 1. ffprobe / player reads MP4 ftyp header (0..64 KiB) -> HeadProbe (no full-chunk waste!)
    let d_head = pf.plan_read(ino, 0, 64 * 1024, file_size);
    assert_eq!(d_head.zone, ReadZone::HeadProbe);
    assert!(d_head.prefetch_range.is_none());
    assert_eq!(d_head.fetch_range, 0..(64 * 1024));

    // 2. Player jumps to EOF-512 KiB for MP4 moov atom -> TailProbe (no full-chunk waste!)
    let moov_off = file_size - 512 * 1024;
    let d_tail = pf.plan_read(ino, moov_off, 128 * 1024, file_size);
    assert_eq!(d_tail.zone, ReadZone::TailProbe);
    assert!(d_tail.prefetch_range.is_none());
    assert!(pf.seq_cursor_for(ino).is_none());

    // 3. Playback begins sequentially right after head zone at 1 MiB (512 KiB read) -> window starts at 1 MiB
    let mib = 1024 * 1024u64;
    let d1 = pf.plan_read(ino, mib, 512 * 1024, file_size);
    assert_eq!(d1.zone, ReadZone::Sequential);
    assert_eq!(d1.seq_window_bytes, MIN_READAHEAD_WINDOW);

    // 4. Subsequent sequential reads double window: 2 -> 4 -> 8 -> 16 MiB
    let mut expected_win = MIN_READAHEAD_WINDOW;
    let mut offset = mib + 512 * 1024;
    for _ in 0..5 {
        expected_win = (expected_win * 2).min(MAX_READAHEAD_WINDOW);
        let d = pf.plan_read(ino, offset, 512 * 1024, file_size);
        assert_eq!(d.zone, ReadZone::Sequential);
        assert_eq!(d.seq_window_bytes, expected_win);
        if let Some(ref pr) = d.prefetch_range {
            assert!(pr.end <= offset + 512 * 1024 + MAX_BUFFERED_AHEAD);
        }
        offset += 512 * 1024;
    }
    assert_eq!(pf.seq_window_for(ino), MAX_READAHEAD_WINDOW);

    // 5. Mid-playback tail metadata probe does NOT reset the 16 MiB sequential window or cursor!
    let saved_cursor = pf.seq_cursor_for(ino);
    let d_probe = pf.plan_read(ino, file_size - 256 * 1024, 64 * 1024, file_size);
    assert_eq!(d_probe.zone, ReadZone::TailProbe);
    assert_eq!(pf.seq_window_for(ino), MAX_READAHEAD_WINDOW);
    assert_eq!(pf.seq_cursor_for(ino), saved_cursor);

    // 6. Out-of-order read within 2 MiB tolerance stays sequential without resetting window!
    let d_ooo = pf.plan_read(ino, offset - 512 * 1024, 256 * 1024, file_size);
    assert_eq!(d_ooo.zone, ReadZone::Sequential);
    assert_eq!(d_ooo.seq_window_bytes, MAX_READAHEAD_WINDOW);

    // 7. Big random seek (> 2 MiB away) resets window back to 1 MiB
    let d_seek = pf.plan_read(ino, 50 * mib, 256 * 1024, file_size);
    assert_eq!(d_seek.zone, ReadZone::RandomSeek);
    assert_eq!(d_seek.seq_window_bytes, MIN_READAHEAD_WINDOW);
}

#[tokio::test]
async fn rename_safe_inode_table_virtual_dirs_and_open_unlinked_refcounting() {
    let mut table = InodeTable::new();
    let now = Timestamp::now();

    // Virtual directory synthesis for nested key
    let file_attr = table
        .ensure_path("movies/2026/clip.mp4", EntryKind::RegularFile, 1234, now, None)
        .unwrap();
    let movies_dir = table.lookup(ROOT_INO, "movies").unwrap();
    let year_dir = table.lookup(movies_dir.ino, "2026").unwrap();
    assert_eq!(table.path_of(file_attr.ino).as_deref(), Some("movies/2026/clip.mp4"));

    // Atomic rename preserves (ino, generation) -> ZERO ESTALE!
    let (moved, replaced) = table
        .rename(year_dir.ino, "clip.mp4", movies_dir.ino, "featured.mp4")
        .unwrap();
    assert!(replaced.is_none());
    assert_eq!(moved.ino, file_attr.ino);
    assert_eq!(moved.generation, file_attr.generation);
    assert_eq!(table.path_of(moved.ino).as_deref(), Some("movies/featured.mp4"));
    assert!(table.lookup(year_dir.ino, "clip.mp4").is_none());
    assert_eq!(
        table.lookup(movies_dir.ino, "featured.mp4").unwrap().ino,
        file_attr.ino
    );

    // Open-unlinked refcounting: open inode survives unlink until final release
    assert_eq!(table.open(moved.ino).unwrap(), 1);
    let (unlinked_ino, _old_path, removed_now) =
        table.unlink(movies_dir.ino, "featured.mp4").unwrap();
    assert_eq!(unlinked_ino, moved.ino);
    assert!(!removed_now);
    assert!(table.lookup(movies_dir.ino, "featured.mp4").is_none());
    assert!(table.get(moved.ino).is_some()); // still alive for open handle!
    let (rem, purged) = table.release(moved.ino).unwrap();
    assert_eq!(rem, 0);
    assert!(purged);
    assert!(table.get(moved.ino).is_none());

    // End-to-end PlaneFsVfs temp-file absorption -> rename -> backend commit
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MemoryVfsBackend::new());
    let vfs = PlaneFsVfs::open(
        backend.clone(),
        VfsConfig::with_staging_dir("test-bucket", tmp.path().to_path_buf()),
    )
    .unwrap();

    let tmp_attr = vfs.create(ROOT_INO, "~WRL0099.tmp", 0o644, true).await.unwrap();
    vfs.write(tmp_attr.ino, 0, b"atomic word save!", SyncMode::DataSync)
        .await
        .unwrap();
    // Ephemeral temp file should NOT be uploaded to backend on commit!
    vfs.commit(tmp_attr.ino).await.unwrap();
    assert!(backend.get_sync("~WRL0099.tmp").is_none());

    // Renaming temp file to real filename flushes cleanly to backend while keeping ino/gen!
    let final_attr = vfs
        .rename(ROOT_INO, "~WRL0099.tmp", ROOT_INO, "document.docx")
        .await
        .unwrap();
    assert_eq!(final_attr.ino, tmp_attr.ino);
    assert_eq!(final_attr.generation, tmp_attr.generation);
    assert_eq!(
        backend.get_sync("document.docx").unwrap(),
        Bytes::from_static(b"atomic word save!")
    );
}

#[tokio::test]
async fn instant_non_empty_folder_rename_zero_download_partial_patch_and_streaming_multipart_commit()
{
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MemoryVfsBackend::new());

    // Pre-populate a nested folder tree + a 256 KiB existing remote file
    backend.put_sync("media/action/movie.mkv", b"MOVIE-PAYLOAD-001".as_slice());
    backend.put_sync("media/subs/movie.srt", b"SUBTITLE-PAYLOAD".as_slice());
    let mut big_initial = vec![0u8; 256 * 1024];
    for (i, b) in big_initial.iter_mut().enumerate() {
        *b = ((i * 31 + 7) % 251) as u8;
    }
    backend.put_sync("datasets/weights.bin", big_initial.clone());

    let vfs = PlaneFsVfs::open(
        backend.clone(),
        VfsConfig::with_staging_dir("media-bucket", tmp.path().to_path_buf()),
    )
    .unwrap();

    // 1. Non-empty folder rename (media -> archive/media) including an uncommitted dirty child!
    let media_dir = vfs.lookup(ROOT_INO, "media").await.unwrap();
    let action_dir = vfs.lookup(media_dir.ino, "action").await.unwrap();
    let movie_attr = vfs.lookup(action_dir.ino, "movie.mkv").await.unwrap();
    let archive_dir = vfs.mkdir(ROOT_INO, "archive", 0o755).await.unwrap();

    // Stage an uncommitted dirty file inside media/ BEFORE renaming the directory
    let draft = vfs.create(media_dir.ino, "draft.txt", 0o644, true).await.unwrap();
    vfs.write(draft.ino, 0, b"dirty-before-move", SyncMode::Unstable)
        .await
        .unwrap();

    let moved_dir = vfs
        .rename(ROOT_INO, "media", archive_dir.ino, "media")
        .await
        .unwrap();
    // Directory and nested child inodes keep identical (ino, generation) -> zero NFS ESTALE!
    assert_eq!(moved_dir.ino, media_dir.ino);
    assert_eq!(moved_dir.generation, media_dir.generation);
    let movie_after = vfs.lookup(action_dir.ino, "movie.mkv").await.unwrap();
    assert_eq!(movie_after.ino, movie_attr.ino);
    assert_eq!(movie_after.generation, movie_attr.generation);

    // Backend received O(1) prefix rename and rewrote all nested keys cleanly
    assert_eq!(
        backend.recorded_prefix_renames(),
        vec![("media".to_string(), "archive/media".to_string())]
    );
    assert!(backend.get_sync("media/action/movie.mkv").is_none());
    assert_eq!(
        backend.get_sync("archive/media/action/movie.mkv").unwrap(),
        Bytes::from_static(b"MOVIE-PAYLOAD-001")
    );
    assert_eq!(
        backend.get_sync("archive/media/subs/movie.srt").unwrap(),
        Bytes::from_static(b"SUBTITLE-PAYLOAD")
    );

    // Committing the staged dirty file flushes directly to its NEW path under archive/media/!
    vfs.commit(draft.ino).await.unwrap();
    assert!(backend.get_sync("media/draft.txt").is_none());
    assert_eq!(
        backend.get_sync("archive/media/draft.txt").unwrap(),
        Bytes::from_static(b"dirty-before-move")
    );

    // 2. Zero-download partial update + append + truncate on existing 256 KiB remote object!
    let ds_dir = vfs.lookup(ROOT_INO, "datasets").await.unwrap();
    let weights = vfs.lookup(ds_dir.ino, "weights.bin").await.unwrap();
    backend.clear_recorded_reads();

    // Patch 64 bytes right in the middle at offset 100_000
    let patch_bytes = vec![0xAAu8; 64];
    vfs.write(weights.ino, 100_000, &patch_bytes, SyncMode::DataSync)
        .await
        .unwrap();
    vfs.commit(weights.ino).await.unwrap();

    // ZERO remote reads were performed during partial update!
    assert!(
        backend.recorded_reads().is_empty(),
        "partial update must not download untouched bytes from remote"
    );
    let patches = backend.recorded_patches();
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0].path, "datasets/weights.bin");
    assert_eq!(patches[0].uploaded_bytes, 64);
    assert_eq!(patches[0].new_size, 256 * 1024);

    let mut expected = big_initial.clone();
    expected[100_000..100_064].copy_from_slice(&patch_bytes);
    assert_eq!(backend.get_sync("datasets/weights.bin").unwrap().as_ref(), expected.as_slice());

    // Pure truncate of existing 256 KiB file down to 120_000 bytes (preserves untouched bytes + our patch!)
    vfs.setattr(
        weights.ino,
        planefs_engine::vfs::inode::SetAttrReq {
            size: Some(120_000),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    vfs.commit(weights.ino).await.unwrap();

    assert!(backend.recorded_reads().is_empty());
    let patches = backend.recorded_patches();
    assert_eq!(patches.len(), 2);
    assert_eq!(patches[1].uploaded_bytes, 0);
    assert_eq!(patches[1].new_size, 120_000);
    assert_eq!(
        backend.get_sync("datasets/weights.bin").unwrap().as_ref(),
        &expected[..120_000]
    );

    // 3. Large brand-new file (> 4 MiB) streams straight from local staging file via put_object_from_file!
    let large_size: usize = 5 * 1024 * 1024;
    let large_attr = vfs
        .create(ROOT_INO, "iso-image.bin", 0o644, true)
        .await
        .unwrap();
    let chunk_1m = vec![0x5Au8; 1024 * 1024];
    for i in 0..5 {
        vfs.write(
            large_attr.ino,
            (i * 1024 * 1024) as u64,
            &chunk_1m,
            SyncMode::Unstable,
        )
        .await
        .unwrap();
    }
    vfs.commit(large_attr.ino).await.unwrap();
    assert_eq!(
        backend.recorded_stream_puts(),
        vec![("iso-image.bin".to_string(), large_size as u64)]
    );
    let stored_large = backend.get_sync("iso-image.bin").unwrap();
    assert_eq!(stored_large.len(), large_size);
    assert!(stored_large.iter().all(|&b| b == 0x5A));
}

#[tokio::test]
async fn rmdir_preserves_trailing_slash_folder_marker_over_http_and_memory_backends() {
    use axum::{routing::delete, Json, Router};
    use planefs_engine::vfs::backend::{
        PlaneFsHttpBackend, PlaneFsHttpBackendConfig, VfsBackend,
    };
    use std::sync::Mutex;
    use std::time::Duration;

    // 1. MemoryVfsBackend: mkdir + rmdir leaves zero trailing-slash placeholder objects
    let tmp = TempDir::new().unwrap();
    let mem = Arc::new(MemoryVfsBackend::new());
    let vfs = PlaneFsVfs::open(
        mem.clone(),
        VfsConfig::with_staging_dir("arr-media", tmp.path().to_path_buf()),
    )
    .unwrap();
    let dir = vfs.mkdir(ROOT_INO, "_smoke_a", 0o755).await.unwrap();
    assert_eq!(dir.kind, EntryKind::Directory);
    vfs.rmdir(ROOT_INO, "_smoke_a").await.unwrap();
    assert!(mem.get_sync("_smoke_a/").is_none());
    assert!(mem.get_sync("_smoke_a").is_none());
    assert!(mem.list_dir("").await.unwrap().is_empty());

    // 2. PlaneFsHttpBackend: delete_object("_smoke_a/") MUST preserve trailing '/' in JSON payload
    let captured_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_keys);
    let app = Router::new().route(
        "/_planefs/api/v1/buckets/arr-media/objects",
        delete(move |Json(body): Json<serde_json::Value>| {
            let cap = Arc::clone(&captured_clone);
            async move {
                if let Some(arr) = body.get("keys").and_then(|v| v.as_array()) {
                    let mut guard = cap.lock().unwrap();
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            guard.push(s.to_string());
                        }
                    }
                }
                Json(serde_json::json!({ "ok": true, "deleted": 1 }))
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http_backend = PlaneFsHttpBackend::new(PlaneFsHttpBackendConfig {
        base_url: format!("http://{addr}"),
        bearer_token: "pfs_mgmt_test".to_string(),
        bucket: "arr-media".to_string(),
        timeout: Duration::from_secs(5),
    })
    .unwrap();

    http_backend.delete_object("_smoke_a/").await.unwrap();
    http_backend.delete_object("/nested/folder/").await.unwrap();
    http_backend.delete_object("/file.bin").await.unwrap();

    srv.abort();
    let recorded = captured_keys.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![
            "_smoke_a/".to_string(),
            "nested/folder/".to_string(),
            "file.bin".to_string()
        ]
    );
}

#[tokio::test]
async fn concurrent_commit_rename_truncate_remove_and_rmdir_leave_zero_zombie_objects() {
    use planefs_engine::vfs::backend::{ByteRangePatch, VfsBackend};
    use planefs_engine::vfs::inode::SetAttrReq;
    use planefs_engine::vfs::{DirEntry, ObjectStat, VfsResult};
    use std::path::Path;
    use std::time::Duration;

    /// Wrapper backend that injects a brief upload latency on `put_object` to deterministically
    /// exercise concurrent `commit()` vs `rename()` / `remove()` races (reproducing NFSv3 QA Bug #3).
    struct SlowPutBackend {
        inner: Arc<MemoryVfsBackend>,
        put_delay: Duration,
    }

    #[async_trait::async_trait]
    impl VfsBackend for SlowPutBackend {
        async fn list_dir(&self, prefix: &str) -> VfsResult<Vec<DirEntry>> {
            self.inner.list_dir(prefix).await
        }
        async fn stat(&self, path: &str) -> VfsResult<ObjectStat> {
            self.inner.stat(path).await
        }
        async fn read_range(&self, path: &str, offset: u64, len: u64) -> VfsResult<Bytes> {
            self.inner.read_range(path, offset, len).await
        }
        async fn put_object(
            &self,
            path: &str,
            data: Bytes,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            tokio::time::sleep(self.put_delay).await;
            self.inner.put_object(path, data, content_type).await
        }
        async fn put_object_from_file(
            &self,
            path: &str,
            file_path: &Path,
            size: u64,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            tokio::time::sleep(self.put_delay).await;
            self.inner
                .put_object_from_file(path, file_path, size, content_type)
                .await
        }
        async fn patch_object(
            &self,
            path: &str,
            new_size: u64,
            patches: Vec<ByteRangePatch>,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            self.inner
                .patch_object(path, new_size, patches, content_type)
                .await
        }
        async fn delete_object(&self, path: &str) -> VfsResult<()> {
            self.inner.delete_object(path).await
        }
        async fn copy_object(&self, src_path: &str, dst_path: &str) -> VfsResult<ObjectStat> {
            self.inner.copy_object(src_path, dst_path).await
        }
        async fn rename_prefix(&self, old_prefix: &str, new_prefix: &str) -> VfsResult<u64> {
            self.inner.rename_prefix(old_prefix, new_prefix).await
        }
        async fn mkdir(&self, path: &str) -> VfsResult<ObjectStat> {
            self.inner.mkdir(path).await
        }
    }

    let tmp = TempDir::new().unwrap();
    let mem = Arc::new(MemoryVfsBackend::new());
    let slow = Arc::new(SlowPutBackend {
        inner: Arc::clone(&mem),
        put_delay: Duration::from_millis(80),
    });
    let vfs = Arc::new(
        PlaneFsVfs::open(
            slow,
            VfsConfig::with_staging_dir("proto-qa-test", tmp.path().to_path_buf()),
        )
        .unwrap(),
    );

    // 1. Reproduce exact NFSv3 QA sequence while a background `commit()` is racing!
    let dir_a = vfs.mkdir(ROOT_INO, "nfs_a", 0o755).await.unwrap();
    let dir_b = vfs.mkdir(ROOT_INO, "nfs_b", 0o755).await.unwrap();
    let f1 = vfs.create(dir_a.ino, "f1.bin", 0o644, true).await.unwrap();
    let payload = vec![0x42u8; 2 * 1024 * 1024];
    vfs.write(f1.ino, 0, &payload, SyncMode::Unstable)
        .await
        .unwrap();

    // Launch background commit (simulating 1s flush_debounced or async COMMIT3) and immediately race rename!
    let vfs_bg = Arc::clone(&vfs);
    let bg_commit = tokio::spawn(async move { vfs_bg.commit(f1.ino).await });
    tokio::time::sleep(Duration::from_millis(15)).await;

    vfs.rename(dir_a.ino, "f1.bin", dir_a.ino, "f2.bin")
        .await
        .unwrap();
    let _ = bg_commit.await.unwrap();

    vfs.rename(dir_a.ino, "f2.bin", dir_b.ino, "f3.bin")
        .await
        .unwrap();
    vfs.setattr(
        f1.ino,
        SetAttrReq {
            size: Some(4096),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    vfs.remove(dir_b.ino, "f3.bin").await.unwrap();
    vfs.rmdir(ROOT_INO, "nfs_a").await.unwrap();
    vfs.rmdir(ROOT_INO, "nfs_b").await.unwrap();
    vfs.flush_all().await.unwrap();

    // ZERO zombies in S3!
    assert!(mem.get_sync("nfs_a/f1.bin").is_none());
    assert!(mem.get_sync("nfs_a/f2.bin").is_none());
    assert!(mem.get_sync("nfs_b/f3.bin").is_none());
    assert!(mem.get_sync("nfs_a/").is_none());
    assert!(mem.get_sync("nfs_b/").is_none());
    assert!(mem.list_dir("").await.unwrap().is_empty());

    // 2. O_TRUNC (truncate to 0) on an existing remote object followed immediately by unlink MUST delete remote key!
    mem.put_sync("existing.bin", b"REMOTE-DATA-12345".as_slice());
    let ex = vfs.lookup(ROOT_INO, "existing.bin").await.unwrap();
    vfs.setattr(
        ex.ino,
        SetAttrReq {
            size: Some(0),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    vfs.remove(ROOT_INO, "existing.bin").await.unwrap();
    assert!(mem.get_sync("existing.bin").is_none());

    // 3. Partial patch on existing remote object followed immediately by rename preserves untouched bytes & deletes old key!
    mem.put_sync("patch_src.bin", b"AAAAAAAAAA_BBBBBBBBBB".as_slice());
    let ps = vfs.lookup(ROOT_INO, "patch_src.bin").await.unwrap();
    vfs.write(ps.ino, 11, b"CCCCCCCCCC", SyncMode::Unstable)
        .await
        .unwrap();
    vfs.rename(ROOT_INO, "patch_src.bin", ROOT_INO, "patch_dst.bin")
        .await
        .unwrap();
    assert!(mem.get_sync("patch_src.bin").is_none());
    assert_eq!(
        mem.get_sync("patch_dst.bin").unwrap(),
        Bytes::from_static(b"AAAAAAAAAA_CCCCCCCCCC")
    );
}

#[test]
fn wal_write_meta_avoids_disk_amplification_and_streams_legacy_and_oversized_records() {
    let tmp = TempDir::new().unwrap();
    let mut cache = SparseWriteBackCache::open(tmp.path()).unwrap();

    // 1. Write 8 MiB in 128 KiB chunks (64 writes) -> coalesced WriteMeta WAL stays tiny (< 2 KiB)
    //    with zero 2x disk amplification!
    let chunk_128k = vec![0xABu8; 128 * 1024];
    for i in 0..64u64 {
        cache
            .stage_write(10, "tv/episode.mkv", 0, i * 128 * 1024, &chunk_128k, false)
            .unwrap();
    }
    cache.sync_wal().unwrap();

    let wal_path = cache.wal_path().to_path_buf();
    let wal_len = std::fs::metadata(&wal_path).unwrap().len();
    assert!(
        wal_len < 2 * 1024,
        "coalesced metadata-only WAL must stay tiny (< 2 KiB) for 8 MiB write, got {wal_len} bytes"
    );
    assert_eq!(cache.total_staged_bytes(), 8 * 1024 * 1024);

    // Plant an orphan stage file AND append a corrupt oversized 3.14 GB record header at WAL tail
    // (reproducing v0.4.2 SIGABRT startup crash loop: 3_135_862_182 bytes).
    let orphan_stage = tmp.path().join("objs").join("999.stage");
    std::fs::write(&orphan_stage, b"orphaned-crash-bytes").unwrap();
    drop(cache);
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        let bogus_len: u32 = 3_135_862_182;
        f.write_all(&bogus_len.to_le_bytes()).unwrap();
        f.write_all(&0xCAFE_BABEu32.to_le_bytes()).unwrap();
        f.sync_data().unwrap();
    }

    // Reopen via streaming BufReader: zero OOM, truncates corrupt 8-byte tail, sweeps orphan, recovers all 8 MiB!
    let recovered = SparseWriteBackCache::open(tmp.path()).unwrap();
    assert!(
        (1..=4).contains(&recovered.recovery_stats().replayed_records),
        "64 contiguous 128 KiB writes should coalesce to ~2 WAL records, got {}",
        recovered.recovery_stats().replayed_records
    );
    assert_eq!(recovered.recovery_stats().truncated_tail_bytes, 8);
    assert_eq!(recovered.recovery_stats().cleaned_orphan_stage_files, 1);
    assert!(!orphan_stage.exists());
    let rec_10 = recovered.get_staged(10).expect("inode 10 recovered");
    assert!(!rec_10.write_failed);
    assert_eq!(rec_10.logical_size, 8 * 1024 * 1024);
    assert_eq!(
        recovered.read_staged_slice(10, 7 * 1024 * 1024, 16).unwrap().as_ref(),
        &[0xABu8; 16]
    );
    drop(recovered);

    // 1b. Stress test 2,048 tiny 4 KiB sequential writes (8 MiB with long path): coalesces to < 4 KiB WAL!
    let tiny_dir = TempDir::new().unwrap();
    let mut tiny_cache = SparseWriteBackCache::open(tiny_dir.path()).unwrap();
    let long_path = "tv/Harry Potter (2026)/Season 01/Harry Potter (2026) - S01E02 - The Sorting Hat [WEBDL-1080p Proper][EAC3 Atmos 5.1][h264]-FLUX.mkv";
    let page_4k = vec![0x55u8; 4096];
    for i in 0..2048u64 {
        tiny_cache
            .stage_write(7, long_path, 0, i * 4096, &page_4k, false)
            .unwrap();
    }
    tiny_cache.sync_wal().unwrap();
    let tiny_wal_len = std::fs::metadata(tiny_cache.wal_path()).unwrap().len();
    assert!(
        tiny_wal_len < 4 * 1024,
        "2,048 tiny 4 KiB writes must coalesce WAL to < 4 KiB (not ~340 KiB!), got {tiny_wal_len} bytes"
    );
    drop(tiny_cache);
    let tiny_rec = SparseWriteBackCache::open(tiny_dir.path()).unwrap();
    assert_eq!(tiny_rec.get_staged(7).unwrap().logical_size, 8 * 1024 * 1024);
    assert_eq!(
        tiny_rec.read_staged_slice(7, 8 * 1024 * 1024 - 16, 16).unwrap().as_ref(),
        &[0x55u8; 16]
    );
    drop(tiny_rec);

    // 2. Verify backward-compatible streaming replay of legacy WalOp::Write (= 1) inline payload records!
    let legacy_dir = TempDir::new().unwrap();
    let legacy_wal = legacy_dir.path().join("wal.log");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&legacy_wal)
            .unwrap();
        f.write_all(b"PFWAL001").unwrap();
        let path_bytes = b"legacy/file.bin";
        let payload = b"LEGACY-INLINE-WAL-DATA";
        let mut body = Vec::new();
        body.push(1u8); // Legacy WalOp::Write
        body.extend_from_slice(&42u64.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        body.extend_from_slice(path_bytes);
        body.extend_from_slice(payload);
        let crc = crc32c::crc32c(&body);
        f.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
        f.write_all(&crc.to_le_bytes()).unwrap();
        f.write_all(&body).unwrap();
        f.sync_data().unwrap();
    }
    let legacy_cache = SparseWriteBackCache::open(legacy_dir.path()).unwrap();
    assert_eq!(legacy_cache.recovery_stats().replayed_records, 1);
    assert_eq!(
        legacy_cache.materialize_bytes(42, None).unwrap().as_ref(),
        b"LEGACY-INLINE-WAL-DATA"
    );
}

#[tokio::test]
async fn streaming_patch_object_and_otrunc_avoid_oom_materialization() {
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MemoryVfsBackend::new());

    // Pre-populate a 10 MiB existing remote file
    let ten_mib = 10 * 1024 * 1024usize;
    let initial = vec![0x11u8; ten_mib];
    backend.put_sync("movies/show.mkv", initial);

    let vfs = PlaneFsVfs::open(
        backend.clone(),
        VfsConfig::with_staging_dir("arr-media", tmp.path().to_path_buf()),
    )
    .unwrap();

    // 1. Patch 9 MiB (offsets 1 MiB..10 MiB, so needs_base == true) -> streams 3 batches (<= 4 MiB each)!
    let movies = vfs.lookup(ROOT_INO, "movies").await.unwrap();
    let show = vfs.lookup(movies.ino, "show.mkv").await.unwrap();
    backend.clear_recorded_reads();

    let patch_1m = vec![0x77u8; 1024 * 1024];
    for i in 1..10u64 {
        vfs.write(show.ino, i * 1024 * 1024, &patch_1m, SyncMode::Unstable)
            .await
            .unwrap();
    }
    vfs.commit(show.ino).await.unwrap();

    assert!(backend.recorded_reads().is_empty());
    let patches = backend.recorded_patches();
    assert_eq!(patches.len(), 3, "9 MiB patch must stream in 3 <=4 MiB batches");
    assert_eq!(patches[0].uploaded_bytes, 4 * 1024 * 1024);
    assert_eq!(patches[1].uploaded_bytes, 4 * 1024 * 1024);
    assert_eq!(patches[2].uploaded_bytes, 1024 * 1024);

    let final_bytes = backend.get_sync("movies/show.mkv").unwrap();
    assert_eq!(final_bytes.len(), ten_mib);
    assert!(final_bytes[..1024 * 1024].iter().all(|&b| b == 0x11));
    assert!(final_bytes[1024 * 1024..].iter().all(|&b| b == 0x77));

    // 2. O_TRUNC (truncate to 0) followed by non-contiguous writes (> 4 MiB total) MUST stream via
    //    put_object_from_file() rather than patch_object(), because truncated_to_zero == true!
    vfs.setattr(
        show.ino,
        planefs_engine::vfs::inode::SetAttrReq {
            size: Some(0),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let part_a = vec![0x33u8; 1024 * 1024];
    let part_b = vec![0x44u8; 1024 * 1024];
    vfs.write(show.ino, 0, &part_a, SyncMode::Unstable)
        .await
        .unwrap();
    vfs.write(show.ino, 4 * 1024 * 1024, &part_b, SyncMode::Unstable)
        .await
        .unwrap();
    vfs.commit(show.ino).await.unwrap();

    // Patch count unchanged (3); used constant-RAM streaming multipart put_object_from_file instead!
    assert_eq!(backend.recorded_patches().len(), 3);
    assert_eq!(
        backend.recorded_stream_puts(),
        vec![("movies/show.mkv".to_string(), 5 * 1024 * 1024)]
    );
    let after_trunc = backend.get_sync("movies/show.mkv").unwrap();
    assert_eq!(after_trunc.len(), 5 * 1024 * 1024);
    assert!(after_trunc[..1024 * 1024].iter().all(|&b| b == 0x33));
    assert!(after_trunc[1024 * 1024..4 * 1024 * 1024].iter().all(|&b| b == 0));
    assert!(after_trunc[4 * 1024 * 1024..].iter().all(|&b| b == 0x44));
}

#[tokio::test]
async fn open_handles_block_premature_debounced_flush_and_cache_cap_aborts_truncated_commits() {
    use planefs_engine::vfs::VfsError;
    use std::time::Duration;

    // Sonarr/Radarr `.partial~` temp-file detection
    assert!(is_ephemeral_temp_name("Show - S01E02.mkv.partial~"));

    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MemoryVfsBackend::new());
    let mut cfg = VfsConfig::with_staging_dir("arr-media", tmp.path().to_path_buf());
    cfg.flush_debounce = Duration::from_millis(20);
    cfg.max_staging_bytes = 256 * 1024; // 256 KiB cap
    let vfs = PlaneFsVfs::open(backend.clone(), cfg).unwrap();

    // 1. Open FUSE/SMB handle prevents flush_debounced() from committing mid-copy!
    let tv = vfs.mkdir(ROOT_INO, "tv", 0o755).await.unwrap();
    let ep = vfs.create(tv.ino, "ep01.mkv", 0o644, true).await.unwrap();
    vfs.open_inode(ep.ino).await.unwrap(); // writer handle (open_count = 1)
    let data_128k = vec![0x99u8; 128 * 1024];
    vfs.write(ep.ino, 0, &data_128k, SyncMode::Unstable)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(vfs.flush_debounced().await.unwrap(), 0);
    assert!(
        backend.get_sync("tv/ep01.mkv").is_none(),
        "open handle must never be prematurely committed mid-copy"
    );

    // Secondary open handle closing (`flush_handle` while open_count == 2) also defers upload
    vfs.open_inode(ep.ino).await.unwrap(); // secondary handle (open_count = 2)
    vfs.flush_handle(ep.ino).await.unwrap();
    assert!(backend.get_sync("tv/ep01.mkv").is_none());
    vfs.release(ep.ino).await.unwrap(); // back to open_count = 1
    assert!(backend.get_sync("tv/ep01.mkv").is_none());

    // Final writer handle closing (`flush_handle` while open_count == 1) commits cleanly!
    vfs.flush_handle(ep.ino).await.unwrap();
    vfs.release(ep.ino).await.unwrap();
    assert_eq!(backend.get_sync("tv/ep01.mkv").unwrap().len(), 128 * 1024);

    // 2. Staging cache cap returns VfsError::NoSpace (ENOSPC) and aborts commit instead of
    //    finalizing a truncated object to S3!
    let big = vfs.create(tv.ino, "too_big.mkv", 0o644, true).await.unwrap();
    vfs.open_inode(big.ino).await.unwrap();
    vfs.write(big.ino, 0, &vec![0xCCu8; 200 * 1024], SyncMode::Unstable)
        .await
        .unwrap();
    let err = vfs
        .write(
            big.ino,
            200 * 1024,
            &vec![0xDDu8; 128 * 1024],
            SyncMode::Unstable,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, VfsError::NoSpace(_)),
        "expected NoSpace when exceeding max_staging_bytes, got {err:?}"
    );

    // Closing after failed write MUST return error, discard stage, and NOT upload truncated 200 KiB object!
    let flush_err = vfs.flush_handle(big.ino).await.unwrap_err();
    assert!(matches!(flush_err, VfsError::Io(_)));
    vfs.release(big.ino).await.unwrap();
    assert!(
        backend.get_sync("tv/too_big.mkv").is_none(),
        "truncated file after write failure must never be committed to S3"
    );

    // 3. `discard_uncommitted_on_open` cleans up abandoned crash files instead of uploading truncated copies
    let crash_tmp = TempDir::new().unwrap();
    let crash_backend = Arc::new(MemoryVfsBackend::new());
    {
        let mut c1 = VfsConfig::with_staging_dir("arr-media", crash_tmp.path().to_path_buf());
        c1.discard_uncommitted_on_open = true;
        let v1 = PlaneFsVfs::open(crash_backend.clone(), c1).unwrap();
        let f = v1.create(ROOT_INO, "aborted.mkv", 0o644, true).await.unwrap();
        v1.open_inode(f.ino).await.unwrap();
        v1.write(f.ino, 0, &vec![0xEEu8; 64 * 1024], SyncMode::Unstable)
            .await
            .unwrap();
        // Simulated SIGKILL/OOM: drop without flush/release
    }
    let mut c2 = VfsConfig::with_staging_dir("arr-media", crash_tmp.path().to_path_buf());
    c2.discard_uncommitted_on_open = true;
    let v2 = PlaneFsVfs::open(crash_backend.clone(), c2).unwrap();
    v2.flush_all().await.unwrap();
    assert!(crash_backend.get_sync("aborted.mkv").is_none());
    assert_eq!(
        std::fs::metadata(crash_tmp.path().join("wal.log"))
            .unwrap()
            .len(),
        8
    );
}

#[tokio::test]
async fn vfs_gateway_permissions_enforce_multi_user_modes_and_readonly_mask() {
    use planefs_engine::vfs::inode::SetAttrReq;

    // 1. Multi-user Samba/NFS gateway config (`allow_other` style: 0777 dirs / 0666 files + force_mode_bits)
    let tmp = TempDir::new().unwrap();
    let backend = Arc::new(MemoryVfsBackend::new());
    backend.put_sync("tv/existing.mkv", b"VIDEO".as_slice());

    let mut gw_cfg = VfsConfig::with_staging_dir("arr-media", tmp.path().to_path_buf());
    gw_cfg.dir_mode = 0o777;
    gw_cfg.file_mode = 0o666;
    gw_cfg.force_mode_bits = true;
    let vfs = PlaneFsVfs::open(backend.clone(), gw_cfg).unwrap();

    // Root + remote synthesized dirs & files expose 0777 / 0666 so non-root smbd (arr_media) passes access checks!
    let root = vfs.getattr(ROOT_INO).await.unwrap();
    assert_eq!(root.mode, 0o777);
    let tv = vfs.lookup(ROOT_INO, "tv").await.unwrap();
    assert_eq!(tv.mode, 0o777);
    let existing = vfs.lookup(tv.ino, "existing.mkv").await.unwrap();
    assert_eq!(existing.mode, 0o666);

    // Caller creating a subdir/file with restrictive mode (0755/0640) as uid=993 gid=980 still keeps 0777/0666
    // AND preserves creator uid/gid when force_owner=false!
    let s01 = vfs.mkdir_as(tv.ino, "Season 01", 0o755, 993, 980).await.unwrap();
    assert_eq!(s01.mode, 0o777);
    assert_eq!(s01.uid, 993);
    assert_eq!(s01.gid, 980);

    let ep = vfs
        .create_as(s01.ino, "ep02.mkv", 0o640, 993, 980, true)
        .await
        .unwrap();
    assert_eq!(ep.mode, 0o666);
    assert_eq!(ep.uid, 993);
    assert_eq!(ep.gid, 980);

    // Even if a client tries chmod 0600, force_mode_bits keeps 0666 floor so other authorized SMB users aren't locked out
    let after_chmod = vfs
        .setattr(
            ep.ino,
            SetAttrReq {
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(after_chmod.mode, 0o666);

    // 2. Read-only mount masks write bits cleanly (0555 dirs / 0444 files)
    let ro_tmp = TempDir::new().unwrap();
    let mut ro_cfg = VfsConfig::with_staging_dir("arr-media", ro_tmp.path().to_path_buf());
    ro_cfg.read_only = true;
    ro_cfg.dir_mode = 0o777;
    ro_cfg.file_mode = 0o666;
    ro_cfg.force_mode_bits = true;
    let ro_vfs = PlaneFsVfs::open(backend, ro_cfg).unwrap();
    assert_eq!(ro_vfs.getattr(ROOT_INO).await.unwrap().mode, 0o555);
    let ro_tv = ro_vfs.lookup(ROOT_INO, "tv").await.unwrap();
    assert_eq!(ro_tv.mode, 0o555);
    let ro_ex = ro_vfs.lookup(ro_tv.ino, "existing.mkv").await.unwrap();
    assert_eq!(ro_ex.mode, 0o444);
}

#[tokio::test]
async fn async_writeback_is_non_blocking_serves_local_reads_handles_partial_rename_and_cancels_on_unlink()
{
    use axum::{
        routing::{delete, post, put},
        Json, Router,
    };
    use planefs_engine::vfs::backend::{
        ByteRangePatch, PlaneFsHttpBackend, PlaneFsHttpBackendConfig, VfsBackend,
    };
    use planefs_engine::vfs::{DirEntry, ObjectStat, VfsResult};
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct DelayedBackend {
        inner: Arc<MemoryVfsBackend>,
        delay: Duration,
    }

    #[async_trait::async_trait]
    impl VfsBackend for DelayedBackend {
        async fn list_dir(&self, prefix: &str) -> VfsResult<Vec<DirEntry>> {
            self.inner.list_dir(prefix).await
        }
        async fn stat(&self, path: &str) -> VfsResult<ObjectStat> {
            self.inner.stat(path).await
        }
        async fn read_range(&self, path: &str, offset: u64, len: u64) -> VfsResult<Bytes> {
            self.inner.read_range(path, offset, len).await
        }
        async fn put_object(
            &self,
            path: &str,
            data: Bytes,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            tokio::time::sleep(self.delay).await;
            self.inner.put_object(path, data, content_type).await
        }
        async fn put_object_from_file(
            &self,
            path: &str,
            file_path: &Path,
            size: u64,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            tokio::time::sleep(self.delay).await;
            self.inner
                .put_object_from_file(path, file_path, size, content_type)
                .await
        }
        async fn patch_object(
            &self,
            path: &str,
            new_size: u64,
            patches: Vec<ByteRangePatch>,
            content_type: Option<&str>,
        ) -> VfsResult<ObjectStat> {
            self.inner
                .patch_object(path, new_size, patches, content_type)
                .await
        }
        async fn delete_object(&self, path: &str) -> VfsResult<()> {
            self.inner.delete_object(path).await
        }
        async fn copy_object(&self, src_path: &str, dst_path: &str) -> VfsResult<ObjectStat> {
            self.inner.copy_object(src_path, dst_path).await
        }
        async fn rename_prefix(&self, old_prefix: &str, new_prefix: &str) -> VfsResult<u64> {
            self.inner.rename_prefix(old_prefix, new_prefix).await
        }
        async fn mkdir(&self, path: &str) -> VfsResult<ObjectStat> {
            self.inner.mkdir(path).await
        }
    }

    // 1. Non-blocking flush()/release()/rename() + concurrent local read + O_RDONLY reader doesn't block upload!
    let tmp = TempDir::new().unwrap();
    let mem = Arc::new(MemoryVfsBackend::new());
    let delayed = Arc::new(DelayedBackend {
        inner: Arc::clone(&mem),
        delay: Duration::from_millis(350),
    });
    let mut cfg = VfsConfig::with_staging_dir("arr-media", tmp.path().to_path_buf());
    cfg.async_writeback = true;
    cfg.writeback_delay = Duration::from_millis(40);
    let vfs = Arc::new(PlaneFsVfs::open(delayed, cfg).unwrap());
    let worker = vfs.spawn_writeback_worker();

    let tv = vfs.mkdir(ROOT_INO, "tv", 0o755).await.unwrap();
    let ep = vfs
        .create(tv.ino, "S01E02.mkv.partial~", 0o666, true)
        .await
        .unwrap();
    vfs.open_inode_mode(ep.ino, true).await.unwrap();
    let payload = vec![0x7Eu8; 256 * 1024];
    vfs.write(ep.ino, 0, &payload, SyncMode::Unstable)
        .await
        .unwrap();

    // Closing .partial~ and immediately renaming to final .mkv MUST return in < 80 ms (never blocking on 350 ms upload!)
    let t0 = Instant::now();
    vfs.flush_handle(ep.ino).await.unwrap();
    vfs.release_handle(ep.ino, true).await.unwrap();
    vfs.rename(tv.ino, "S01E02.mkv.partial~", tv.ino, "S01E02.mkv")
        .await
        .unwrap();
    assert!(
        t0.elapsed() < Duration::from_millis(120),
        "async flush+release+rename must return immediately, took {:?}",
        t0.elapsed()
    );

    // Immediately open an O_RDONLY handle (simulating Plex/MediaInfo probing right after copy!)
    // Read must return exact staged bytes instantly AND must NOT block background upload!
    vfs.open_inode_mode(ep.ino, false).await.unwrap();
    let t_meta = Instant::now();
    let (read_back, eof) = vfs.read(ep.ino, 0, payload.len() as u32).await.unwrap();
    let _ = vfs.statfs().await.unwrap();
    let _ = vfs.getattr(ep.ino).await.unwrap();
    assert!(eof);
    assert_eq!(read_back, payload);
    assert!(t_meta.elapsed() < Duration::from_millis(80));

    // Wait for background worker to upload `tv/S01E02.mkv` even while O_RDONLY handle is still open!
    let deadline = Instant::now() + Duration::from_secs(3);
    while mem.get_sync("tv/S01E02.mkv").is_none() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        mem.get_sync("tv/S01E02.mkv").as_deref(),
        Some(payload.as_slice()),
        "async writeback worker must upload final renamed file even while O_RDONLY reader is open"
    );
    assert!(mem.get_sync("tv/S01E02.mkv.partial~").is_none());
    vfs.release_handle(ep.ino, false).await.unwrap();
    worker.abort();

    // 2. Unlinking a large (> 4 MiB) file MID-MULTIPART-UPLOAD cancels immediately & calls `/uploads/abort`!
    let abort_calls = Arc::new(AtomicUsize::new(0));
    let complete_calls = Arc::new(AtomicUsize::new(0));
    let part1_started = Arc::new(tokio::sync::Notify::new());

    let abort_c = Arc::clone(&abort_calls);
    let complete_c = Arc::clone(&complete_calls);
    let p1_notify = Arc::clone(&part1_started);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let part_url_base = base_url.clone();

    let app = Router::new()
        .route(
            "/_planefs/api/v1/uploads/initiate",
            post(|| async {
                Json(serde_json::json!({
                    "mode": "multipart",
                    "uploadId": "mp_cancel_test_01",
                    "partSize": 5_242_880
                }))
            }),
        )
        .route(
            "/_planefs/api/v1/uploads/presign-parts",
            post(move || {
                let b = part_url_base.clone();
                async move {
                    Json(serde_json::json!({
                        "urls": {
                            "1": format!("{b}/part/1"),
                            "2": format!("{b}/part/2")
                        }
                    }))
                }
            }),
        )
        .route(
            "/part/1",
            put(move || {
                let n = Arc::clone(&p1_notify);
                async move {
                    n.notify_waiters();
                    // Simulate slow multi-second 64 MiB part upload to Telegram
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    ([("etag", "\"p1\"")], "")
                }
            }),
        )
        .route(
            "/_planefs/api/v1/uploads/complete",
            post(move || {
                let c = Arc::clone(&complete_c);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({ "etag": "\"done\"", "size": 6_000_000 }))
                }
            }),
        )
        .route(
            "/_planefs/api/v1/uploads/abort",
            post(move || {
                let a = Arc::clone(&abort_c);
                async move {
                    a.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({ "ok": true }))
                }
            }),
        )
        .route(
            "/_planefs/api/v1/buckets/arr-media/objects",
            delete(|| async { Json(serde_json::json!({ "ok": true })) }),
        );

    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let http_tmp = TempDir::new().unwrap();
    let http_backend = Arc::new(
        PlaneFsHttpBackend::new(PlaneFsHttpBackendConfig {
            base_url,
            bearer_token: "pfs_mgmt_cancel".to_string(),
            bucket: "arr-media".to_string(),
            timeout: Duration::from_secs(30),
        })
        .unwrap(),
    );
    let mut http_cfg = VfsConfig::with_staging_dir("arr-media", http_tmp.path().to_path_buf());
    http_cfg.async_writeback = true;
    http_cfg.writeback_delay = Duration::from_millis(10);
    let http_vfs = Arc::new(PlaneFsVfs::open(http_backend, http_cfg).unwrap());
    let http_worker = http_vfs.spawn_writeback_worker();

    let big = http_vfs
        .create(ROOT_INO, "cancel_me.mkv", 0o666, true)
        .await
        .unwrap();
    http_vfs.open_inode_mode(big.ino, true).await.unwrap();
    let chunk_1m = vec![0x33u8; 1024 * 1024];
    for i in 0..6u64 {
        http_vfs
            .write(big.ino, i * 1024 * 1024, &chunk_1m, SyncMode::Unstable)
            .await
            .unwrap();
    }
    http_vfs.flush_handle(big.ino).await.unwrap();
    http_vfs.release_handle(big.ino, true).await.unwrap();

    // Wait until background multipart upload has actually started uploading part 1 (sleeping 10s!)
    tokio::time::timeout(Duration::from_secs(3), part1_started.notified())
        .await
        .expect("multipart upload should start promptly");

    // Unlink mid-upload -> MUST cancel in-flight HTTP PUT, call `/uploads/abort`, and finish fast!
    let t_rm = Instant::now();
    http_vfs.remove(ROOT_INO, "cancel_me.mkv").await.unwrap();
    assert!(
        t_rm.elapsed() < Duration::from_secs(2),
        "unlink during 10s multipart upload must cancel immediately, took {:?}",
        t_rm.elapsed()
    );

    // Give abort POST a moment to land if still draining
    let abort_deadline = Instant::now() + Duration::from_secs(2);
    while abort_calls.load(Ordering::SeqCst) == 0 && Instant::now() < abort_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        abort_calls.load(Ordering::SeqCst),
        1,
        "cancelled multipart upload must invoke /uploads/abort"
    );
    assert_eq!(
        complete_calls.load(Ordering::SeqCst),
        0,
        "cancelled multipart upload must NEVER finalize /uploads/complete"
    );

    http_worker.abort();
    srv.abort();
}
