//! Dual-cursor media-adaptive prefetcher.
//!
//! Tracks head (`0..1 MiB`) and tail (`EOF - 2 MiB..EOF`) probe zones separately from the
//! sequential playback cursor so `ffprobe`, MP4 `moov` atom, and MKV Cues reads never waste
//! a full chunk download or reset an active mid-file sequential stream.
//! Sequential hits double the read-ahead window (`1 -> 2 -> 4 -> 8 -> 16 MiB`, capped at
//! `48 MiB` / 3 chunks buffered ahead) with `2 MiB` out-of-order tolerance.

use std::collections::{HashMap, VecDeque};
use std::ops::Range;

use bytes::Bytes;

pub const HEAD_ZONE_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const TAIL_ZONE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB
pub const OUT_OF_ORDER_TOLERANCE: u64 = 2 * 1024 * 1024; // 2 MiB
pub const MIN_READAHEAD_WINDOW: u64 = 1024 * 1024; // 1 MiB
pub const MAX_READAHEAD_WINDOW: u64 = 16 * 1024 * 1024; // 16 MiB
pub const MAX_BUFFERED_AHEAD: u64 = 48 * 1024 * 1024; // 48 MiB (3 x 16 MiB chunks)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadZone {
    HeadProbe,
    TailProbe,
    Sequential,
    RandomSeek,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefetchDecision {
    pub zone: ReadZone,
    /// Exact byte range to fetch synchronously on cache miss.
    pub fetch_range: Range<u64>,
    /// Optional asynchronous background read-ahead range.
    pub prefetch_range: Option<Range<u64>>,
    /// Current sequential read-ahead window size in bytes.
    pub seq_window_bytes: u64,
}

#[derive(Debug, Clone)]
struct StreamState {
    /// Tracks head-zone cursor (`0..1 MiB`).
    head_offset: u64,
    /// Tracks tail-zone cursor (`EOF - 2 MiB..EOF`).
    tail_offset: u64,
    /// Active sequential playback cursor.
    seq_next_offset: Option<u64>,
    /// Current adaptive sequential read-ahead window (`1 -> 2 -> 4 -> 8 -> 16 MiB`).
    seq_window: u64,
    /// Highest byte offset already scheduled/fetched ahead for the sequential stream.
    seq_prefetched_until: u64,
}

impl Default for StreamState {
    fn default() -> Self {
        Self {
            head_offset: 0,
            tail_offset: 0,
            seq_next_offset: None,
            seq_window: MIN_READAHEAD_WINDOW,
            seq_prefetched_until: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedSegment {
    ino: u64,
    offset: u64,
    data: Bytes,
}

pub struct MediaAdaptivePrefetcher {
    streams: HashMap<u64, StreamState>,
    segments: VecDeque<CachedSegment>,
    cached_bytes: usize,
    max_cache_bytes: usize,
}

impl Default for MediaAdaptivePrefetcher {
    fn default() -> Self {
        Self::new(MAX_BUFFERED_AHEAD as usize)
    }
}

impl MediaAdaptivePrefetcher {
    pub fn new(max_cache_bytes: usize) -> Self {
        Self {
            streams: HashMap::new(),
            segments: VecDeque::new(),
            cached_bytes: 0,
            max_cache_bytes: max_cache_bytes.max(1024 * 1024),
        }
    }

    pub fn plan_read(
        &mut self,
        ino: u64,
        offset: u64,
        len: u64,
        file_size: u64,
    ) -> PrefetchDecision {
        let req_end = offset.saturating_add(len).min(file_size);
        let state = self.streams.entry(ino).or_default();

        // Distinguish small head/tail metadata probes (MP4 moov, MKV Cues, ffprobe)
        // when the file is large enough to have distinct probe zones.
        let has_distinct_zones = file_size > (HEAD_ZONE_BYTES + TAIL_ZONE_BYTES);
        let tail_start = file_size.saturating_sub(TAIL_ZONE_BYTES);

        // Tail probe check: never reset seq cursor or pull a full 16 MiB chunk!
        if has_distinct_zones && offset >= tail_start {
            state.tail_offset = req_end;
            let fetch_end = req_end
                .max(offset.saturating_add(len.max(64 * 1024)))
                .min(file_size);
            return PrefetchDecision {
                zone: ReadZone::TailProbe,
                fetch_range: offset..fetch_end,
                prefetch_range: None,
                seq_window_bytes: state.seq_window,
            };
        }

        // Head probe check: if an active sequential stream is already past the head zone,
        // or this is an initial small metadata read inside `0..1 MiB`, handle on the head cursor
        // without clobbering the sequential cursor or over-fetching a full chunk.
        let seq_is_past_head = state
            .seq_next_offset
            .map(|n| n > HEAD_ZONE_BYTES + OUT_OF_ORDER_TOLERANCE)
            .unwrap_or(false);
        if has_distinct_zones
            && req_end <= HEAD_ZONE_BYTES
            && (seq_is_past_head || (state.seq_next_offset.is_none() && len <= 256 * 1024))
        {
            state.head_offset = req_end;
            let fetch_end = req_end.min(HEAD_ZONE_BYTES).min(file_size);
            return PrefetchDecision {
                zone: ReadZone::HeadProbe,
                fetch_range: offset..fetch_end,
                prefetch_range: None,
                seq_window_bytes: state.seq_window,
            };
        }

        // Sequential vs Random Seek classification with 2 MiB out-of-order tolerance
        let is_sequential = match state.seq_next_offset {
            Some(expected) => {
                let lo = expected.saturating_sub(OUT_OF_ORDER_TOLERANCE);
                let hi = expected.saturating_add(OUT_OF_ORDER_TOLERANCE);
                offset >= lo && offset <= hi
            }
            None => offset == 0 || offset <= HEAD_ZONE_BYTES,
        };

        if is_sequential {
            if state.seq_next_offset.is_some() {
                state.seq_window = (state.seq_window.saturating_mul(2)).min(MAX_READAHEAD_WINDOW);
            } else {
                state.seq_window = MIN_READAHEAD_WINDOW;
            }
            let next_expected = state
                .seq_next_offset
                .map(|prev| prev.max(req_end))
                .unwrap_or(req_end);
            state.seq_next_offset = Some(next_expected);

            let fetch_end = req_end
                .max(offset.saturating_add(len.max(256 * 1024)))
                .min(file_size);
            let max_ahead_end = next_expected
                .saturating_add(MAX_BUFFERED_AHEAD)
                .min(file_size);

            let prefetch_start = state.seq_prefetched_until.max(fetch_end);
            let prefetch_range = if prefetch_start < max_ahead_end {
                let prefetch_end = prefetch_start
                    .saturating_add(state.seq_window)
                    .min(max_ahead_end);
                state.seq_prefetched_until = prefetch_end;
                if prefetch_end > prefetch_start {
                    Some(prefetch_start..prefetch_end)
                } else {
                    None
                }
            } else {
                None
            };

            PrefetchDecision {
                zone: ReadZone::Sequential,
                fetch_range: offset..fetch_end,
                prefetch_range,
                seq_window_bytes: state.seq_window,
            }
        } else {
            // Random seek outside 2 MiB tolerance: reset window to 1 MiB at new cursor
            state.seq_window = MIN_READAHEAD_WINDOW;
            state.seq_next_offset = Some(req_end);
            let fetch_end = req_end
                .max(offset.saturating_add(len.max(256 * 1024)))
                .min(file_size);
            let prefetch_end = fetch_end
                .saturating_add(MIN_READAHEAD_WINDOW)
                .min(file_size);
            state.seq_prefetched_until = prefetch_end;
            let prefetch_range = if prefetch_end > fetch_end {
                Some(fetch_end..prefetch_end)
            } else {
                None
            };

            PrefetchDecision {
                zone: ReadZone::RandomSeek,
                fetch_range: offset..fetch_end,
                prefetch_range,
                seq_window_bytes: state.seq_window,
            }
        }
    }

    pub fn seq_window_for(&self, ino: u64) -> u64 {
        self.streams
            .get(&ino)
            .map(|s| s.seq_window)
            .unwrap_or(MIN_READAHEAD_WINDOW)
    }

    pub fn seq_cursor_for(&self, ino: u64) -> Option<u64> {
        self.streams.get(&ino).and_then(|s| s.seq_next_offset)
    }

    /// Attempts to satisfy `offset..offset+len` fully from cached segments.
    pub fn lookup_cached(&self, ino: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        if len == 0 {
            return Some(Vec::new());
        }
        let req_end = offset.saturating_add(len as u64);
        // Fast path: single segment covers the entire request
        for seg in self.segments.iter().rev() {
            if seg.ino != ino {
                continue;
            }
            let seg_end = seg.offset.saturating_add(seg.data.len() as u64);
            if seg.offset <= offset && seg_end >= req_end {
                let start = (offset - seg.offset) as usize;
                return Some(seg.data[start..start + len].to_vec());
            }
        }
        None
    }

    pub fn insert_segment(&mut self, ino: u64, offset: u64, data: Bytes) {
        if data.is_empty() {
            return;
        }
        let sz = data.len();
        self.segments.push_back(CachedSegment { ino, offset, data });
        self.cached_bytes = self.cached_bytes.saturating_add(sz);
        while self.cached_bytes > self.max_cache_bytes {
            if let Some(evicted) = self.segments.pop_front() {
                self.cached_bytes = self.cached_bytes.saturating_sub(evicted.data.len());
            } else {
                break;
            }
        }
    }

    pub fn invalidate(&mut self, ino: u64) {
        self.streams.remove(&ino);
        let mut new_bytes = 0usize;
        self.segments.retain(|seg| {
            if seg.ino == ino {
                false
            } else {
                new_bytes += seg.data.len();
                true
            }
        });
        self.cached_bytes = new_bytes;
    }

    pub fn cached_bytes(&self) -> usize {
        self.cached_bytes
    }
}
