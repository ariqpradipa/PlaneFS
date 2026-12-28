//! Pure-Rust Tokio iSCSI Target (RFC 7143 + SPC-5/SBC-4) + Mandatory NVMe WAL + CoW PFENC1 Slabs.

pub mod block_store;
pub mod chap;
pub mod pdu;
pub mod scsi;
pub mod target;

pub use block_store::{
    BlockStoreConfig, BlockStoreError, BlockStoreResult, BlockStoreTelemetry, CompactionStats,
    CowPfencBlockStore, MemorySlabBackend, PlaneFsHttpSlabBackend, SlabBackend,
    DEFAULT_SECTOR_SIZE, VIRTUAL_BLOCK_SIZE,
};
pub use chap::{compute_chap_response, decode_iscsi_hex, encode_iscsi_hex, ChapCredentials};
pub use target::{
    IscsiTargetConfig, IscsiTargetHandle, IscsiTargetServer, TargetLunConfig, LOGIN_AUTH_FAILED,
    LOGIN_FORBIDDEN, LOGIN_NOT_FOUND, LOGIN_SESSION_CONFLICT, LOGIN_SUCCESS,
};
