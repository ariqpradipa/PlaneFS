//! Pure-Rust Single-Port NFSv3 (RFC 1813) + RFC 9289 RPC-with-TLS + Optional PORTMAP v2.

pub mod filehandle;
pub mod portmap;
pub mod rpc;
pub mod server;
pub mod xdr;

pub use filehandle::{FileHandleError, FileHandleKey, FileHandlePayload, FH_SIZE};
pub use portmap::{spawn_portmap_server, PortmapHandle};
pub use server::{
    build_nfs_tls_server_config, NfsServer, NfsServerConfig, NfsServerHandle, NFS3ERR_BADHANDLE,
    NFS3ERR_JUKEBOX, NFS3_OK,
};
