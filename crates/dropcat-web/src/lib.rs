pub mod auth;
pub mod backend;
pub mod http;
pub mod server;
pub mod tls;
pub mod ws;

pub use backend::{
    ChangeEvent, ChangeReceiver, MediaKind, MediaRequest, MediaResponse, RpcError, UploadEntry,
    UploadStore, WebRuntimeBackend,
};
pub use server::{WebServerConfig, WebServerModule, WebServerStatus};
pub use tls::{generate_self_signed_cert, validate_custom_pem, SelfSignedCertInfo, WebTlsMode};

pub const DEFAULT_WEB_PORT: u16 = 47891;
pub const WS_PROTOCOL_VERSION: u32 = 1;
