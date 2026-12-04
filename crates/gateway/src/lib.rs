#![deny(unused)]
//! L0 Gateway & Router for OpenCoordex.
//!
//! This crate provides the HTTP entry point for the system,
//! including semantic caching and intent routing.

pub mod api_key;
pub mod audio;
pub mod auth;
pub mod idempotency;
pub mod research;
pub mod router;
pub mod routing_policy;
pub mod scheduler;
pub mod semantic_cache;
pub mod server;
pub mod trace;
pub mod vision;

pub use api_key::{
    VirtualKeyEntry, VirtualKeyIdentity, VirtualKeyPolicy, ENV_VIRTUAL_KEYS_FILE,
    VIRTUAL_KEY_HEADER,
};
pub use audio::{AudioFormat, AudioProcessor, TranscriptionResult};
pub use auth::{AuthConfig, AuthError, AuthMode, AuthUser};
pub use router::DefaultRouter;
pub use semantic_cache::InMemorySemanticCache;
pub use server::{GatewayConfig, GatewayServer};
pub use vision::{ImageInfo, VisionProcessor};
