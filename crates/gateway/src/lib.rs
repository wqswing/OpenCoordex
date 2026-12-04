#![deny(unused)]
//! L0 Gateway & Router for OpenCoordex.
//!
//! This crate provides the HTTP entry point for the system,
//! including semantic caching and intent routing.

pub mod api_key;
pub mod audio;
pub mod auth;
pub mod idempotency;
pub mod labels;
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
pub use labels::{
    audit_entry_for_label, audit_entry_for_unlabeled_block, audit_metadata, content_hash,
    dashboard_badge, dashboard_detail, generate_label, label_for_result_text,
    unlabeled_approval_request, unlabeled_requires_approval, verify_label, AiContentLabel,
    LabelError, GENERATOR, LABEL_VERSION, UNLABELED_TOOL_NAME,
};
pub use router::DefaultRouter;
pub use semantic_cache::InMemorySemanticCache;
pub use server::{GatewayConfig, GatewayServer};
pub use vision::{ImageInfo, VisionProcessor};
