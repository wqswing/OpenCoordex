#![deny(unused)]
//! L2 Skills & Workers for OpenCoordex.
//!
//! This crate provides:
//! - Tool registry for managing available tools
//! - Built-in tools (read_artifact, echo, etc.)
//! - Code simplifier for AST-based skeletonization
//! - MCP adapter for external tool servers

pub mod access;
pub mod builtin;
pub mod code_simplifier;
pub mod composite_registry;
pub mod loader;
pub mod mcp_adapter;
pub mod mcp_pin;
pub mod mcp_registry;
pub mod network;
pub mod registry;

pub use access::{
    caller_roles, caller_user_id, check_visibility, denial_for_registry, log_access_denial,
    meets_clearance, normalize_role, PolicyTable, ToolAccessPolicy, VisibilityDenial,
    AUDIT_ACTION_TOOL_EXECUTE_DENIED, AUDIT_ACTION_TOOL_GET_DENIED,
    AUDIT_ACTION_TOOL_LIST_FILTERED,
};
pub use builtin::*;
pub use code_simplifier::{simplify_rust_code, SimplifiedCode};
pub use composite_registry::CompositeToolRegistry;
pub use loader::load_mcp_config;
pub use mcp_adapter::{McpTool, McpToolAdapter, McpTransport};
pub use mcp_pin::{canonical_json, tool_fingerprint, tools_combined_fingerprint};
pub use mcp_registry::{McpCapability, McpRegistry, McpServerInfo};
pub use registry::DefaultToolRegistry;
