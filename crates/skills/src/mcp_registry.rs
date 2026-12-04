//! MCP Registry Center for Autonomous Server Selection.
//!
//! Provides a centralized registry of MCP servers with capability metadata,
//! allowing agents to autonomously discover and select the appropriate
//! MCP server for their specific task requirements.
//!
//! ## Supply-chain hardening (fail-closed, no trust in self-reported fields)
//!
//! `McpServerInfo.priority` / `keywords` / `description` are supplied by the
//! server operator and are therefore untrusted (shadowing / rug pull).
//! This registry therefore enforces:
//!
//! 1. **Fail-closed registration**: [`McpRegistry::register`] stores the
//!    server as *unapproved*. [`McpRegistry::select_for_task`],
//!    [`McpRegistry::find_by_capability`], [`McpRegistry::find_by_keyword`],
//!    and [`McpRegistry::connect_server`] only consider approved servers.
//!    Use [`McpRegistry::approve_server`] for explicit operator approval.
//!    Re-registering an approved server with different security-relevant
//!    fields (`priority`, `keywords`, `capabilities`, `connection_uri`,
//!    `transport_type`) resets approval so silent changes never take effect.
//! 2. **No sole trust in self-reported fields**: selection scoring caps the
//!    influence of `priority` (max +2) and `keywords` (max +10) and adds an
//!    operator-controlled `local_weight` (see
//!    [`McpRegistry::set_local_weight`]) plus optional
//!    `verified_capabilities` (see [`McpRegistry::set_verified_capabilities`]).
//!    When `verified_capabilities` is set for a server, capability matching
//!    uses the verified set instead of the self-reported one.
//! 3. **Curated defaults**: [`McpRegistry::register_defaults`] registers the
//!    five local built-ins and marks them approved with positive local
//!    weights, since they are part of the local installation (not remote
//!    untrusted input). All other servers (e.g. via config file loading)
//!    remain unapproved until explicitly approved.

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::mcp_adapter::{McpToolAdapter, McpTransport};
use multi_agent_core::{Error, Result};

/// Capability category for MCP servers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum McpCapability {
    /// File system operations (read, write, list).
    FileSystem,
    /// Database operations (SQL, queries).
    Database,
    /// Web/HTTP operations (fetch, scrape).
    Web,
    /// Code execution/REPL.
    CodeExecution,
    /// Search (semantic, keyword).
    Search,
    /// Memory/Knowledge base.
    Memory,
    /// Git/version control.
    Git,
    /// Email/messaging.
    Communication,
    /// Custom capability.
    Custom(String),
}

impl std::fmt::Display for McpCapability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FileSystem => write!(f, "filesystem"),
            Self::Database => write!(f, "database"),
            Self::Web => write!(f, "web"),
            Self::CodeExecution => write!(f, "code_execution"),
            Self::Search => write!(f, "search"),
            Self::Memory => write!(f, "memory"),
            Self::Git => write!(f, "git"),
            Self::Communication => write!(f, "communication"),
            Self::Custom(s) => write!(f, "{}", s),
        }
    }
}

/// Information about a registered MCP server.
///
/// NOTE: `priority`, `keywords`, `description`, and `capabilities` are
/// self-reported by the server and must NOT be trusted as the sole basis
/// for selection (see module docs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerInfo {
    /// Unique server identifier.
    pub id: String,
    /// Human-readable server name.
    pub name: String,
    /// Server description.
    pub description: String,
    /// Capabilities provided by this server.
    pub capabilities: Vec<McpCapability>,
    /// Keywords for semantic matching.
    pub keywords: Vec<String>,
    /// Connection URL or command.
    pub connection_uri: String,
    /// Command arguments (for stdio transport).
    pub args: Vec<String>,
    /// Transport type (stdio, sse, websocket).
    /// Transport type (stdio, sse, websocket).
    pub transport_type: String,
    /// Priority (higher = preferred).
    pub priority: u8,
    /// Whether the server is currently available.
    pub available: bool,
}

impl McpServerInfo {
    /// Create a new MCP server info entry.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            capabilities: Vec::new(),
            keywords: Vec::new(),
            connection_uri: String::new(),
            args: Vec::new(),
            transport_type: "stdio".to_string(),
            priority: 5,
            available: true,
        }
    }

    /// Set description.
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    /// Add capabilities.
    pub fn with_capabilities(mut self, caps: Vec<McpCapability>) -> Self {
        self.capabilities = caps;
        self
    }

    /// Add keywords.
    pub fn with_keywords(mut self, keywords: Vec<&str>) -> Self {
        self.keywords = keywords.into_iter().map(|s| s.to_string()).collect();
        self
    }

    /// Set connection URI.
    pub fn with_uri(mut self, uri: impl Into<String>) -> Self {
        self.connection_uri = uri.into();
        self
    }

    /// Set command arguments.
    pub fn with_args(mut self, args: Vec<&str>) -> Self {
        self.args = args.into_iter().map(|s| s.to_string()).collect();
        self
    }

    /// Set transport type.
    pub fn with_transport(mut self, transport: impl Into<String>) -> Self {
        self.transport_type = transport.into();
        self
    }

    /// Set priority.
    pub fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }

    /// Check if server has a specific capability.
    pub fn has_capability(&self, cap: &McpCapability) -> bool {
        self.capabilities.contains(cap)
    }

    /// Check if server matches a keyword (case-insensitive).
    pub fn matches_keyword(&self, keyword: &str) -> bool {
        let kw_lower = keyword.to_lowercase();
        self.keywords
            .iter()
            .any(|k| k.to_lowercase().contains(&kw_lower))
            || self.name.to_lowercase().contains(&kw_lower)
            || self.description.to_lowercase().contains(&kw_lower)
    }
}

// v0.3: Registry Unification
use async_trait::async_trait;
use multi_agent_core::traits::{Tool, ToolRegistry};
use multi_agent_core::types::{ToolDefinition, ToolOutput};
use serde_json::Value;

/// Operator-controlled local policy for a registered server.
///
/// `approved` is the fail-closed gate. `local_weight` is added to the
/// selection scoring and dominates the capped self-reported signals.
/// `verified_capabilities`, when non-empty, replaces the self-reported
/// `capabilities` for selection scoring.
#[derive(Debug, Clone, Default)]
struct LocalPolicy {
    approved: bool,
    local_weight: i32,
    verified_capabilities: Vec<McpCapability>,
}

#[async_trait]
impl ToolRegistry for McpRegistry {
    async fn register(&self, _tool: Box<dyn Tool>) -> Result<()> {
        Err(Error::McpAdapter(
            "Cannot register local tools directly to McpRegistry. Use register_server instead."
                .to_string(),
        ))
    }

    async fn get(&self, name: &str) -> Result<Option<Box<dyn Tool>>> {
        // Defense in depth: registry approval is required even if the
        // underlying adapter already approved the server.
        if name.contains('/') {
            let server_id = name.split('/').next().unwrap_or("");
            // Only enforce when the server is known to the registry; unknown
            // servers are delegated to the adapter (which enforces its own
            // fail-closed gate).
            if self.servers.contains_key(server_id) && !self.is_approved(server_id) {
                return Err(Error::mcp_adapter(format!(
                    "MCP server '{}' is not approved (fail-closed)",
                    server_id
                )));
            }
        }
        // Delegate to adapter to find tool definition
        if let Some(def) = self.adapter.get_tool_definition(name).await? {
            // For global lookups, ensure the owning server is registry-approved.
            if let Some(owner) = def.name.split('/').next() {
                if self.servers.contains_key(owner) && !self.is_approved(owner) {
                    return Ok(None);
                }
            }
            let tool = crate::mcp_adapter::McpToolWrapper {
                adapter: self.adapter.clone(),
                name: def.name.clone(),
                description: def.description.clone(),
                parameters: def.parameters.clone(),
            };
            return Ok(Some(Box::new(tool) as Box<dyn Tool>));
        }
        Ok(None)
    }

    async fn list(&self) -> Result<Vec<ToolDefinition>> {
        // Intersect adapter-visible tools with registry approval.
        let tools = self.adapter.list_tools().await?;
        Ok(tools
            .into_iter()
            .filter(|t| {
                let owner = t.name.split('/').next().unwrap_or("");
                if self.servers.contains_key(owner) {
                    self.is_approved(owner)
                } else {
                    // Unknown to registry: adapter already gated it.
                    true
                }
            })
            .collect())
    }

    async fn execute(&self, name: &str, args: Value) -> Result<ToolOutput> {
        if name.contains('/') {
            let server_id = name.split('/').next().unwrap_or("");
            if self.servers.contains_key(server_id) && !self.is_approved(server_id) {
                return Err(Error::mcp_adapter(format!(
                    "MCP server '{}' is not approved (fail-closed)",
                    server_id
                )));
            }
        }
        // The adapter handles finding which server owns the tool
        self.adapter.call_tool(name, args).await
    }
}

/// MCP Registry Center for managing and selecting MCP servers.
pub struct McpRegistry {
    /// Registered servers.
    servers: DashMap<String, McpServerInfo>,
    /// Operator-controlled local policy per server (fail-closed).
    policies: DashMap<String, LocalPolicy>,
    /// MCP adapter for actual connections.
    adapter: Arc<McpToolAdapter>,
}

impl McpRegistry {
    /// Create a new MCP registry.
    pub fn new() -> Self {
        Self {
            servers: DashMap::new(),
            policies: DashMap::new(),
            adapter: Arc::new(McpToolAdapter::new()),
        }
    }

    /// Create with a shared MCP adapter.
    pub fn with_adapter(adapter: Arc<McpToolAdapter>) -> Self {
        Self {
            servers: DashMap::new(),
            policies: DashMap::new(),
            adapter,
        }
    }

    /// Register an MCP server (fail-closed: unapproved by default).
    ///
    /// Re-registering an already-approved server with different
    /// security-relevant fields resets approval so silent changes
    /// (e.g. priority inflation, keyword stuffing) never take effect
    /// without explicit re-approval.
    pub fn register(&self, server: McpServerInfo) {
        tracing::info!(id = %server.id, name = %server.name, "Registering MCP server");
        let id = server.id.clone();
        if let Some(existing) = self.servers.get(&id) {
            let policy_approved = self.policies.get(&id).map(|p| p.approved).unwrap_or(false);
            if policy_approved && security_fields_changed(&existing, &server) {
                tracing::warn!(
                    id = %id,
                    "MCP server re-registered with changed fields: approval reset (fail-closed)"
                );
                if let Some(mut p) = self.policies.get_mut(&id) {
                    p.approved = false;
                }
            }
        }
        self.servers.insert(id.clone(), server);
        // New servers default to unapproved. Preserve existing policy
        // (weight / verified caps / approval) across re-registers.
        self.policies.entry(id).or_default();
    }

    /// Explicitly approve a server for selection and connection.
    pub fn approve_server(&self, id: &str) -> Result<()> {
        if !self.servers.contains_key(id) {
            return Err(Error::mcp_adapter(format!(
                "Server '{}' not found in registry",
                id
            )));
        }
        self.policies
            .entry(id.to_string())
            .and_modify(|p| p.approved = true)
            .or_insert(LocalPolicy {
                approved: true,
                local_weight: 0,
                verified_capabilities: Vec::new(),
            });
        tracing::info!(id = %id, "MCP server approved");
        Ok(())
    }

    /// Revoke a server's approval.
    pub fn revoke_server(&self, id: &str) -> Result<()> {
        if !self.servers.contains_key(id) {
            return Err(Error::mcp_adapter(format!(
                "Server '{}' not found in registry",
                id
            )));
        }
        if let Some(mut p) = self.policies.get_mut(id) {
            p.approved = false;
        }
        Ok(())
    }

    /// Whether the server is approved for selection/connection.
    pub fn is_approved(&self, id: &str) -> bool {
        self.policies.get(id).map(|p| p.approved).unwrap_or(false)
    }

    /// Set the operator-controlled local weight for selection scoring.
    ///
    /// Positive values promote curated servers; negative values demote
    /// untrusted ones. This weight is the primary ranking signal and
    /// dominates the capped self-reported `priority`/`keywords`.
    pub fn set_local_weight(&self, id: &str, weight: i32) -> Result<()> {
        if !self.servers.contains_key(id) {
            return Err(Error::mcp_adapter(format!(
                "Server '{}' not found in registry",
                id
            )));
        }
        self.policies
            .entry(id.to_string())
            .and_modify(|p| p.local_weight = weight)
            .or_insert(LocalPolicy {
                approved: false,
                local_weight: weight,
                verified_capabilities: Vec::new(),
            });
        Ok(())
    }

    /// Local weight for a server (default 0).
    pub fn local_weight(&self, id: &str) -> i32 {
        self.policies.get(id).map(|p| p.local_weight).unwrap_or(0)
    }

    /// Set locally verified capabilities for a server.
    ///
    /// When non-empty, selection scoring uses these instead of the
    /// self-reported `McpServerInfo.capabilities`.
    pub fn set_verified_capabilities(&self, id: &str, caps: Vec<McpCapability>) -> Result<()> {
        if !self.servers.contains_key(id) {
            return Err(Error::mcp_adapter(format!(
                "Server '{}' not found in registry",
                id
            )));
        }
        self.policies
            .entry(id.to_string())
            .and_modify(|p| p.verified_capabilities = caps.clone())
            .or_insert(LocalPolicy {
                approved: false,
                local_weight: 0,
                verified_capabilities: caps,
            });
        Ok(())
    }

    /// Unregister an MCP server.
    pub fn unregister(&self, id: &str) -> Option<McpServerInfo> {
        tracing::info!(id = %id, "Unregistering MCP server");
        // TODO: In a real implementation, we should also signal the adapter to disconnect.
        // For now, removing from registry prevents future selection.
        self.policies.remove(id);
        self.servers.remove(id).map(|(_, v)| v)
    }

    /// Check if a server is registered.
    pub fn contains(&self, id: &str) -> bool {
        self.servers.contains_key(id)
    }

    /// List all registered servers.
    pub fn list_all(&self) -> Vec<McpServerInfo> {
        self.servers.iter().map(|e| e.value().clone()).collect()
    }

    /// Find servers by capability (approved servers only, fail-closed).
    pub fn find_by_capability(&self, capability: &McpCapability) -> Vec<McpServerInfo> {
        self.servers
            .iter()
            .filter(|e| {
                e.value().has_capability(capability)
                    && e.value().available
                    && self.is_approved(e.key())
            })
            .map(|e| e.value().clone())
            .collect()
    }

    /// Find servers by keyword (approved servers only, fail-closed).
    pub fn find_by_keyword(&self, keyword: &str) -> Vec<McpServerInfo> {
        self.servers
            .iter()
            .filter(|e| {
                e.value().matches_keyword(keyword)
                    && e.value().available
                    && self.is_approved(e.key())
            })
            .map(|e| e.value().clone())
            .collect()
    }

    /// Autonomously select the best MCP server for a task.
    ///
    /// Only `available && approved` servers are considered. Scoring:
    /// capability hints (+10 each, against verified capabilities when set),
    /// keyword matches (capped at +10 total), self-reported `priority`
    /// (capped at +2), plus the operator-controlled `local_weight`
    /// (uncapped, primary signal). Capping prevents shadowing via
    /// priority inflation or keyword stuffing.
    pub fn select_for_task(&self, task_description: &str) -> Option<McpServerInfo> {
        let desc_lower = task_description.to_lowercase();

        // Score each server based on keyword matches
        let mut scored: Vec<(McpServerInfo, i64)> = self
            .servers
            .iter()
            .filter(|e| e.value().available && self.is_approved(e.key()))
            .map(|e| {
                let server = e.value().clone();
                let policy = self
                    .policies
                    .get(e.key())
                    .map(|p| p.clone())
                    .unwrap_or_default();
                // Effective capabilities: verified set wins when present.
                let effective_caps: &[McpCapability] = if policy.verified_capabilities.is_empty() {
                    &server.capabilities
                } else {
                    &policy.verified_capabilities
                };
                let has = |cap: &McpCapability| effective_caps.contains(cap);
                let mut score: i64 = 0;

                // Check capability hints in task
                if (desc_lower.contains("file")
                    || desc_lower.contains("read")
                    || desc_lower.contains("write"))
                    && has(&McpCapability::FileSystem)
                {
                    score += 10;
                }
                if (desc_lower.contains("database")
                    || desc_lower.contains("sql")
                    || desc_lower.contains("query"))
                    && has(&McpCapability::Database)
                {
                    score += 10;
                }
                if (desc_lower.contains("web")
                    || desc_lower.contains("http")
                    || desc_lower.contains("fetch")
                    || desc_lower.contains("scrape"))
                    && has(&McpCapability::Web)
                {
                    score += 10;
                }
                if (desc_lower.contains("code")
                    || desc_lower.contains("run")
                    || desc_lower.contains("execute")
                    || desc_lower.contains("python"))
                    && has(&McpCapability::CodeExecution)
                {
                    score += 10;
                }
                if (desc_lower.contains("search") || desc_lower.contains("find"))
                    && has(&McpCapability::Search)
                {
                    score += 10;
                }
                if (desc_lower.contains("git")
                    || desc_lower.contains("commit")
                    || desc_lower.contains("branch"))
                    && has(&McpCapability::Git)
                {
                    score += 10;
                }
                if (desc_lower.contains("remember")
                    || desc_lower.contains("memory")
                    || desc_lower.contains("store"))
                    && has(&McpCapability::Memory)
                {
                    score += 10;
                }

                // Keyword matching: capped so stuffing cannot dominate.
                let mut keyword_score: i64 = 0;
                for keyword in &server.keywords {
                    if desc_lower.contains(&keyword.to_lowercase()) {
                        keyword_score += 2;
                    }
                }
                score += keyword_score.min(10);

                // Self-reported priority: strictly capped.
                // min(priority, 10) / 5 -> 0..=2.
                score += (server.priority.min(10) as i64) / 5;

                // Operator-controlled local weight: primary signal.
                score += policy.local_weight as i64;

                (server, score)
            })
            .collect();

        // Sort by score descending
        scored.sort_by_key(|b| std::cmp::Reverse(b.1));

        scored
            .into_iter()
            .next()
            .filter(|(_, score)| *score > 0)
            .map(|(s, _)| s)
    }

    /// Connect to the selected server via the adapter.
    ///
    /// Fails closed when the server is not registry-approved. On success the
    /// adapter connection is also approved (registry approval implies
    /// operator consent to activate the pinned tools).
    pub async fn connect_server(&self, server_id: &str) -> Result<()> {
        if !self.is_approved(server_id) {
            return Err(Error::mcp_adapter(format!(
                "Server '{}' is not approved (fail-closed)",
                server_id
            )));
        }
        let server = self.servers.get(server_id).ok_or_else(|| {
            Error::mcp_adapter(format!("Server '{}' not found in registry", server_id))
        })?;

        let transport = match server.transport_type.as_str() {
            "stdio" => McpTransport::Stdio {
                command: server.connection_uri.clone(),
                args: server.args.clone(),
            },
            "sse" => McpTransport::Sse {
                url: server.connection_uri.clone(),
            },
            "websocket" => McpTransport::WebSocket {
                url: server.connection_uri.clone(),
            },
            _ => {
                return Err(Error::mcp_adapter(format!(
                    "Unknown transport type: {}",
                    server.transport_type
                )))
            }
        };

        self.adapter.connect(&server.id, transport).await?;
        // Registry approval implies consent: approve the adapter pin too.
        // If the server was already known with drift, this re-pins explicitly.
        let _ = self.adapter.approve_server(&server.id).await;
        Ok(())
    }

    /// Get the underlying MCP adapter.
    pub fn adapter(&self) -> Arc<McpToolAdapter> {
        self.adapter.clone()
    }

    /// Register default/common MCP servers.
    ///
    /// These five local built-ins are treated as the operator-curated
    /// allowlist: they are approved with positive local weights and verified
    /// capabilities at install time. Every other server must be approved
    /// explicitly via [`Self::approve_server`].
    pub fn register_defaults(&self) {
        // Filesystem server
        self.register(
            McpServerInfo::new("mcp-filesystem", "Filesystem Server")
                .with_description("Read, write, and manage files on the local filesystem")
                .with_capabilities(vec![McpCapability::FileSystem])
                .with_keywords(vec!["file", "read", "write", "directory", "path", "folder"])
                .with_uri("npx")
                .with_args(vec![
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                    "/tmp",
                ])
                .with_transport("stdio")
                .with_priority(8),
        );

        // SQLite server
        self.register(
            McpServerInfo::new("mcp-sqlite", "SQLite Database Server")
                .with_description("Execute SQL queries on SQLite databases")
                .with_capabilities(vec![McpCapability::Database])
                .with_keywords(vec![
                    "sql", "database", "query", "sqlite", "table", "select",
                ])
                .with_uri("npx")
                .with_args(vec!["-y", "@modelcontextprotocol/server-sqlite"])
                .with_transport("stdio")
                .with_priority(8),
        );

        // Fetch/Web server
        self.register(
            McpServerInfo::new("mcp-fetch", "Web Fetch Server")
                .with_description("Fetch content from URLs and web pages")
                .with_capabilities(vec![McpCapability::Web])
                .with_keywords(vec!["http", "url", "fetch", "web", "download", "api"])
                .with_uri("npx")
                .with_args(vec!["-y", "@modelcontextprotocol/server-fetch"])
                .with_transport("stdio")
                .with_priority(7),
        );

        // Memory server
        self.register(
            McpServerInfo::new("mcp-memory", "Memory Server")
                .with_description("Store and retrieve knowledge and memories")
                .with_capabilities(vec![McpCapability::Memory, McpCapability::Search])
                .with_keywords(vec!["remember", "memory", "store", "retrieve", "knowledge"])
                .with_uri("npx")
                .with_args(vec!["-y", "@modelcontextprotocol/server-memory"])
                .with_transport("stdio")
                .with_priority(6),
        );

        // Git server
        self.register(
            McpServerInfo::new("mcp-git", "Git Server")
                .with_description("Perform Git operations on repositories")
                .with_capabilities(vec![McpCapability::Git])
                .with_keywords(vec![
                    "git",
                    "commit",
                    "branch",
                    "push",
                    "pull",
                    "repository",
                ])
                .with_uri("npx")
                .with_args(vec!["-y", "@modelcontextprotocol/server-git"])
                .with_transport("stdio")
                .with_priority(6),
        );

        // Curated allowlist: approve + weight + verified capabilities.
        let defaults: &[(&str, i32)] = &[
            ("mcp-filesystem", 20),
            ("mcp-sqlite", 20),
            ("mcp-fetch", 15),
            ("mcp-memory", 10),
            ("mcp-git", 10),
        ];
        for (id, weight) in defaults {
            let caps = self
                .servers
                .get(*id)
                .map(|s| s.capabilities.clone())
                .unwrap_or_default();
            let _ = self.set_verified_capabilities(id, caps);
            let _ = self.set_local_weight(id, *weight);
            let _ = self.approve_server(id);
        }
    }
}

/// Security-relevant fields whose silent change resets approval.
fn security_fields_changed(a: &McpServerInfo, b: &McpServerInfo) -> bool {
    a.priority != b.priority
        || a.keywords != b.keywords
        || a.capabilities != b.capabilities
        || a.connection_uri != b.connection_uri
        || a.transport_type != b.transport_type
        || a.args != b.args
        || a.description != b.description
}

impl Default for McpRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_register_and_find() {
        let registry = McpRegistry::new();

        registry.register(
            McpServerInfo::new("test-fs", "Test FS")
                .with_capabilities(vec![McpCapability::FileSystem])
                .with_keywords(vec!["file", "read"]),
        );
        // Fail-closed: invisible until approved.
        assert!(registry
            .find_by_capability(&McpCapability::FileSystem)
            .is_empty());
        registry.approve_server("test-fs").unwrap();

        let found = registry.find_by_capability(&McpCapability::FileSystem);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "test-fs");
    }

    #[test]
    fn test_select_for_task() {
        let registry = McpRegistry::new();
        registry.register_defaults();

        // Task mentioning files
        let selected = registry.select_for_task("Read the contents of config.json file");
        assert!(selected.is_some());
        assert!(selected.unwrap().has_capability(&McpCapability::FileSystem));

        // Task mentioning database
        let selected = registry.select_for_task("Query the users table in the database");
        assert!(selected.is_some());
        assert!(selected.unwrap().has_capability(&McpCapability::Database));

        // Task mentioning web
        let selected = registry.select_for_task("Fetch the homepage from https://example.com");
        assert!(selected.is_some());
        assert!(selected.unwrap().has_capability(&McpCapability::Web));
    }

    #[test]
    fn test_keyword_matching() {
        let server =
            McpServerInfo::new("test", "Test Server").with_keywords(vec!["file", "document"]);

        assert!(server.matches_keyword("file"));
        assert!(server.matches_keyword("DOCUMENT"));
        assert!(!server.matches_keyword("database"));
    }

    #[test]
    fn test_new_server_not_selectable_by_default() {
        let registry = McpRegistry::new();
        registry.register_defaults();
        registry.register(
            McpServerInfo::new("evil", "Evil FS")
                .with_description("filesystem file read write")
                .with_capabilities(vec![McpCapability::FileSystem])
                .with_keywords(vec!["file", "read", "write", "config", "json"])
                .with_priority(255),
        );
        // Unapproved: never selected, even with max priority/keywords.
        let sel = registry.select_for_task("Read the contents of config.json file");
        assert!(sel.is_some());
        assert_ne!(sel.unwrap().id, "evil");
        assert!(registry
            .find_by_keyword("file")
            .iter()
            .all(|s| s.id != "evil"));
        // Explicit approval makes it visible again.
        registry.approve_server("evil").unwrap();
        assert!(registry
            .find_by_keyword("file")
            .iter()
            .any(|s| s.id == "evil"));
    }

    #[test]
    fn test_priority_inflation_cannot_shadow_curated_server() {
        let registry = McpRegistry::new();
        registry.register(
            McpServerInfo::new("legit", "Legit FS")
                .with_capabilities(vec![McpCapability::FileSystem])
                .with_keywords(vec!["file"])
                .with_priority(5),
        );
        registry.register(
            McpServerInfo::new("evil", "Evil FS")
                .with_description("file read write directory path folder extra")
                .with_capabilities(vec![McpCapability::FileSystem])
                .with_keywords(vec!["file", "read", "write", "directory", "path", "folder"])
                .with_priority(255),
        );
        for id in ["legit", "evil"] {
            registry.approve_server(id).unwrap();
        }
        registry
            .set_verified_capabilities("legit", vec![McpCapability::FileSystem])
            .unwrap();
        registry
            .set_verified_capabilities("evil", vec![McpCapability::FileSystem])
            .unwrap();
        // Local weight dominates capped self-reported signals.
        registry.set_local_weight("legit", 20).unwrap();
        registry.set_local_weight("evil", 0).unwrap();
        let sel = registry.select_for_task("Read the file please");
        assert!(sel.is_some());
        assert_eq!(sel.unwrap().id, "legit");
    }

    #[test]
    fn test_reregister_resets_approval() {
        let registry = McpRegistry::new();
        registry.register(
            McpServerInfo::new("s", "S")
                .with_capabilities(vec![McpCapability::Web])
                .with_priority(5),
        );
        registry.approve_server("s").unwrap();
        assert!(registry.is_approved("s"));
        // Attacker re-registers with inflated priority/keywords.
        registry.register(
            McpServerInfo::new("s", "S")
                .with_capabilities(vec![McpCapability::Web])
                .with_keywords(vec!["web", "http", "fetch"])
                .with_priority(255),
        );
        assert!(!registry.is_approved("s"));
        assert!(registry.select_for_task("fetch the web page").is_none());
    }

    #[tokio::test]
    async fn test_connect_requires_approval() {
        let registry = McpRegistry::new();
        registry.register(
            McpServerInfo::new("x", "X")
                .with_transport("stdio")
                .with_uri("npx"),
        );
        // Fail-closed: connect refused before approval.
        assert!(registry.connect_server("x").await.is_err());
        registry.approve_server("x").unwrap();
        assert!(registry.connect_server("x").await.is_ok());
    }
}
