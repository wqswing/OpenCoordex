use multi_agent_core::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use tokio::fs;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub providers: Vec<ProviderDefinition>,
    /// 全局默认 provider（显式切换用：改这一个值即换，不用改代码）。
    /// 为空时走历史行为（第一个可用 provider）。
    #[serde(default)]
    pub default_provider: Option<String>,
    /// 按团队 / API key 的默认 provider 覆盖：`{ "team-a": "anthropic" }`。
    /// key 可以是团队名，也可以是 key 标识；命中时优先于全局默认。
    #[serde(default)]
    pub team_defaults: BTreeMap<String, String>,
    /// 按任务三档选型路由（快/省/强），见 [`TaskRoutes`]。
    #[serde(default)]
    pub task_routes: TaskRoutes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderDefinition {
    pub name: String,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub models: Vec<ModelDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelDefinition {
    pub id: String,
    pub cost_in: Option<f64>,
    pub cost_out: Option<f64>,
    pub capabilities: Vec<String>,
    pub max_tokens: Option<u32>,
    /// Model version (e.g. `2026-01-15`). Absent means unknown.
    #[serde(default)]
    pub version: Option<String>,
    /// Deployment snapshot / checkpoint id. Absent means unknown.
    #[serde(default)]
    pub snapshot: Option<String>,
    /// Parameter scale or inference profile (e.g. `70B`). Absent means unknown.
    #[serde(default)]
    pub parameters: Option<String>,
    /// Effective date `YYYY-MM-DD`. Absent means unknown.
    #[serde(default)]
    pub effective_from: Option<String>,
}

/// 按任务三档选型（快/省/强）的可配路由表。
///
/// 每档是一个按优先级排序的 `model@provider` 候选清单（兼容历史
/// `provider:model` 写法，读取时统一归一化为 `model@provider`）。
/// 选中档内按顺序做故障转移；全挂则明确报错，不编造结果。
///
/// 默认规则（也写在 `crates/model_gateway/ROUTING.md` 里）：
///
/// | 任务 | 档位 | 默认候选（按序） |
/// |---|---|---|
/// | 延迟敏感（快） | `latency_sensitive` | `gpt-4o-mini@openai`, `claude-3-haiku-20240307@anthropic` |
/// | 批量（省） | `batch` | `gpt-4o@openai`, `claude-3-5-sonnet-20241022@anthropic` |
/// | 复杂推理（强） | `reasoning` | `claude-3-5-sonnet-20241022@anthropic`, `gpt-4o@openai` |
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRoutes {
    /// 延迟敏感（快）。
    #[serde(default = "default_fast_routes")]
    pub latency_sensitive: Vec<String>,
    /// 批量（省）。
    #[serde(default = "default_batch_routes")]
    pub batch: Vec<String>,
    /// 复杂推理（强）。
    #[serde(default = "default_reasoning_routes")]
    pub reasoning: Vec<String>,
}

fn default_fast_routes() -> Vec<String> {
    vec![
        "openai:gpt-4o-mini".to_string(),
        "anthropic:claude-3-haiku-20240307".to_string(),
    ]
}

fn default_batch_routes() -> Vec<String> {
    vec![
        "openai:gpt-4o".to_string(),
        "anthropic:claude-3-5-sonnet-20241022".to_string(),
    ]
}

fn default_reasoning_routes() -> Vec<String> {
    vec![
        "anthropic:claude-3-5-sonnet-20241022".to_string(),
        "openai:gpt-4o".to_string(),
    ]
}

impl Default for TaskRoutes {
    fn default() -> Self {
        Self {
            latency_sensitive: default_fast_routes(),
            batch: default_batch_routes(),
            reasoning: default_reasoning_routes(),
        }
    }
}

impl ProviderConfig {
    pub async fn load(path: impl AsRef<Path>) -> Result<Self> {
        let content = fs::read_to_string(path).await.map_err(|e| {
            multi_agent_core::Error::gateway(format!("Failed to read provider config: {}", e))
        })?;

        let config: Self = serde_json::from_str(&content).map_err(|e| {
            multi_agent_core::Error::gateway(format!("Failed to parse provider config: {}", e))
        })?;

        Ok(config)
    }
}
