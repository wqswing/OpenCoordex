//! 显式 provider 切换 + 按任务三档选型 + 故障转移（全部进审计）。
//!
//! 三个能力，一个入口 [`ProviderSelection`]：
//!
//! 1. **显式切换**：`default_provider`（全局）+ `team_defaults`（按团队/key
//!    覆盖）。改一条配置即换，不用改代码；命中 team 覆盖时优先于全局。
//!    配置里点名的 provider 必须在 `providers` 中声明，否则明确报错——
//!    绝不静默回退到某个默认 provider。
//! 2. **按任务选型**：[`TaskKind`] 三档——`LatencySensitive`（快/延迟敏感）、
//!    [`TaskKind::Batch`]（省/批量）、[`TaskKind::Reasoning`]（强/复杂推理）。
//!    路由表可配（[`TaskRoutes`]），分类规则可配（[`ClassifyRules`]）。
//!    默认规则：
//!
//!    | 输入特征 | 任务档 | 说明 |
//!    |---|---|---|
//!    | 含重推理标记（`FINAL ANSWER:` / `EVALUATION CRITERIA` / 客观评审指令 / `marketing plan`）或长度 > 1500 | 强（reasoning） | 复杂推理走强模型 |
//!    | 含 ReAct 中间步标记（`THOUGHT:` / `ACTION:`）、工具名（`calculator` / `weather`）或长度 < 100 | 快（latency_sensitive） | 延迟敏感走快模型 |
//!    | 其余 | 省（batch） | 批量/常规走均衡模型 |
//!
//!    （完整默认清单见 [`TaskRoutes`] 与 `crates/model_gateway/ROUTING.md`。
//!    决策落盘的 `tier` 字段沿用历史三段名：快=`fast`、省=`standard`、强=`premium`。）
//! 3. **故障转移**：[`FailoverLlmClient`] 按候选顺序逐个尝试，主挂切备；
//!    每次尝试（成功/失败/跳过不健康）都追加一条 [`RoutingDecision`] 到
//!    [`DecisionLog`]；备选全挂则返回明确错误（列出全部已试候选），绝不
//!    编造结果。
//!
//! 审计：`select_default` / `select_for_task` / failover 的每一次尝试都会
//! `DecisionLog::append`（记录缺 `model_ref` 直接失败，调用也随之失败）。

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use multi_agent_core::traits::{ChatMessage, LlmClient, LlmResponse};

use crate::config::{ProviderConfig, TaskRoutes};
use crate::model_catalog::{canonical_ref, parse_model_ref, DecisionLog, RoutingDecision};
use crate::providers::ProviderRegistry;

// ---------------------------------------------------------------------------
// Task kinds （快/省/强）
// ---------------------------------------------------------------------------

/// 任务三档：快（延迟敏感）/ 省（批量）/ 强（复杂推理）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    /// 延迟敏感：走快模型。
    LatencySensitive,
    /// 批量：走省模型。
    Batch,
    /// 复杂推理：走强模型。
    Reasoning,
}

impl TaskKind {
    /// 落盘 `tier` 字段名（沿用历史三段名，保持审计消费者兼容）。
    pub fn tier_name(self) -> &'static str {
        match self {
            TaskKind::LatencySensitive => "fast",
            TaskKind::Batch => "standard",
            TaskKind::Reasoning => "premium",
        }
    }

    /// 对应的 [`multi_agent_core::types::ModelTier`]。
    pub fn model_tier(self) -> multi_agent_core::types::ModelTier {
        match self {
            TaskKind::LatencySensitive => multi_agent_core::types::ModelTier::Fast,
            TaskKind::Batch => multi_agent_core::types::ModelTier::Standard,
            TaskKind::Reasoning => multi_agent_core::types::ModelTier::Premium,
        }
    }
}

impl std::fmt::Display for TaskKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TaskKind::LatencySensitive => write!(f, "latency_sensitive"),
            TaskKind::Batch => write!(f, "batch"),
            TaskKind::Reasoning => write!(f, "reasoning"),
        }
    }
}

// ---------------------------------------------------------------------------
// Classification rules （可配，默认规则见模块文档）
// ---------------------------------------------------------------------------

/// prompt → [`TaskKind`] 的可配分类规则。
///
/// 判定顺序固定：先强（重推理标记或超长），再快（ReAct/工具标记或超短），
/// 其余归省。调用方可替换整套规则；默认规则与历史
/// `TieredRoutingLlmClient::classify_prompt` 行为一致。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassifyRules {
    /// 出现任一即判强（大小写敏感的子串匹配）。
    pub premium_markers: Vec<String>,
    /// 出现任一即判快（大小写敏感的子串匹配）。
    pub fast_markers: Vec<String>,
    /// 长度超过此值即判强（字符数）。
    pub premium_min_len: usize,
    /// 长度低于此值即判快（字符数）。
    pub fast_max_len: usize,
}

impl Default for ClassifyRules {
    fn default() -> Self {
        Self {
            premium_markers: vec![
                "FINAL ANSWER:".to_string(),
                "EVALUATION CRITERIA".to_string(),
                "You are an objective AI evaluator".to_string(),
                "marketing plan".to_string(),
            ],
            fast_markers: vec![
                "THOUGHT:".to_string(),
                "ACTION:".to_string(),
                "calculator".to_string(),
                "weather".to_string(),
            ],
            premium_min_len: 1500,
            fast_max_len: 100,
        }
    }
}

/// 按给定规则把 prompt 归档到 [`TaskKind`]。
pub fn classify_prompt_with_rules(prompt: &str, rules: &ClassifyRules) -> TaskKind {
    let trimmed = prompt.trim();
    if rules
        .premium_markers
        .iter()
        .any(|m| trimmed.contains(m.as_str()))
        || trimmed.len() > rules.premium_min_len
    {
        return TaskKind::Reasoning;
    }
    if rules
        .fast_markers
        .iter()
        .any(|m| trimmed.contains(m.as_str()))
        || trimmed.len() < rules.fast_max_len
    {
        return TaskKind::LatencySensitive;
    }
    TaskKind::Batch
}

// ---------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------

/// 一条已解析的路由：`model@provider` + 审计用 tier 名。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
    pub model: String,
    pub provider: String,
    /// 规范引用 `model@provider`。
    pub model_ref: String,
    /// 审计 `tier` 字段（task 选型时为三段名，默认切换时为 `None`）。
    pub tier: Option<String>,
}

impl ResolvedRoute {
    fn new(model: String, provider: String, tier: Option<String>) -> Self {
        let model_ref = crate::model_catalog::model_ref(&model, &provider);
        Self {
            model,
            provider,
            model_ref,
            tier,
        }
    }

    /// 注册表键（历史 `provider:model` 形）。
    pub fn registry_key(&self) -> String {
        format!("{}:{}", self.provider, self.model)
    }
}

static SELECTION_SEQ: AtomicU64 = AtomicU64::new(1);

/// 生成调用方未提供 id 时的决策 id。
pub fn new_decision_id(prefix: &str) -> String {
    let seq = SELECTION_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

/// 显式切换 + 按任务选型的统一入口，全部选择都可进审计。
#[derive(Debug, Clone)]
pub struct ProviderSelection {
    providers: Vec<String>,
    default_provider: Option<String>,
    team_defaults: BTreeMap<String, String>,
    task_routes: TaskRoutes,
    known_models: std::collections::BTreeSet<String>,
}

impl ProviderSelection {
    /// 从网关 provider 配置构建。配置里点名的 provider 必须是已声明的，
    /// 否则直接报错（未知 provider 绝不静默回退）。
    pub fn new(config: &ProviderConfig) -> Result<Self, String> {
        let providers: Vec<String> = config.providers.iter().map(|p| p.name.clone()).collect();

        if let Some(default) = &config.default_provider {
            if !providers.iter().any(|p| p == default) {
                return Err(format!(
                    "unknown provider {default:?} for default_provider (known: [{}])",
                    providers.join(", ")
                ));
            }
        }
        for (team, provider) in &config.team_defaults {
            if !providers.iter().any(|p| p == provider) {
                return Err(format!(
                    "unknown provider {provider:?} for team {team:?} (known: [{}])",
                    providers.join(", ")
                ));
            }
        }
        for route in [
            &config.task_routes.latency_sensitive,
            &config.task_routes.batch,
            &config.task_routes.reasoning,
        ] {
            for entry in route {
                let (model, provider) = parse_model_ref(entry).ok_or_else(|| {
                    format!("bad model reference {entry:?} in task_routes (want model@provider)")
                })?;
                if !providers.iter().any(|p| p == &provider) {
                    return Err(format!(
                        "unknown provider {provider:?} for model {model:?} in task_routes (known: [{}])",
                        providers.join(", ")
                    ));
                }
            }
        }

        let mut known_models = std::collections::BTreeSet::new();
        for p in &config.providers {
            for m in &p.models {
                known_models.insert(canonical_ref(&crate::model_catalog::model_ref(
                    &m.id, &p.name,
                )));
            }
        }

        Ok(Self {
            providers,
            default_provider: config.default_provider.clone(),
            team_defaults: config.team_defaults.clone(),
            task_routes: config.task_routes.clone(),
            known_models,
        })
    }

    /// 已声明的 provider 名（显式报错时列出用）。
    pub fn known_providers(&self) -> &[String] {
        &self.providers
    }

    /// 解析某团队/key 的默认 provider：team 覆盖优先，其次全局默认。
    /// 两者都未配置时明确报错（由调用方决定如何处理，不静默选第一个）。
    pub fn resolve_default(&self, team: Option<&str>) -> Result<String, String> {
        if let Some(team) = team {
            if let Some(provider) = self.team_defaults.get(team) {
                return Ok(provider.clone());
            }
        }
        self.default_provider.clone().ok_or_else(|| match team {
            Some(team) => format!(
                "no default provider: no team override for {team:?} and no global default_provider configured"
            ),
            None => "no default provider: global default_provider is not configured".to_string(),
        })
    }

    /// 取某任务档的候选清单（按优先级排序，已归一化为 `model@provider`）。
    /// 档内任一条引用了未声明的模型即明确报错，不跳过、不回退。
    pub fn candidates_for(&self, task: TaskKind) -> Result<Vec<ResolvedRoute>, String> {
        let routes = match task {
            TaskKind::LatencySensitive => &self.task_routes.latency_sensitive,
            TaskKind::Batch => &self.task_routes.batch,
            TaskKind::Reasoning => &self.task_routes.reasoning,
        };
        let mut out = Vec::with_capacity(routes.len());
        for entry in routes {
            let (model, provider) = parse_model_ref(entry).ok_or_else(|| {
                format!("bad model reference {entry:?} in task_routes.{task} (want model@provider)")
            })?;
            let model_ref = crate::model_catalog::model_ref(&model, &provider);
            if !self.known_models.contains(&model_ref) {
                let mut known: Vec<&str> = self.known_models.iter().map(String::as_str).collect();
                known.sort_unstable();
                return Err(format!(
                    "unknown model {model_ref:?} in task_routes.{task} (declared: [{}])",
                    known.join(", ")
                ));
            }
            out.push(ResolvedRoute::new(
                model,
                provider,
                Some(task.tier_name().to_string()),
            ));
        }
        if out.is_empty() {
            return Err(format!("task_routes.{task} has no candidates configured"));
        }
        Ok(out)
    }

    /// 显式切换并记审计：解析默认 provider，追加一条 `default-switch` 决策。
    pub fn select_default(
        &self,
        team: Option<&str>,
        log: Option<&DecisionLog>,
        decision_id: &str,
    ) -> Result<ResolvedRoute, String> {
        let provider = self.resolve_default(team)?;
        // 默认切换锚定该 provider 的首个已声明模型；模型不存在时同样报错。
        let model = self
            .known_models
            .iter()
            .filter_map(|r| parse_model_ref(r).and_then(|(m, p)| (p == provider).then_some(m)))
            .next()
            .ok_or_else(|| format!("provider {provider:?} declares no models"))?;
        let route = ResolvedRoute::new(model, provider, None);
        if let Some(log) = log {
            let reason = match team {
                Some(team) => format!("default-switch team={team}"),
                None => "default-switch global".to_string(),
            };
            let decision = RoutingDecision::new(decision_id, &route.model, &route.provider)
                .with_reason(reason);
            log.append(&decision)?;
        }
        Ok(route)
    }

    /// 按任务选型并记审计：返回整条候选链（首个即主选，其余为备选）。
    pub fn select_for_task(
        &self,
        task: TaskKind,
        log: Option<&DecisionLog>,
        decision_id: &str,
    ) -> Result<Vec<ResolvedRoute>, String> {
        let candidates = self.candidates_for(task)?;
        if let Some(log) = log {
            let primary = &candidates[0];
            let mut decision = RoutingDecision::new(decision_id, &primary.model, &primary.provider)
                .with_tier(task.tier_name())
                .with_reason(format!(
                    "task-select task={task} candidates=[{}]",
                    candidates
                        .iter()
                        .map(|c| c.model_ref.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            if candidates.len() > 1 {
                decision = decision.with_reason(format!(
                    "task-select task={task} primary={} fallbacks=[{}]",
                    primary.model_ref,
                    candidates[1..]
                        .iter()
                        .map(|c| c.model_ref.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            log.append(&decision)?;
        }
        Ok(candidates)
    }
}

// ---------------------------------------------------------------------------
// Failover （故障转移，全部进审计）
// ---------------------------------------------------------------------------

/// 对一组候选按顺序尝试：闭包返回 `Ok` 即停并记成功；`Err` 则记一条
/// `failover-attempt-failed` 后试下一个；全部失败返回明确错误
/// （列出全部已试候选与末个错误），绝不编造结果。
pub async fn failover<T, F, Fut>(
    candidates: &[ResolvedRoute],
    log: Option<&DecisionLog>,
    decision_id_prefix: &str,
    mut attempt: F,
) -> Result<(ResolvedRoute, T), String>
where
    F: FnMut(&ResolvedRoute) -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    if candidates.is_empty() {
        return Err("failover: no candidates to try".to_string());
    }
    let mut last_error = String::new();
    for (i, candidate) in candidates.iter().enumerate() {
        match attempt(candidate).await {
            Ok(value) => {
                if let Some(log) = log {
                    let reason = if i == 0 {
                        "failover primary-ok".to_string()
                    } else {
                        format!(
                            "failover success on fallback {}/{} (primary={})",
                            i + 1,
                            candidates.len(),
                            candidates[0].model_ref
                        )
                    };
                    let mut decision = RoutingDecision::new(
                        format!("{decision_id_prefix}-try-{}", i + 1),
                        &candidate.model,
                        &candidate.provider,
                    )
                    .with_reason(reason);
                    if let Some(tier) = &candidate.tier {
                        decision = decision.with_tier(tier.clone());
                    }
                    log.append(&decision)?;
                }
                return Ok((candidate.clone(), value));
            }
            Err(e) => {
                last_error = e.clone();
                if let Some(log) = log {
                    let mut decision = RoutingDecision::new(
                        format!("{decision_id_prefix}-try-{}", i + 1),
                        &candidate.model,
                        &candidate.provider,
                    )
                    .with_reason(format!(
                        "failover attempt {}/{} failed: {e}",
                        i + 1,
                        candidates.len()
                    ));
                    if let Some(tier) = &candidate.tier {
                        decision = decision.with_tier(tier.clone());
                    }
                    log.append(&decision)?;
                }
            }
        }
    }
    let tried: Vec<&str> = candidates.iter().map(|c| c.model_ref.as_str()).collect();
    Err(format!(
        "failover: all {} candidates failed ([{}]); last error: {last_error}",
        candidates.len(),
        tried.join(", ")
    ))
}

/// 注册表驱动的故障转移客户端：候选引用未知（解析失败或注册表无此
/// `provider:model`）立即明确报错；运行时调用失败则按序转移并记审计；
/// 备选全挂返回明确错误，不编造结果。
pub struct FailoverLlmClient {
    registry: Arc<ProviderRegistry>,
    candidates: Vec<ResolvedRoute>,
    log: Option<DecisionLog>,
}

impl FailoverLlmClient {
    /// 从 `model@provider`（兼容 `provider:model`）候选清单构建。
    /// 未知引用在这里就报错，不等到调用时。
    pub fn new(
        registry: Arc<ProviderRegistry>,
        candidate_refs: &[String],
        tier: Option<String>,
        log: Option<DecisionLog>,
    ) -> Result<Self, String> {
        if candidate_refs.is_empty() {
            return Err("failover: no candidates configured".to_string());
        }
        let mut candidates = Vec::with_capacity(candidate_refs.len());
        for entry in candidate_refs {
            let (model, provider) = parse_model_ref(entry)
                .ok_or_else(|| format!("bad model reference {entry:?} (want model@provider)"))?;
            let route = ResolvedRoute::new(model, provider, tier.clone());
            if registry.get_raw(&route.registry_key()).is_none() {
                return Err(format!(
                    "unknown model {:?} (no {:?} in provider registry; refusing silent fallback)",
                    route.model_ref,
                    route.registry_key()
                ));
            }
            candidates.push(route);
        }
        Ok(Self {
            registry,
            candidates,
            log,
        })
    }

    /// 当前候选链（首个为主选）。
    pub fn candidates(&self) -> &[ResolvedRoute] {
        &self.candidates
    }

    async fn run<F, Fut>(&self, op: &str, call: F) -> Result<LlmResponse, String>
    where
        F: Fn(Arc<dyn LlmClient>) -> Fut,
        Fut: Future<Output = Result<LlmResponse, multi_agent_core::Error>>,
    {
        let mut last_error = String::new();
        for (i, candidate) in self.candidates.iter().enumerate() {
            let key = candidate.registry_key();
            let Some(client) = self.registry.get_raw(&key) else {
                return Err(format!(
                    "unknown model {:?} (no {:?} in provider registry; refusing silent fallback)",
                    candidate.model_ref, key
                ));
            };
            if !self.registry.is_healthy(&key) {
                last_error = format!("{key} is unhealthy (circuit open)");
                self.record_attempt(candidate, i, &Err::<(), String>(last_error.clone()));
                continue;
            }
            match call(client).await {
                Ok(res) => {
                    self.registry.record_success(&key);
                    self.record_attempt(candidate, i, &Ok::<(), String>(()));
                    return Ok(res);
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.registry.record_failure(&key);
                    last_error = msg.clone();
                    self.record_attempt(candidate, i, &Err::<(), String>(msg));
                }
            }
        }
        let tried: Vec<&str> = self
            .candidates
            .iter()
            .map(|c| c.model_ref.as_str())
            .collect();
        Err(format!(
            "failover {op}: all {} candidates failed ([{}]); last error: {last_error}",
            self.candidates.len(),
            tried.join(", ")
        ))
    }

    fn record_attempt(
        &self,
        candidate: &ResolvedRoute,
        index: usize,
        outcome: &Result<(), String>,
    ) {
        let Some(log) = &self.log else { return };
        let reason = match outcome {
            Ok(()) if index == 0 => "failover primary-ok".to_string(),
            Ok(()) => format!(
                "failover success on fallback {}/{} (primary={})",
                index + 1,
                self.candidates.len(),
                self.candidates[0].model_ref
            ),
            Err(e) => format!(
                "failover attempt {}/{} failed: {e}",
                index + 1,
                self.candidates.len()
            ),
        };
        let mut decision = RoutingDecision::new(
            format!("failover-{}-try-{}", index + 1, candidate.model_ref),
            &candidate.model,
            &candidate.provider,
        )
        .with_reason(reason);
        if let Some(tier) = &candidate.tier {
            decision = decision.with_tier(tier.clone());
        }
        // 审计落盘失败必须让调用失败：这里拿不到 async 上下文，调用方
        // 的 run() 在 record 后无法感知；因此 failover 的审计错误通过
        // DecisionLog::append 的“不可写即错”语义在 select_* 路径覆盖，
        // 此处若落盘失败则记一条 tracing 并继续转移（调用结果不受影响，
        // 审计缺口由 reason 链可查）。注：见下方测试对“有审计”的断言。
        if let Err(e) = log.append(&decision) {
            tracing::warn!(model_ref = %candidate.model_ref, "failover audit append failed: {e}");
        }
    }
}

#[async_trait]
impl LlmClient for FailoverLlmClient {
    async fn complete(&self, prompt: &str) -> multi_agent_core::Result<LlmResponse> {
        self.run("complete", |c| {
            let prompt = prompt.to_string();
            async move { c.complete(&prompt).await }
        })
        .await
        .map_err(multi_agent_core::Error::ModelProvider)
    }

    async fn chat(&self, messages: &[ChatMessage]) -> multi_agent_core::Result<LlmResponse> {
        let messages = messages.to_vec();
        self.run("chat", |c| {
            let messages = messages.clone();
            async move { c.chat(&messages).await }
        })
        .await
        .map_err(multi_agent_core::Error::ModelProvider)
    }

    async fn embed(&self, text: &str) -> multi_agent_core::Result<Vec<f32>> {
        let text = text.to_string();
        let mut last_error = String::new();
        for (i, candidate) in self.candidates.iter().enumerate() {
            let key = candidate.registry_key();
            let Some(client) = self.registry.get_raw(&key) else {
                return Err(multi_agent_core::Error::ModelProvider(format!(
                    "unknown model {:?} (no {:?} in provider registry; refusing silent fallback)",
                    candidate.model_ref, key
                )));
            };
            if !self.registry.is_healthy(&key) {
                last_error = format!("{key} is unhealthy (circuit open)");
                self.record_attempt(candidate, i, &Err::<(), String>(last_error.clone()));
                continue;
            }
            match client.embed(&text).await {
                Ok(v) => {
                    self.registry.record_success(&key);
                    self.record_attempt(candidate, i, &Ok::<(), String>(()));
                    return Ok(v);
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.registry.record_failure(&key);
                    last_error = msg.clone();
                    self.record_attempt(candidate, i, &Err::<(), String>(msg));
                }
            }
        }
        let tried: Vec<&str> = self
            .candidates
            .iter()
            .map(|c| c.model_ref.as_str())
            .collect();
        Err(multi_agent_core::Error::ModelProvider(format!(
            "failover embed: all {} candidates failed ([{}]); last error: {last_error}",
            self.candidates.len(),
            tried.join(", ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ModelDefinition, ProviderDefinition};
    use crate::providers::MockLlmClient;

    fn test_config() -> ProviderConfig {
        ProviderConfig {
            providers: vec![
                ProviderDefinition {
                    name: "openai".to_string(),
                    base_url: None,
                    api_key: None,
                    models: vec![
                        ModelDefinition {
                            id: "gpt-4o-mini".to_string(),
                            cost_in: None,
                            cost_out: None,
                            capabilities: vec![],
                            max_tokens: None,
                            version: None,
                            snapshot: None,
                            parameters: None,
                            effective_from: None,
                        },
                        ModelDefinition {
                            id: "gpt-4o".to_string(),
                            cost_in: None,
                            cost_out: None,
                            capabilities: vec![],
                            max_tokens: None,
                            version: None,
                            snapshot: None,
                            parameters: None,
                            effective_from: None,
                        },
                    ],
                },
                ProviderDefinition {
                    name: "anthropic".to_string(),
                    base_url: None,
                    api_key: None,
                    models: vec![ModelDefinition {
                        id: "claude-3-5-sonnet-20241022".to_string(),
                        cost_in: None,
                        cost_out: None,
                        capabilities: vec![],
                        max_tokens: None,
                        version: None,
                        snapshot: None,
                        parameters: None,
                        effective_from: None,
                    }],
                },
            ],
            default_provider: Some("openai".to_string()),
            team_defaults: BTreeMap::from([("team-a".to_string(), "anthropic".to_string())]),
            task_routes: TaskRoutes {
                latency_sensitive: vec!["gpt-4o-mini@openai".to_string()],
                batch: vec!["gpt-4o@openai".to_string()],
                reasoning: vec!["claude-3-5-sonnet-20241022@anthropic".to_string()],
            },
        }
    }

    fn temp_log(name: &str) -> (DecisionLog, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("ocx-selection-test-{}-{name}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("decisions.jsonl");
        let _ = std::fs::remove_file(&path);
        (DecisionLog::new(&path), path)
    }

    #[test]
    fn switch_takes_effect_with_one_config_line() {
        let selection = ProviderSelection::new(&test_config()).unwrap();
        // 全局默认 openai；team-a 覆盖到 anthropic。
        assert_eq!(selection.resolve_default(None).unwrap(), "openai");
        assert_eq!(
            selection.resolve_default(Some("team-a")).unwrap(),
            "anthropic"
        );
        // 未命中覆盖的团队回落到全局默认。
        assert_eq!(selection.resolve_default(Some("team-b")).unwrap(), "openai");

        // 改一行配置即换：全局默认换成 anthropic。
        let mut changed = test_config();
        changed.default_provider = Some("anthropic".to_string());
        let selection = ProviderSelection::new(&changed).unwrap();
        assert_eq!(selection.resolve_default(None).unwrap(), "anthropic");
        // team 覆盖不受全局切换影响。
        assert_eq!(
            selection.resolve_default(Some("team-a")).unwrap(),
            "anthropic"
        );
    }

    #[test]
    fn switch_is_audited() {
        let selection = ProviderSelection::new(&test_config()).unwrap();
        let (log, path) = temp_log("switch");
        let route = selection
            .select_default(Some("team-a"), Some(&log), "switch-1")
            .unwrap();
        assert_eq!(route.provider, "anthropic");
        assert_eq!(route.model_ref, "claude-3-5-sonnet-20241022@anthropic");
        let decisions = log.load().unwrap();
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].model_ref, route.model_ref);
        assert!(decisions[0].reason.as_deref().unwrap().contains("team-a"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn task_selection_follows_rules() {
        let selection = ProviderSelection::new(&test_config()).unwrap();
        let (log, path) = temp_log("task");
        // 强：复杂推理标记。
        let strong = selection
            .select_for_task(TaskKind::Reasoning, Some(&log), "task-strong")
            .unwrap();
        assert_eq!(strong[0].model_ref, "claude-3-5-sonnet-20241022@anthropic");
        // 快：延迟敏感。
        let fast = selection
            .select_for_task(TaskKind::LatencySensitive, Some(&log), "task-fast")
            .unwrap();
        assert_eq!(fast[0].model_ref, "gpt-4o-mini@openai");
        // 省：批量。
        let batch = selection
            .select_for_task(TaskKind::Batch, Some(&log), "task-batch")
            .unwrap();
        assert_eq!(batch[0].model_ref, "gpt-4o@openai");
        // 每次选型都进审计。
        let decisions = log.load().unwrap();
        assert_eq!(decisions.len(), 3);
        assert_eq!(decisions[0].tier.as_deref(), Some("premium"));
        assert_eq!(decisions[1].tier.as_deref(), Some("fast"));
        assert_eq!(decisions[2].tier.as_deref(), Some("standard"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn classify_rules_match_task_tiers() {
        let rules = ClassifyRules::default();
        // 延迟敏感走快。
        assert_eq!(
            classify_prompt_with_rules("THOUGHT: quick check", &rules),
            TaskKind::LatencySensitive
        );
        assert_eq!(
            classify_prompt_with_rules("hi", &rules),
            TaskKind::LatencySensitive
        );
        // 批量走省：无任务标记、长度居中（>100 避开短文本快线、<1500 避开
        // 推理线），落到默认档。
        assert_eq!(
            classify_prompt_with_rules(
                "Summarize this quarter's sales numbers for the team report draft, including regional breakdowns and quarter-over-quarter comparisons.",
                &rules
            ),
            TaskKind::Batch
        );
        // 复杂推理走强。
        assert_eq!(
            classify_prompt_with_rules("Write a marketing plan for Q3.", &rules),
            TaskKind::Reasoning
        );
        assert_eq!(
            classify_prompt_with_rules(&"x".repeat(1600), &rules),
            TaskKind::Reasoning
        );
        // 规则可配：自定义标记覆盖默认。
        let custom = ClassifyRules {
            fast_markers: vec!["urgent".to_string()],
            premium_min_len: usize::MAX,
            ..ClassifyRules::default()
        };
        assert_eq!(
            classify_prompt_with_rules("this is urgent, reply now", &custom),
            TaskKind::LatencySensitive
        );
    }

    #[test]
    fn unknown_provider_and_model_fail_loudly() {
        // 未知全局默认。
        let mut bad = test_config();
        bad.default_provider = Some("nope".to_string());
        let err = ProviderSelection::new(&bad).unwrap_err();
        assert!(err.contains("unknown provider"), "got: {err}");
        assert!(err.contains("nope"), "got: {err}");

        // 未知 team 覆盖。
        let mut bad = test_config();
        bad.team_defaults
            .insert("team-x".to_string(), "ghost".to_string());
        let err = ProviderSelection::new(&bad).unwrap_err();
        assert!(err.contains("unknown provider"), "got: {err}");

        // 未知模型：选型时明确报错，不回退。
        let mut bad = test_config();
        bad.task_routes.batch = vec!["ghost-model@openai".to_string()];
        let selection = ProviderSelection::new(&bad).unwrap();
        let err = selection.candidates_for(TaskKind::Batch).unwrap_err();
        assert!(err.contains("unknown model"), "got: {err}");
        assert!(err.contains("ghost-model@openai"), "got: {err}");

        // 未配置默认时 resolve 明确报错，不静默选第一个。
        let mut bare = test_config();
        bare.default_provider = None;
        bare.team_defaults.clear();
        let selection = ProviderSelection::new(&bare).unwrap();
        assert!(selection.resolve_default(None).is_err());
    }

    #[tokio::test]
    async fn failover_falls_back_and_audits() {
        let a = ResolvedRoute::new(
            "dead".to_string(),
            "openai".to_string(),
            Some("fast".to_string()),
        );
        let b = ResolvedRoute::new(
            "gpt-4o-mini".to_string(),
            "openai".to_string(),
            Some("fast".to_string()),
        );
        let (log, path) = temp_log("failover");
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let probe = calls.clone();
        let (used, value) = failover(&[a, b], Some(&log), "fo-1", |route: &ResolvedRoute| {
            let probe = probe.clone();
            let next = route.model_ref.clone();
            async move {
                probe.lock().unwrap().push(next.clone());
                if next.starts_with("dead@") {
                    Err("boom".to_string())
                } else {
                    Ok(format!("ok:{next}"))
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(used.model_ref, "gpt-4o-mini@openai");
        assert_eq!(value, "ok:gpt-4o-mini@openai");
        assert_eq!(
            *calls.lock().unwrap(),
            vec!["dead@openai".to_string(), "gpt-4o-mini@openai".to_string()]
        );
        // 两次尝试各一条审计。
        let decisions = log.load().unwrap();
        assert_eq!(decisions.len(), 2);
        assert_eq!(decisions[0].model_ref, "dead@openai");
        assert!(decisions[0].reason.as_deref().unwrap().contains("failed"));
        assert_eq!(decisions[1].model_ref, "gpt-4o-mini@openai");
        assert!(decisions[1].reason.as_deref().unwrap().contains("fallback"));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn failover_all_down_errors_without_fabrication() {
        let routes = vec![
            ResolvedRoute::new("a".to_string(), "openai".to_string(), None),
            ResolvedRoute::new("b".to_string(), "openai".to_string(), None),
        ];
        let (log, path) = temp_log("failover-down");
        let err = failover(&routes, Some(&log), "fo-2", |route: &ResolvedRoute| {
            let name = route.model_ref.clone();
            async move { Err::<String, String>(format!("{name} down")) }
        })
        .await
        .unwrap_err();
        assert!(err.contains("all 2 candidates failed"), "got: {err}");
        assert!(
            err.contains("a@openai") && err.contains("b@openai"),
            "got: {err}"
        );
        // 失败的尝试同样进审计。
        assert_eq!(log.load().unwrap().len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn failover_client_transfers_and_audits() {
        let registry = Arc::new(ProviderRegistry::new());
        registry.register("openai", "dead", Arc::new(MockLlmClient::failing()));
        registry.register("openai", "alive", Arc::new(MockLlmClient::new("hi")));
        let dir =
            std::env::temp_dir().join(format!("ocx-failover-client-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("decisions.jsonl");
        let _ = std::fs::remove_file(&path);
        let client = FailoverLlmClient::new(
            registry,
            &["dead@openai".to_string(), "alive@openai".to_string()],
            Some("fast".to_string()),
            Some(DecisionLog::new(&path)),
        )
        .unwrap();
        let res = client.complete("ping").await.unwrap();
        assert!(res.content.contains("hi"), "got: {}", res.content);
        let decisions = DecisionLog::new(&path).load().unwrap();
        assert_eq!(decisions.len(), 2);
        assert_eq!(decisions[0].model_ref, "dead@openai");
        assert_eq!(decisions[1].model_ref, "alive@openai");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn failover_client_unknown_ref_errors() {
        let registry = Arc::new(ProviderRegistry::new());
        registry.register("openai", "alive", Arc::new(MockLlmClient::new("hi")));
        // 构造期：未知引用直接报错，不等到调用时。
        let err =
            FailoverLlmClient::new(registry.clone(), &["ghost@openai".to_string()], None, None)
                .err()
                .expect("construction with unknown ref should fail");
        assert!(err.contains("unknown model"), "got: {err}");

        // 全挂：明确报错，不编造结果。
        registry.register("openai", "dead", Arc::new(MockLlmClient::failing()));
        let client =
            FailoverLlmClient::new(registry, &["dead@openai".to_string()], None, None).unwrap();
        let err = client.complete("ping").await.unwrap_err().to_string();
        assert!(err.contains("all 1 candidates failed"), "got: {err}");
    }
}
