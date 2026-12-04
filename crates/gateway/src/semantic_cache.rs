//! 语义缓存：高频问答的内存缓存。
//!
//! # Key 结构（中文说明）
//!
//! 缓存 key = `{tenant}:{归一化后的 query}`，其中：
//!
//! - `tenant`：取 `workspace_id`，即租户 / 用户维度的隔离单位。
//!   同一租户的不同会话共享缓存条目，不同租户（`workspace_id` 不同）互不可见。
//! - `归一化后的 query`：转小写 + 空白规整，保证大小写、首尾空格差异命中同一条目。
//! - **key 里不含 `session_id`**：`get/set/invalidate` 的方法签名仍保留 `session_id`
//!   参数（与 `SemanticCache` trait 及 `server.rs` 调用方保持兼容），但实现中显式忽略它。
//!
//! ## 为什么不用 session 级隔离
//!
//! 之前的 key 是 `{workspace_id}:{session_id}:{query}`：每个新会话都从空缓存起步，
//! 同一个 prompt 跨会话第二次请求永远 miss —— 高频问答恰恰大量发生在"同一租户的不同会话"之间，
//! session 级隔离把命中率杀死到接近零，缓存等于摆设。
//! 改为 tenant 级隔离后，隔离性仍然保留（不同租户绝不串数据，见 `test_tenant_isolation`），
//! 而同一租户跨会话可以复用缓存，缓存才真正产生命中（见 `test_cross_session_hit`）。
//!
//! # 命中统计与 metrics
//!
//! - `hits` / `misses` 原子计数器：每次 `get` 返回 `Some` 记一次 hit，返回 `None` 记一次 miss。
//! - 同时通过 `metrics::counter!("semantic_cache_hits_total" / "semantic_cache_misses_total")`
//!   上报；未安装全局 recorder 时为空操作，已安装（如网关 `/metrics` 的 Prometheus recorder）
//!   则自动出现在现有 metrics 输出中，无需改动 `server.rs`。
//! - `stats()` 返回上述计数及 `hit_rate = hits / (hits + misses)`，供测试量化断言和运维排查。
//!
//! # TTL 与显式失效
//!
//! - 每个条目自带 `created_at + ttl`（默认 1 小时，可用 `with_ttl` 覆盖），过期条目在 `get`
//!   时惰性删除并按 miss 计数，`cleanup()` 可批量清扫。
//! - `invalidate(workspace_id, _session_id, pattern)` 按租户前缀 + 子串匹配删除（session 参数已忽略）；
//!   `invalidate_tenant` 清空整个租户，`clear` 清空全表。

use async_trait::async_trait;
use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use multi_agent_core::{
    traits::{LlmClient, SemanticCache},
    Result,
};

/// Cache entry with expiration and embedding.
#[derive(Debug, Clone)]
struct CacheEntry {
    /// Cached response.
    response: String,
    /// Embedding vector of the query.
    query_embedding: Option<Vec<f32>>,
    /// When the entry was created.
    created_at: Instant,
    /// Time-to-live.
    ttl: Duration,
    /// Hit count for analytics.
    hit_count: u64,
}

impl CacheEntry {
    fn is_expired(&self) -> bool {
        self.created_at.elapsed() > self.ttl
    }
}

/// In-memory semantic cache.
///
/// Uses exact string matching for speed, falling back to
/// cosine similarity search using vector embeddings.
///
/// 隔离级别见文件头中文注释：key 含 tenant（`workspace_id`）维度，不含 session 维度。
pub struct InMemorySemanticCache {
    /// Cache storage.
    cache: DashMap<String, CacheEntry>,
    /// LLM client for generating embeddings.
    llm_client: Arc<dyn LlmClient>,
    /// Similarity threshold (0.0 - 1.0).
    threshold: f32,
    /// Default TTL.
    default_ttl: Duration,
    /// Total cache hits across all keys.
    hits: AtomicU64,
    /// Total cache misses across all keys.
    misses: AtomicU64,
}

impl InMemorySemanticCache {
    /// Create a new semantic cache.
    pub fn new(llm_client: Arc<dyn LlmClient>) -> Self {
        Self {
            cache: DashMap::new(),
            llm_client,
            threshold: 0.90, // Higher threshold for semantic match
            default_ttl: Duration::from_secs(3600), // 1 hour
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Set the similarity threshold.
    pub fn with_threshold(mut self, threshold: f32) -> Self {
        self.threshold = threshold.clamp(0.0, 1.0);
        self
    }

    /// Set the default TTL.
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.default_ttl = ttl;
        self
    }

    /// Total hits since creation (or last reset).
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Total misses since creation (or last reset).
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Hit rate in `[0.0, 1.0]`; `0.0` when no `get` has been served yet.
    pub fn hit_rate(&self) -> f64 {
        let hits = self.hits();
        let misses = self.misses();
        let total = hits + misses;
        if total == 0 {
            0.0
        } else {
            hits as f64 / total as f64
        }
    }

    /// Normalize a query for caching.
    fn normalize_query(&self, query: &str) -> String {
        query
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Build the cache key: `{tenant}:{normalized_query}`.
    ///
    /// `tenant_id` 为租户隔离维度（调用方传入 `workspace_id`）。
    /// 注意：key 中故意不含 session 维度，原因见文件头注释。
    fn cache_key(&self, tenant_id: &str, query: &str) -> String {
        let normalized = self.normalize_query(query);
        format!("{tenant_id}:{normalized}")
    }

    /// Tenant-scoped key prefix used for fuzzy search and invalidation.
    fn tenant_prefix(tenant_id: &str) -> String {
        format!("{tenant_id}:")
    }

    /// Calculate cosine similarity between two vectors.
    fn cosine_similarity(&self, a: &[f32], b: &[f32]) -> f32 {
        if a.len() != b.len() {
            return 0.0;
        }

        let dot_product: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
        let norm_a: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
        let norm_b: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();

        if norm_a == 0.0 || norm_b == 0.0 {
            0.0
        } else {
            dot_product / (norm_a * norm_b)
        }
    }

    /// Record a hit: bump the counter and emit the Prometheus counter.
    fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("semantic_cache_hits_total").increment(1);
    }

    /// Record a miss: bump the counter and emit the Prometheus counter.
    fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("semantic_cache_misses_total").increment(1);
    }

    /// Get cache statistics.
    pub fn stats(&self) -> CacheStats {
        let total_entries = self.cache.len();
        let total_hits: u64 = self.cache.iter().map(|r| r.hit_count).sum();
        let hits = self.hits();
        let misses = self.misses();
        let total = hits + misses;

        CacheStats {
            total_entries,
            total_hits,
            hits,
            misses,
            hit_rate: if total == 0 {
                0.0
            } else {
                hits as f64 / total as f64
            },
        }
    }

    /// Clear expired entries.
    pub fn cleanup(&self) {
        self.cache
            .retain(|_: &String, v: &mut CacheEntry| !v.is_expired());
    }

    /// Invalidate all entries of one tenant, regardless of session.
    pub fn invalidate_tenant(&self, tenant_id: &str) {
        let prefix = Self::tenant_prefix(tenant_id);
        self.cache
            .retain(|key: &String, _| !key.starts_with(&prefix));
        tracing::debug!(tenant = tenant_id, "Invalidated tenant cache entries");
    }

    /// Clear the whole cache.
    pub fn clear(&self) {
        self.cache.clear();
        tracing::debug!("Cleared semantic cache");
    }
}

/// Cache statistics.
#[derive(Debug, Clone)]
pub struct CacheStats {
    /// Total number of entries.
    pub total_entries: usize,
    /// Total number of cache hits (legacy per-entry sum, kept for compatibility).
    pub total_hits: u64,
    /// Total `get` calls that returned a cached response.
    pub hits: u64,
    /// Total `get` calls that returned `None`.
    pub misses: u64,
    /// `hits / (hits + misses)`, `0.0` when nothing has been served yet.
    pub hit_rate: f64,
}

#[async_trait]
impl SemanticCache for InMemorySemanticCache {
    async fn get(
        &self,
        workspace_id: &str,
        _session_id: &str,
        query: &str,
    ) -> Result<Option<String>> {
        // `session_id` 在签名中保留以兼容 trait 与 server.rs 调用方，但 key 中显式忽略它：
        // session 级隔离会杀死跨会话命中率，隔离粒度收敛到 tenant（workspace_id）即可。
        let key = self.cache_key(workspace_id, query);

        // 1. Exact match (Fast path)
        if let Some(mut entry) = self.cache.get_mut(&key) {
            if !entry.is_expired() {
                entry.hit_count += 1;
                let response = entry.response.clone();
                drop(entry);
                self.record_hit();
                tracing::debug!(workspace = workspace_id, "Semantic cache exact hit");
                return Ok(Some(response));
            }
            // Expired: drop the guard before removing to avoid deadlock.
            drop(entry);
            self.cache.remove(&key);
        }

        // 2. Semantic match (Slow path)
        // Generate embedding for the query
        let query_embedding = match self.llm_client.embed(query).await {
            Ok(emb) => emb,
            Err(e) => {
                tracing::warn!("Failed to generate embedding for cache query: {}", e);
                self.record_miss();
                return Ok(None);
            }
        };

        // Iterate and find best match - restricted to the current tenant prefix,
        // so entries from other tenants are never visible (tenant isolation).
        let prefix = Self::tenant_prefix(workspace_id);
        let mut best_key: Option<String> = None;
        let mut best_match: Option<String> = None;
        let mut max_similarity = 0.0;

        for entry in self.cache.iter() {
            if entry.is_expired() || !entry.key().starts_with(&prefix) {
                continue;
            }

            if let Some(ref stored_embedding) = entry.value().query_embedding {
                let sim = self.cosine_similarity(&query_embedding, stored_embedding);
                if sim > max_similarity {
                    max_similarity = sim;
                    if sim >= self.threshold {
                        best_key = Some(entry.key().clone());
                        best_match = Some(entry.value().response.clone());
                    }
                }
            }
        }

        if let (Some(matched_key), Some(response)) = (best_key, best_match) {
            if let Some(mut entry) = self.cache.get_mut(&matched_key) {
                if !entry.is_expired() {
                    entry.hit_count += 1;
                }
            }
            self.record_hit();
            tracing::debug!(
                query = query,
                similarity = max_similarity,
                "Semantic cache fuzzy hit"
            );
            return Ok(Some(response));
        }

        self.record_miss();
        tracing::debug!(query = query, "Semantic cache miss");
        Ok(None)
    }

    async fn set(
        &self,
        workspace_id: &str,
        _session_id: &str,
        query: &str,
        response: &str,
    ) -> Result<()> {
        // `session_id` 保留仅为兼容 trait 签名：同一租户跨会话共享同一 key。
        let key = self.cache_key(workspace_id, query);

        let query_embedding = match self.llm_client.embed(query).await {
            Ok(emb) => Some(emb),
            Err(e) => {
                tracing::warn!("Failed to generate embedding for cache set: {}", e);
                None
            }
        };

        let entry = CacheEntry {
            response: response.to_string(),
            query_embedding,
            created_at: Instant::now(),
            ttl: self.default_ttl,
            hit_count: 0,
        };

        tracing::debug!(
            workspace = workspace_id,
            response_len = response.len(),
            "Caching response"
        );

        self.cache.insert(key, entry);
        Ok(())
    }

    async fn invalidate(&self, workspace_id: &str, _session_id: &str, pattern: &str) -> Result<()> {
        // 租户级失效：同一租户的所有会话条目共享 `{tenant}:` 前缀，一次失效全清；
        // `_session_id` 忽略（历史签名兼容），隔离边界是 tenant 而非 session。
        let prefix = Self::tenant_prefix(workspace_id);
        let pattern_lower = pattern.to_lowercase();
        self.cache.retain(|key: &String, _: &mut CacheEntry| {
            if key.starts_with(&prefix) {
                !key.contains(&pattern_lower)
            } else {
                true
            }
        });
        tracing::debug!(
            workspace = workspace_id,
            pattern = pattern,
            "Invalidated cache entries"
        );
        Ok(())
    }
}

// Mock LlmClient for testing
#[cfg(test)]
mod tests {
    use super::*;
    use multi_agent_core::traits::{ChatMessage, LlmResponse};

    struct MockLlm;
    #[async_trait]
    impl LlmClient for MockLlm {
        async fn complete(&self, _prompt: &str) -> Result<LlmResponse> {
            unimplemented!()
        }
        async fn chat(&self, _messages: &[ChatMessage]) -> Result<LlmResponse> {
            unimplemented!()
        }
        async fn embed(&self, text: &str) -> Result<Vec<f32>> {
            // Simple mock: hash length to float vec
            Ok(vec![text.len() as f32])
        }
    }

    #[tokio::test]
    async fn test_exact_match() {
        let client = Arc::new(MockLlm);
        let cache = InMemorySemanticCache::new(client);

        cache.set("w1", "s1", "Rust", "Language").await.unwrap();
        let hit = cache.get("w1", "s1", "Rust").await.unwrap();
        assert_eq!(hit, Some("Language".to_string()));

        // Different workspace should miss
        let miss = cache.get("w2", "s1", "Rust").await.unwrap();
        assert_eq!(miss, None);
    }

    /// 同一 prompt 跨 session：第一次 set，换 session 第二次 get 必须命中，
    /// 且命中率计数器量化可断言（hits=2, misses=0, hit_rate=1.0）。
    #[tokio::test]
    async fn test_cross_session_hit() {
        let client = Arc::new(MockLlm);
        let cache = InMemorySemanticCache::new(client);

        cache
            .set(
                "tenant_a",
                "session_1",
                "How to reset password?",
                "Click forgot password.",
            )
            .await
            .unwrap();

        // 同一租户、不同 session：之前 session 维度在 key 里时这里永远 miss。
        let hit = cache
            .get("tenant_a", "session_2", "How to reset password?")
            .await
            .unwrap();
        assert_eq!(hit, Some("Click forgot password.".to_string()));

        // 同一租户、第三个 session 同样命中。
        let hit2 = cache
            .get("tenant_a", "session_3", "How to reset password?")
            .await
            .unwrap();
        assert_eq!(hit2, Some("Click forgot password.".to_string()));

        let stats = cache.stats();
        assert_eq!(stats.hits, 2, "两次跨会话 get 都应命中");
        assert_eq!(stats.misses, 0);
        assert_eq!(stats.total_entries, 1, "同一 key 只存一份");
        assert!(
            (stats.hit_rate - 1.0).abs() < f64::EPSILON,
            "hit_rate 应为 1.0，实际 {}",
            stats.hit_rate
        );
    }

    /// 不同 tenant 之间严格隔离：A 租户的缓存对 B 租户不可见。
    #[tokio::test]
    async fn test_tenant_isolation() {
        let client = Arc::new(MockLlm);
        let cache = InMemorySemanticCache::new(client);

        cache
            .set("tenant_a", "s1", "Secret plan", "Plan-A")
            .await
            .unwrap();

        // 同 prompt、同 session 但不同租户：必须 miss，且不能串数据。
        let miss = cache.get("tenant_b", "s1", "Secret plan").await.unwrap();
        assert_eq!(miss, None);

        // 跨 session 也不能串。
        let miss2 = cache.get("tenant_b", "s2", "Secret plan").await.unwrap();
        assert_eq!(miss2, None);

        let stats = cache.stats();
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.misses, 2);
        assert!((stats.hit_rate - 0.0).abs() < f64::EPSILON);

        // A 租户自己的数据不受影响。
        let hit = cache.get("tenant_a", "s9", "Secret plan").await.unwrap();
        assert_eq!(hit, Some("Plan-A".to_string()));
    }

    /// 显式失效后必须 miss：命中 -> invalidate -> miss，且计数器如实记录。
    #[tokio::test]
    async fn test_invalidate_then_miss() {
        let client = Arc::new(MockLlm);
        let cache = InMemorySemanticCache::new(client);

        cache
            .set("tenant_a", "s1", "Deploy steps", "Run ./deploy.sh")
            .await
            .unwrap();
        let hit = cache.get("tenant_a", "s2", "Deploy steps").await.unwrap();
        assert_eq!(hit, Some("Run ./deploy.sh".to_string()));

        // 按租户失效（session 参数传任意值都不影响结果）。
        cache
            .invalidate("tenant_a", "whatever-session", "deploy")
            .await
            .unwrap();

        let miss = cache.get("tenant_a", "s2", "Deploy steps").await.unwrap();
        assert_eq!(miss, None);

        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
        assert!((stats.hit_rate - 0.5).abs() < f64::EPSILON);

        // 其他租户的同名 pattern 条目不受影响。
        cache
            .set("tenant_b", "s1", "Deploy steps", "Run ./deploy-b.sh")
            .await
            .unwrap();
        cache.invalidate("tenant_a", "s1", "deploy").await.unwrap();
        let other = cache.get("tenant_b", "s1", "Deploy steps").await.unwrap();
        assert_eq!(other, Some("Run ./deploy-b.sh".to_string()));
    }

    /// TTL 过期后条目失效：get 返回 None 并记为 miss。
    #[tokio::test]
    async fn test_ttl_expiry() {
        let client = Arc::new(MockLlm);
        let cache = InMemorySemanticCache::new(client).with_ttl(Duration::from_millis(50));

        cache
            .set("t", "s1", "Ephemeral", "gone soon")
            .await
            .unwrap();
        let hit = cache.get("t", "s1", "Ephemeral").await.unwrap();
        assert_eq!(hit, Some("gone soon".to_string()));

        tokio::time::sleep(Duration::from_millis(100)).await;
        let miss = cache.get("t", "s2", "Ephemeral").await.unwrap();
        assert_eq!(miss, None);

        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 1);
    }

    /// Hit/Miss 计数器与 hit_rate 的量化行为：空缓存 hit_rate 为 0，
    /// 1 hit + 3 miss => hit_rate 0.25。
    #[tokio::test]
    async fn test_hit_miss_counters() {
        let client = Arc::new(MockLlm);
        let cache = InMemorySemanticCache::new(client);
        assert_eq!(cache.hits(), 0);
        assert_eq!(cache.misses(), 0);
        assert!((cache.hit_rate() - 0.0).abs() < f64::EPSILON);

        cache.set("t", "s1", "Q", "A").await.unwrap();
        assert!(cache.get("t", "s2", "Q").await.unwrap().is_some()); // hit
        assert!(cache.get("other", "s2", "Q").await.unwrap().is_none()); // miss x3
        assert!(cache.get("other", "s2", "Q").await.unwrap().is_none());
        assert!(cache.get("other", "s2", "Q").await.unwrap().is_none());

        assert_eq!(cache.hits(), 1);
        assert_eq!(cache.misses(), 3);
        assert!((cache.hit_rate() - 0.25).abs() < f64::EPSILON);

        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 3);
        assert!((stats.hit_rate - 0.25).abs() < f64::EPSILON);
    }

    /// 归一化：大小写与多余空白不影响命中。
    #[tokio::test]
    async fn test_normalization_hit() {
        let client = Arc::new(MockLlm);
        let cache = InMemorySemanticCache::new(client);

        cache
            .set("t", "s1", "  Hello   World ", "hi")
            .await
            .unwrap();
        let hit = cache.get("t", "s2", "hello world").await.unwrap();
        assert_eq!(hit, Some("hi".to_string()));
    }
}
