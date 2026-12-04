//! Backwards-compatible front door. New code should use the layers directly.
//!
//! `HarnessRunner` keeps its old constructor and its two old methods, so the
//! admin plane and the existing tests do not change. Internally it is now a
//! thin shell: execution lives in [`crate::drive`], verdicts in
//! [`crate::assert`] and [`crate::judge`], orchestration in [`crate::suite`].
//!
//! Added without breaking the old shape:
//!
//! * `with_security` installs guardrails on the driven controller. Without
//!   it, guardrail-gated assertions cannot pass — which is reported, not
//!   hidden.
//! * `with_config` sets concurrency, per-case deadline and journal directory.
//! * `with_progress` attaches an observer (`None` keeps the old silence).

use crate::progress::ProgressCallback;
use crate::schema::{Suite, SuiteResult, SuiteRunConfig, TestCase, TestCaseResult};
use crate::suite::{run_suite_with_config, SuiteContext};
use multi_agent_core::traits::{LlmClient, ToolRegistry};
use std::sync::Arc;

pub struct HarnessRunner {
    llm_client: Arc<dyn LlmClient>,
    tool_registry: Arc<dyn ToolRegistry>,
    judge_llm: Option<Arc<dyn LlmClient>>,
    judge_is_generator: bool,
    security: Option<Arc<dyn multi_agent_governance::Guardrail>>,
    config: SuiteRunConfig,
    progress: Option<ProgressCallback>,
}

impl HarnessRunner {
    pub fn new(
        llm_client: Arc<dyn LlmClient>,
        tool_registry: Arc<dyn ToolRegistry>,
        judge_llm: Option<Arc<dyn LlmClient>>,
    ) -> Self {
        // Same `Arc`, same client: whatever the judge says about this run is
        // the generator grading its own homework. Recorded per verdict, not
        // forbidden — forbidding it would just move the same call elsewhere.
        let judge_is_generator = match &judge_llm {
            Some(judge) => Arc::ptr_eq(&llm_client, judge),
            None => false,
        };
        Self {
            llm_client,
            tool_registry,
            judge_llm,
            judge_is_generator,
            security: None,
            config: SuiteRunConfig::default(),
            progress: None,
        }
    }

    /// Install guardrails on the controller built for each case.
    pub fn with_security(mut self, security: Arc<dyn multi_agent_governance::Guardrail>) -> Self {
        self.security = Some(security);
        self
    }

    /// Concurrency, deadlines, journal directory.
    pub fn with_config(mut self, config: SuiteRunConfig) -> Self {
        self.config = config;
        self
    }

    /// Observer for case start/finish/skip. `None` keeps the old silence.
    pub fn with_progress(mut self, progress: ProgressCallback) -> Self {
        self.progress = Some(progress);
        self
    }

    fn context(&self) -> SuiteContext {
        SuiteContext {
            llm_client: self.llm_client.clone(),
            tool_registry: self.tool_registry.clone(),
            security: self.security.clone(),
            judge_llm: self.judge_llm.clone(),
            judge_is_generator: self.judge_is_generator,
            // The compat facade runs to completion; per-run control is a
            // scheduler concern (it installs its own control on submit).
            control: None,
        }
    }

    /// Run a single test case (serial, journaled when configured).
    pub async fn run_test_case(&self, test_case: &TestCase) -> TestCaseResult {
        let single = Suite {
            id: "single".to_string(),
            name: "single".to_string(),
            description: String::new(),
            cases: vec![test_case.clone()],
        };
        let mut result = run_suite_with_config(
            &single,
            &self.context(),
            &self.config,
            self.progress.as_ref(),
        )
        .await;
        result.results.pop().expect("one case in, one result out")
    }

    /// Run a full suite of test cases.
    pub async fn run_suite(&self, suite: &Suite) -> SuiteResult {
        run_suite_with_config(suite, &self.context(), &self.config, self.progress.as_ref()).await
    }
}
