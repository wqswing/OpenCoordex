//! Pricing and the usage ledger (F1).
//!
//! The unit is **USD per 1M tokens**, stated once, in one place. The first
//! audit of this project found two tables 1000× apart (one `$/1K`, one `$/1M`
//! with the same numbers) and a cost report inflated by three orders of
//! magnitude. Nobody noticed because nothing ever reconciled.
//!
//! Rules enforced here:
//!
//! 1. A price row is always `usd per 1,000,000 tokens`, named accordingly.
//! 2. Every cost carries the `price_version` that produced it, so a ledger
//!    built months apart can still be audited.
//! 3. Unknown models cost `None`, not `0.0` — silently pricing something at
//!    zero is how cost control quietly stops working.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::audit::Event;

/// Bump this whenever any number below changes. Events record it verbatim.
pub const PRICE_VERSION: &str = "2026-01";

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Price {
    /// USD per 1M input tokens.
    pub input_per_mtok: f64,
    /// USD per 1M output tokens.
    pub output_per_mtok: f64,
}

impl Price {
    pub const fn new(input_per_mtok: f64, output_per_mtok: f64) -> Self {
        Self {
            input_per_mtok,
            output_per_mtok,
        }
    }
}

/// Canonical table. Keep it sorted and boring; this is what invoices hang on.
pub const TABLE: &[(&str, Price)] = &[
    ("gpt-4o", Price::new(2.50, 10.00)),
    ("gpt-4o-mini", Price::new(0.15, 0.60)),
    ("claude-sonnet", Price::new(3.00, 15.00)),
    ("local", Price::new(0.00, 0.00)),
];

/// Tier defaults used when a node declares a tier but no model.
pub fn tier_price(tier: &str) -> Price {
    match tier {
        "fast" => Price::new(0.15, 0.60),
        "premium" => Price::new(3.00, 15.00),
        _ => Price::new(2.50, 10.00),
    }
}

/// Canonical model used for a tier, so a ledger row always names a real model.
pub fn model_for_tier(tier: &str) -> &'static str {
    match tier {
        "fast" => "gpt-4o-mini",
        "premium" => "claude-sonnet",
        _ => "gpt-4o",
    }
}

pub fn lookup(model: &str) -> Option<Price> {
    TABLE
        .iter()
        .find(|(name, _)| *name == model)
        .map(|(_, p)| *p)
}

/// Cost in USD for a single call. `None` if the model is not in the table.
pub fn cost(model: &str, tokens_in: u64, tokens_out: u64) -> Option<f64> {
    lookup(model).map(|p| {
        (tokens_in as f64 / 1_000_000.0) * p.input_per_mtok
            + (tokens_out as f64 / 1_000_000.0) * p.output_per_mtok
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerRow {
    pub model: String,
    pub events: usize,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Ledger {
    pub rows: Vec<LedgerRow>,
    pub total_usd: f64,
    pub total_tokens: u64,
    /// Price versions seen in the events; more than one means the ledger mixes
    /// eras and should be split before it is sent to anyone.
    pub price_versions: Vec<String>,
    /// Events whose model is absent from the table.
    pub unpriced_events: usize,
    /// Events whose stored `cost_usd` disagrees with a recomputation from
    /// tokens and price version. Non-zero means the ledger and the event
    /// stream have diverged — reconcile before quoting a number.
    pub drift_events: usize,
    /// Events imported from an external trace. They carry no price basis at
    /// all, so they are neither drift nor unpriced — and they are excluded from
    /// the totals rather than silently priced at zero.
    #[serde(default)]
    pub external_events: usize,
}

/// Fold an event stream into a per-model ledger.
///
/// This recomputes cost from tokens instead of trusting `cost_usd` in the
/// event: a stored number that can never be re-derived is not a ledger, it is
/// an assertion.
pub fn ledger(events: &[Event]) -> Ledger {
    ledger_with(events, lookup)
}

/// Same as [`ledger`], but the price for a model comes from `price_of`.
///
/// This is how a deployment's integration manifests override the built-in
/// table: the ledger must use the same prices the run used, otherwise the
/// reconciliation is meaningless.
pub fn ledger_with<F>(events: &[Event], price_of: F) -> Ledger
where
    F: Fn(&str) -> Option<Price>,
{
    let mut rows: BTreeMap<String, LedgerRow> = BTreeMap::new();
    let mut versions: BTreeMap<String, ()> = BTreeMap::new();
    let mut unpriced = 0usize;
    let mut drift = 0usize;
    let mut external = 0usize;

    for e in events {
        versions.insert(e.price_version.clone(), ());
        if e.tokens_in == 0 && e.tokens_out == 0 {
            continue;
        }
        // Imported traces carry no price basis. Counting them as drift would
        // accuse the customer of tampering with numbers they never claimed;
        // counting them as "unpriced" would blame the price table for a
        // missing invoice. They are their own category.
        if e.price_version == crate::otel::EXTERNAL_BASIS {
            external += 1;
            continue;
        }
        let model = e.model.clone().unwrap_or_else(|| "unknown".to_string());
        let usd = match price_of(&model) {
            Some(price) => {
                let recomputed = (e.tokens_in as f64 / 1_000_000.0) * price.input_per_mtok
                    + (e.tokens_out as f64 / 1_000_000.0) * price.output_per_mtok;
                let tolerance = (recomputed.abs() * 0.01).max(1e-9);
                if (e.cost_usd - recomputed).abs() > tolerance {
                    drift += 1;
                }
                recomputed
            }
            None => {
                unpriced += 1;
                0.0
            }
        };
        let row = rows.entry(model.clone()).or_insert(LedgerRow {
            model,
            events: 0,
            tokens_in: 0,
            tokens_out: 0,
            usd: 0.0,
        });
        row.events += 1;
        row.tokens_in += e.tokens_in;
        row.tokens_out += e.tokens_out;
        row.usd += usd;
    }

    let rows: Vec<LedgerRow> = rows.into_values().collect();
    Ledger {
        total_usd: rows.iter().map(|r| r.usd).sum(),
        total_tokens: rows.iter().map(|r| r.tokens_in + r.tokens_out).sum(),
        price_versions: versions.into_keys().collect(),
        unpriced_events: unpriced,
        drift_events: drift,
        external_events: external,
        rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_million_input_tokens_is_the_stated_price() {
        // The 1000× bug in one assertion: 1M tokens of gpt-4o must cost 2.50,
        // not 2500, and not 0.0025.
        let c = cost("gpt-4o", 1_000_000, 0).unwrap();
        assert!((c - 2.50).abs() < 1e-9, "got {c}");
    }

    #[test]
    fn one_million_output_tokens_is_the_stated_price() {
        let c = cost("gpt-4o", 0, 1_000_000).unwrap();
        assert!((c - 10.00).abs() < 1e-9, "got {c}");
    }

    #[test]
    fn small_request_stays_sub_cent() {
        let c = cost("gpt-4o", 2_500, 620).unwrap();
        assert!((c - 0.01245).abs() < 1e-9, "got {c}");
        assert!(c < 0.02, "a 2.5k/620 request must not cost cents");
    }

    #[test]
    fn unknown_model_is_none_not_zero() {
        assert!(cost("mystery-model", 1000, 1000).is_none());
        assert!(lookup("mystery-model").is_none());
    }

    #[test]
    fn tier_defaults_match_the_table() {
        assert_eq!(tier_price("fast"), lookup("gpt-4o-mini").unwrap());
        assert_eq!(tier_price("standard"), lookup("gpt-4o").unwrap());
        assert_eq!(tier_price("premium"), lookup("claude-sonnet").unwrap());
    }
}
