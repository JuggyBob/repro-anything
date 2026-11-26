//! Token-budget property suite: three Unicode tiers, 500 cases each (1500 total).
//!
//! Frozen configuration: `Config { cases: 500, failure_persistence: None,
//! rng_seed: Fixed(20261125) }`. The verification command also exports
//! `PROPTEST_DISABLE_FAILURE_PERSISTENCE=true`, `PROPTEST_CASES=500`, and
//! `PROPTEST_RNG_SEED=20261125`; no regression files are written.

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};

use repro_anything::contracts::config::Config as ProductConfig;
use repro_anything::contracts::digest::ANALYZE_CLOCK;
use repro_anything::contracts::model::{
    AdapterId, ArtifactDescriptor, NormalizedEvent, ParseWarning,
};
use repro_anything::contracts::status::IngestStatus;
use repro_anything::digest::{build_brief, count_tokens};

/// Recorded seed for the frozen property run.
pub const RECORDED_RNG_SEED: u64 = 20_261_125;
/// Recorded case count per tier.
pub const CASES_PER_TIER: u32 = 500;

fn prop_config() -> Config {
    Config {
        cases: CASES_PER_TIER,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(RECORDED_RNG_SEED),
        ..Config::default()
    }
}

fn product_config(budget: u32) -> ProductConfig {
    ProductConfig {
        brief_token_budget: budget,
        ..ProductConfig::default()
    }
}

fn descriptor() -> ArtifactDescriptor {
    ArtifactDescriptor {
        artifact_id: "artifact-property".to_owned(),
        adapter: AdapterId::TextStack,
        received_bytes: 64,
        content_sha256: "1".repeat(64),
        ingest_status: IngestStatus::Parsed,
        truncated: false,
        warnings: Vec::<ParseWarning>::new(),
        injection_signals: Vec::new(),
    }
}

fn event(message: &str) -> NormalizedEvent {
    NormalizedEvent {
        timestamp: ANALYZE_CLOCK.to_owned(),
        severity: "error".to_owned(),
        message: message.to_owned(),
        source: "property".to_owned(),
        trace_id: None,
        span_id: None,
        attributes: std::collections::BTreeMap::new(),
    }
}

/// Tier 1: printable ASCII, including punctuation that drives tokenizer splits.
fn ascii_text() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::char::range(' ', '~'), 0..96)
        .prop_map(|chars| chars.into_iter().collect())
}

/// Tier 2: CJK unified ideographs, which expand to multiple UTF-8 bytes.
fn cjk_text() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::char::range('\u{4E00}', '\u{9FFF}'), 0..96)
        .prop_map(|chars| chars.into_iter().collect())
}

/// Tier 3: mixed ASCII, CJK, and supplementary-plane emoji.
fn mixed_emoji_text() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            prop::char::range('a', 'z'),
            prop::char::range('\u{4E00}', '\u{9FFF}'),
            prop::char::range('\u{1F300}', '\u{1FAFF}'),
        ],
        0..96,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn frozen_budget() -> impl Strategy<Value = u32> {
    prop::sample::select(&[1000u32, 4000, 8000][..])
}

proptest! {
    #![proptest_config(prop_config())]

    /// Tier 1, 500 cases: ASCII token accounting and brief budgets.
    #[test]
    fn ascii_tier_token_budget(text in ascii_text(), budget in frozen_budget()) {
        let count = count_tokens(&text).expect("ASCII token count");
        prop_assert!(count <= text.len());
        prop_assert_eq!(count, count_tokens(&text).expect("ASCII repeat count"));
        let brief = build_brief(&descriptor(), &[event(&text)], &product_config(budget))
            .expect("ASCII brief");
        prop_assert!(brief.token_count <= budget as usize);
        prop_assert!(brief.context_tokens <= 8000);
        prop_assert_eq!(brief.digest.timestamp, ANALYZE_CLOCK);
        prop_assert!(!brief.text.is_empty());
    }

    /// Tier 2, 500 cases: multibyte CJK token accounting and brief budgets.
    #[test]
    fn cjk_tier_token_budget(text in cjk_text(), budget in frozen_budget()) {
        let count = count_tokens(&text).expect("CJK token count");
        prop_assert!(count <= text.len());
        prop_assert_eq!(count, count_tokens(&text).expect("CJK repeat count"));
        let brief = build_brief(&descriptor(), &[event(&text)], &product_config(budget))
            .expect("CJK brief");
        prop_assert!(brief.token_count <= budget as usize);
        prop_assert!(brief.context_tokens <= 8000);
        prop_assert_eq!(brief.digest.timestamp, ANALYZE_CLOCK);
        prop_assert!(!brief.text.is_empty());
    }

    /// Tier 3, 500 cases: mixed emoji token accounting and brief budgets.
    #[test]
    fn mixed_emoji_tier_token_budget(text in mixed_emoji_text(), budget in frozen_budget()) {
        let count = count_tokens(&text).expect("mixed token count");
        prop_assert!(count <= text.len());
        prop_assert_eq!(count, count_tokens(&text).expect("mixed repeat count"));
        let brief = build_brief(&descriptor(), &[event(&text)], &product_config(budget))
            .expect("mixed brief");
        prop_assert!(brief.token_count <= budget as usize);
        prop_assert!(brief.context_tokens <= 8000);
        prop_assert_eq!(brief.digest.timestamp, ANALYZE_CLOCK);
        prop_assert!(!brief.text.is_empty());
    }
}

#[test]
fn frozen_property_configuration_is_recorded() {
    assert_eq!(CASES_PER_TIER, 500);
    assert_eq!(RECORDED_RNG_SEED, 20_261_125);
    let config = prop_config();
    assert_eq!(config.cases, 500);
    assert!(config.failure_persistence.is_none());
    assert_eq!(config.rng_seed, RngSeed::Fixed(RECORDED_RNG_SEED));
}
