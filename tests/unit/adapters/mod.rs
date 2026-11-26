#![forbid(unsafe_code)]

//! Independent adapter unit suite.
//!
//! Cargo discovers `tests/<name>/main.rs`. The owning orchestrator wires this
//! module into such a target once concrete W2a adapter modules are integrated.
//! Until then the suite is deliberately contract/static only: it reads frozen
//! publishable contracts and fixtures, and the already-published registry and
//! ingestion public APIs. No private API and no private holdout is referenced.

mod agent_jsonl;
mod common;
mod fingerprint;
mod github_actions;
mod sentry;
mod sniff;
mod text_stack;

#[test]
fn suite_contains_no_forbidden_test_patterns() {
    let sources = [
        include_str!("agent_jsonl.rs"),
        include_str!("common.rs"),
        include_str!("fingerprint.rs"),
        include_str!("github_actions.rs"),
        include_str!("mod.rs"),
        include_str!("sentry.rs"),
        include_str!("sniff.rs"),
        include_str!("text_stack.rs"),
    ];
    // Patterns are assembled from fragments so the forbidden forms are never
    // written literally into the suite itself.
    let forbidden = [
        format!("#[{}]", "ignore"),
        format!("{}!()", "todo"),
        format!("{}!()", "unimplemented"),
        concat!("INSTA_", "UPDATE=always").to_owned(),
        format!(".{}", "only"),
        format!("coverage{}", "(off)"),
        format!("#[{}(", "allow"),
    ];
    for source in sources {
        for pattern in &forbidden {
            assert!(
                !source.contains(pattern.as_str()),
                "forbidden test pattern {pattern} found in adapter suite"
            );
        }
    }
}
