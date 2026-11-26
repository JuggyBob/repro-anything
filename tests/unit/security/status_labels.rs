//! Canonical status vocabulary; forbidden labels are never user-facing.

use super::common::{contains_all, contains_none, read_repo};

const VERDICTS: &str = "\"enum\": [\"REPRODUCED\", \"NOT_REPRODUCED\", \"INCONCLUSIVE\", \"FIX_PROVEN\", \"ERROR\", \"BLOCKED\", \"NEEDS_INPUT\", \"UNSUPPORTED\"]";
const INTERNAL: &str =
    "\"enum\": [\"verified_red\", \"verified_green\", \"flaky\", \"not_applicable\"]";
const BRIEF: &str =
    "\"enum\": [\"complete\", \"partial\", \"insufficient\", \"needs_human_input\"]";
const INGEST: &str =
    "\"enum\": [\"parsed\", \"partial\", \"ingested_unparsed\", \"binary_attachment\"]";
const CONFIDENCE: &str = "\"enum\": [\"high\", \"medium\", \"low\", \"unknown\"]";
const FORBIDDEN: &str =
    "\"forbiddenUserFacing\": [\"success\", \"pass\", \"ok\", \"green\", \"verified\", \"likely\"]";

#[test]
fn frozen_status_vocabulary_is_exact() {
    let vocab = read_repo("contracts/status-vocabulary.json");
    contains_all(
        &vocab,
        &[VERDICTS, INTERNAL, BRIEF, INGEST, CONFIDENCE, FORBIDDEN],
    );
    contains_none(&vocab, &["\"enum\": [\"success\"", "\"enum\": [\"pass\""]);
}

#[test]
fn confidence_scores_match_the_frozen_mapping() {
    let vocab = read_repo("contracts/status-vocabulary.json");
    contains_all(
        &vocab,
        &["\"scores\": {\"high\": 0.9, \"medium\": 0.65, \"low\": 0.35, \"unknown\": 0}"],
    );
}

#[test]
fn mcp_result_envelopes_reuse_only_the_canonical_vocabulary() {
    let tools = read_repo("contracts/mcp-tools.json");
    contains_all(&tools, &[VERDICTS, INTERNAL, BRIEF, INGEST]);
}
