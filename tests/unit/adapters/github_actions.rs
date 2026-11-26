#![forbid(unsafe_code)]

//! GitHub Actions ZIP contract checks: path, link, entry and decompression
//! guards plus deterministic ordinal ordering.

use repro_anything::ingest::{ZIP_DECOMPRESSED_BYTES, ZIP_ENTRIES, ZIP_ENTRY_BYTES};

use super::common::{
    BUDGETS_JSON, SNIFFING_JSON, bool_field, causal_target, fixture, json, manifest, u64_field,
};

#[test]
fn archive_guards_match_the_frozen_budget_contract() {
    let sniffing = json(SNIFFING_JSON);
    let budgets = json(BUDGETS_JSON);
    let guards = &sniffing["archiveGuards"];
    assert_eq!(
        u64_field(guards, "decompressedBytes"),
        u64_field(&budgets, "zipDecompressedBytes")
    );
    assert_eq!(
        u64_field(guards, "decompressedBytes"),
        ZIP_DECOMPRESSED_BYTES
    );
    assert_eq!(
        u64_field(guards, "entryBytes"),
        u64_field(&budgets, "zipEntryBytes")
    );
    assert_eq!(u64_field(guards, "entryBytes"), ZIP_ENTRY_BYTES);
    assert_eq!(
        u64_field(guards, "entries"),
        u64_field(&budgets, "zipEntries")
    );
    assert_eq!(u64_field(guards, "entries"), ZIP_ENTRIES as u64);
    assert!(bool_field(guards, "rejectLinks"));
}

#[test]
fn every_unsafe_zip_path_class_is_frozen() {
    let sniffing = json(SNIFFING_JSON);
    let rejects: Vec<&str> = sniffing["archiveGuards"]["rejectPaths"]
        .as_array()
        .expect("rejectPaths")
        .iter()
        .map(|value| value.as_str().expect("path class"))
        .collect();
    for class in [
        "absolute",
        "..",
        "UNC",
        "device-name",
        "trailing-dot-or-space",
        "NTFS-ADS",
        "symlink",
    ] {
        assert!(rejects.contains(&class), "missing path guard {class}");
    }
}

#[test]
fn zip_fixture_states_and_entry_counts_are_frozen() {
    let manifest = manifest();
    let expected = [
        ("actions-assertion.zip", "parsed", 3_u64, false),
        ("actions-corrupt.zip", "partial", 0_u64, true),
        ("actions-injection.zip", "parsed", 3_u64, false),
        ("actions-truncated-log.zip", "partial", 3_u64, true),
        (
            "actions-unstructured.zip",
            "ingested_unparsed",
            1_u64,
            false,
        ),
    ];
    for (suffix, status, entries, truncated) in expected {
        let entry = fixture(&manifest, suffix);
        assert_eq!(
            entry["expectedIngestState"].as_str(),
            Some(status),
            "state for {suffix}"
        );
        assert_eq!(
            entry["expectedEntryCount"].as_u64(),
            Some(entries),
            "entry count for {suffix}"
        );
        assert_eq!(
            bool_field(entry, "expectedTruncated"),
            truncated,
            "truncation for {suffix}"
        );
        assert_eq!(entry["adapter"].as_str(), Some("github-actions-zip"));
        assert!(bool_field(entry, "expectedZipLinksRejected"));
    }
}

#[test]
fn zip_entry_paths_are_unique_ordinal_and_bounded() {
    let manifest = manifest();
    let archives = manifest["fixtures"]
        .as_array()
        .expect("fixtures")
        .iter()
        .filter(|entry| entry["format"].as_str() == Some("zip"));
    for archive in archives {
        let entries = archive["zipEntries"].as_array().expect("zipEntries");
        let paths: Vec<&str> = entries
            .iter()
            .map(|entry| entry["path"].as_str().expect("entry path"))
            .collect();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted, "entry order for {}", archive["path"]);
        let distinct: std::collections::BTreeSet<&str> = paths.iter().copied().collect();
        assert_eq!(distinct.len(), paths.len(), "duplicate entry path");
        assert_eq!(
            entries.len() as u64,
            archive["expectedEntryCount"].as_u64().expect("count")
        );
        for entry in entries {
            assert!(u64_field(entry, "bytes") <= ZIP_ENTRY_BYTES);
            assert!(!bool_field(entry, "isLink"));
            assert_eq!(entry["dosTimestamp"].as_str(), Some("2020-01-01T00:00:00"));
            assert_eq!(entry["unixMode"].as_str(), Some("0100644"));
            assert_eq!(
                entry["sha256"].as_str().expect("entry hash").len(),
                64,
                "entry hash must be lowercase SHA-256 hex"
            );
        }
    }
}

#[test]
fn zip_policy_is_fixed_and_deterministic() {
    let manifest = manifest();
    let policy = &manifest["zipPolicy"];
    assert_eq!(policy["entryOrder"].as_str(), Some("ordinal"));
    assert_eq!(policy["compression"].as_str(), Some("optimal"));
    assert_eq!(u64_field(policy, "maxEntries"), ZIP_ENTRIES as u64);
    assert_eq!(u64_field(policy, "maxEntryBytes"), ZIP_ENTRY_BYTES);
    assert_eq!(
        u64_field(policy, "maxDecompressedBytes"),
        ZIP_DECOMPRESSED_BYTES
    );
    assert!(bool_field(policy, "rejectLinkEntries"));
    assert!(bool_field(policy, "rejectUnsafePaths"));
}

#[test]
fn zip_causal_targets_are_publishable_and_deterministic() {
    let manifest = manifest();
    let expected = [
        (
            "actions:build:compile-error",
            "logs/build.txt",
            "ERROR synthetic compile failed",
        ),
        (
            "actions:slow-step:timeout",
            "logs/step.txt",
            "ERROR step exceeded",
        ),
        (
            "actions:test:assertion",
            "logs/test.txt",
            "ERROR assertion failed",
        ),
    ];
    for (id, source, match_text) in expected {
        let target = causal_target(&manifest, id);
        assert_eq!(target["adapter"].as_str(), Some("github-actions-zip"));
        assert_eq!(target["source"].as_str(), Some(source));
        assert_eq!(target["match"].as_str(), Some(match_text));
        assert_eq!(target["severity"].as_str(), Some("error"));
    }
}
