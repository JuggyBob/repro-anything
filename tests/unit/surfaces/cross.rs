//! Cross-surface consistency tests between the frozen CLI and MCP contracts.

use std::collections::BTreeSet;

use super::common::{
    FORBIDDEN_USER_FACING, cli_contract, collect_strings_under, field, field_array, field_object,
    field_str, forbidden_label_token, mcp_contract, mcp_errors, mcp_tools, resources_prompts,
    status_vocabulary, str_set,
};

#[test]
fn cli_commands_and_mcp_tools_partition_into_frozen_sets() {
    let cli = cli_contract();
    let mcp = mcp_contract();
    let cli_commands: BTreeSet<&str> = field_object(&cli, "commands")
        .keys()
        .map(String::as_str)
        .collect();
    let mcp_tools: BTreeSet<&str> = str_set(field_array(&mcp, "toolNames"))
        .into_iter()
        .collect();
    assert_eq!(cli_commands.len(), 13);
    assert_eq!(mcp_tools.len(), 16);

    // Only `doctor` is literally named the same on both surfaces; the other
    // operations use frozen tool suffixes. Every CLI operation except `config`
    // and `mcp` has a dedicated MCP tool.
    let mapping: [(&str, &str); 11] = [
        ("detect", "detect_artifact"),
        ("ingest", "ingest_artifact"),
        ("inspect", "inspect_artifact"),
        ("validate", "validate_artifact"),
        ("brief", "create_brief"),
        ("repro", "create_repro"),
        ("verify", "verify_repro"),
        ("gate", "gate_session"),
        ("run", "run_check"),
        ("setup", "setup_harness"),
        ("doctor", "doctor"),
    ];
    for (command, tool) in mapping {
        assert!(
            cli_commands.contains(command),
            "missing CLI command {command}"
        );
        assert!(mcp_tools.contains(tool), "missing MCP tool {tool}");
    }
    assert_eq!(
        cli_commands
            .intersection(&mcp_tools)
            .copied()
            .collect::<BTreeSet<_>>(),
        ["doctor"].into_iter().collect()
    );
    assert_eq!(
        cli_commands
            .difference(&mcp_tools)
            .copied()
            .collect::<BTreeSet<_>>(),
        [
            "config", "detect", "ingest", "inspect", "brief", "repro", "validate", "verify",
            "gate", "run", "setup", "mcp"
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        mcp_tools
            .difference(&cli_commands)
            .copied()
            .collect::<BTreeSet<_>>(),
        [
            "detect_artifact",
            "ingest_artifact",
            "inspect_artifact",
            "validate_artifact",
            "create_brief",
            "create_repro",
            "verify_repro",
            "gate_session",
            "run_check",
            "setup_harness",
            "get_session",
            "list_sessions",
            "session_status",
            "get_span",
            "export_issue",
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn forbidden_user_facing_labels_are_absent_from_contract_prose() {
    let mut strings = Vec::new();
    collect_strings_under(&mcp_tools(), "description", &mut strings);
    collect_strings_under(&resources_prompts(), "description", &mut strings);
    collect_strings_under(&cli_contract(), "meaning", &mut strings);
    collect_strings_under(&mcp_errors(), "meaning", &mut strings);
    assert!(!strings.is_empty());
    for text in strings {
        // `red and green checks` is the technical test-state phrase, not a
        // user-facing status label; every other bare token is checked.
        let prose = text.replace("red and green", "test-state");
        assert_eq!(
            forbidden_label_token(&prose),
            None,
            "forbidden user-facing status label in contract prose: {text}"
        );
    }
}

#[test]
fn status_vocabulary_forbidden_set_and_confidence_scores_are_frozen() {
    let vocabulary = status_vocabulary();
    let forbidden: BTreeSet<&str> = str_set(field_array(&vocabulary, "forbiddenUserFacing"))
        .into_iter()
        .collect();
    assert_eq!(forbidden, FORBIDDEN_USER_FACING.into_iter().collect());
    let scores = field(&vocabulary, "confidence")["scores"]
        .as_object()
        .expect("scores object");
    assert_eq!(scores["high"].as_f64(), Some(0.9));
    assert_eq!(scores["medium"].as_f64(), Some(0.65));
    assert_eq!(scores["low"].as_f64(), Some(0.35));
    assert_eq!(scores["unknown"].as_f64(), Some(0.0));
}

#[test]
fn contract_versions_are_frozen() {
    assert_eq!(field_str(&cli_contract(), "contractVersion"), "1.0.0");
    assert_eq!(field_str(&mcp_contract(), "contractVersion"), "1.1.0");
    assert_eq!(field_str(&mcp_errors(), "contractVersion"), "1.0.0");
    assert_eq!(field_str(&resources_prompts(), "contractVersion"), "1.0.0");
    assert_eq!(field_str(&status_vocabulary(), "contractVersion"), "1.0.0");
}
