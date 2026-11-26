#![forbid(unsafe_code)]

//! Frozen clap 4.6.10 argument surface for the repro-anything CLI.
//!
//! The grammar is the machine-readable `contracts/cli-contract.json` and
//! `orchestration/DECISION-004.md` §4. This module performs parsing only: it
//! never reads artifacts, paths, environment values, or the network, and it
//! never executes a program. Forbidden flags are not declared, so clap rejects
//! them as usage errors (exit 2) before dispatch.

use clap::{Arg, ArgAction, ArgGroup, ColorChoice, Command as ClapCommand, Error as ClapError};

/// Output negotiation. `--format` is a frozen global flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
}

impl OutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }

    fn parse(value: &str) -> Self {
        if value == "json" {
            Self::Json
        } else {
            Self::Text
        }
    }
}

/// A closed `config` action. Values are schema keys only, never paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigAction {
    Get(String),
    Set(String, String),
    Validate,
}

/// One parsed command with all frozen flags resolved to plain data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Detect {
        input: Option<String>,
        stdin: bool,
        adapter: Option<String>,
    },
    Ingest {
        input: Option<String>,
        stdin: bool,
        adapter: Option<String>,
    },
    Inspect {
        session_id: String,
        span: Option<String>,
    },
    Validate {
        input: Option<String>,
        stdin: bool,
    },
    Brief {
        session_id: String,
        budget: u32,
        llm_rerank: bool,
    },
    Repro {
        session_id: String,
        output: Option<String>,
    },
    Verify {
        session_id: String,
        check_command: Option<String>,
        fix_command: Option<String>,
        repeats: u8,
    },
    Gate {
        session_id: String,
        profile: String,
    },
    Run {
        session_id: String,
        check_command: Option<String>,
        trailing: Vec<String>,
    },
    Mcp,
    Setup {
        harness: String,
        version: String,
    },
    Doctor,
    Config {
        action: ConfigAction,
    },
}

/// Globals plus the selected command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub workspace: Option<String>,
    pub config: Option<String>,
    pub format: OutputFormat,
    pub command: Command,
}

const ADAPTER_IDS: [&str; 4] = [
    "text-stack",
    "github-actions-zip",
    "sentry-event-json",
    "agent-session-jsonl",
];

const HARNESS_IDS: [&str; 4] = ["claude-code", "codex", "gemini-cli", "opencode"];

const SESSION_ID: &str = "session-id";

fn with_globals(command: ClapCommand) -> ClapCommand {
    command
        .arg(
            Arg::new("workspace")
                .long("workspace")
                .value_name("relative-path")
                .global(true),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("relative-path")
                .global(true),
        )
        .arg(
            Arg::new("format")
                .long("format")
                .value_name("text|json")
                .value_parser(["text", "json"])
                .default_value("text")
                .global(true),
        )
}

fn source_group() -> ArgGroup {
    ArgGroup::new("source")
        .args(["input", "stdin"])
        .required(true)
        .multiple(false)
}

fn adapter_arg() -> Arg {
    Arg::new("adapter")
        .long("adapter")
        .value_name("adapter-id")
        .value_parser(ADAPTER_IDS)
}

fn input_args(command: ClapCommand) -> ClapCommand {
    command
        .arg(Arg::new("input").long("input").value_name("path"))
        .arg(Arg::new("stdin").long("stdin").action(ArgAction::SetTrue))
        .group(source_group())
}

/// Build the exact frozen grammar. No forbidden flag is declared.
#[must_use]
pub fn build_command() -> ClapCommand {
    let root = ClapCommand::new("repro-anything")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Deterministic local-first failure reproducer")
        .color(ColorChoice::Never)
        .subcommand_required(true)
        .arg_required_else_help(true);

    with_globals(root)
        .subcommand(
            input_args(ClapCommand::new("detect").about("Detect one untrusted artifact's adapter"))
                .arg(adapter_arg()),
        )
        .subcommand(
            input_args(ClapCommand::new("ingest").about("Ingest one untrusted artifact"))
                .arg(adapter_arg()),
        )
        .subcommand(
            ClapCommand::new("inspect")
                .about("Inspect a stored session")
                .arg(Arg::new(SESSION_ID).value_name("sessionId").required(true))
                .arg(Arg::new("span").long("span").value_name("id")),
        )
        .subcommand(input_args(
            ClapCommand::new("validate").about("Validate one untrusted artifact"),
        ))
        .subcommand(
            ClapCommand::new("brief")
                .about("Render a token-budgeted causal brief")
                .arg(Arg::new(SESSION_ID).value_name("sessionId").required(true))
                .arg(
                    Arg::new("budget")
                        .long("budget")
                        .value_name("1000|4000|8000")
                        .value_parser(["1000", "4000", "8000"])
                        .default_value("4000"),
                )
                .arg(
                    Arg::new("llm-rerank")
                        .long("llm-rerank")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            ClapCommand::new("repro")
                .about("Emit a minimal reproduction specification")
                .arg(Arg::new(SESSION_ID).value_name("sessionId").required(true))
                .arg(
                    Arg::new("output")
                        .long("output")
                        .value_name("relative-path"),
                ),
        )
        .subcommand(
            ClapCommand::new("verify")
                .about("Verify a reproduction under identical conditions")
                .arg(Arg::new(SESSION_ID).value_name("sessionId").required(true))
                .arg(
                    Arg::new("check-command")
                        .long("check-command")
                        .value_name("template"),
                )
                .arg(
                    Arg::new("fix-command")
                        .long("fix-command")
                        .value_name("template"),
                )
                .arg(
                    Arg::new("repeats")
                        .long("repeats")
                        .value_name("1..20")
                        .default_value("3"),
                ),
        )
        .subcommand(
            ClapCommand::new("gate")
                .about("Gate a session on its recorded proof")
                .arg(Arg::new(SESSION_ID).value_name("sessionId").required(true))
                .arg(
                    Arg::new("profile")
                        .long("profile")
                        .value_name("standard")
                        .default_value("standard"),
                ),
        )
        .subcommand(
            ClapCommand::new("run")
                .about("Run one catalogue-validated check (caller argv after --)")
                .arg(Arg::new(SESSION_ID).value_name("sessionId").required(true))
                .arg(
                    Arg::new("check-command")
                        .long("check-command")
                        .value_name("template"),
                )
                .arg(
                    Arg::new("argv")
                        .last(true)
                        .num_args(0..)
                        .allow_hyphen_values(true)
                        .value_name("caller argv"),
                ),
        )
        .subcommand(
            ClapCommand::new("mcp")
                .about("Delegate to the stdio MCP binary (no artifact/path/network flags)"),
        )
        .subcommand(
            ClapCommand::new("setup")
                .about("Validate a pinned harness setup")
                .arg(
                    Arg::new("harness")
                        .value_name("harness")
                        .required(true)
                        .value_parser(HARNESS_IDS),
                )
                .arg(
                    Arg::new("version")
                        .long("version")
                        .value_name("exact-version")
                        .required(true),
                ),
        )
        .subcommand(ClapCommand::new("doctor").about("Read-only local diagnostics"))
        .subcommand(
            ClapCommand::new("config")
                .about("Read or mutate the closed configuration schema")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    ClapCommand::new("get").arg(Arg::new("key").value_name("key").required(true)),
                )
                .subcommand(
                    ClapCommand::new("set")
                        .arg(Arg::new("key").value_name("key").required(true))
                        .arg(Arg::new("value").value_name("value").required(true)),
                )
                .subcommand(ClapCommand::new("validate")),
        )
}

fn string(matches: &clap::ArgMatches, key: &str) -> Option<String> {
    matches.get_one::<String>(key).cloned()
}

const COMMAND_NAMES: [&str; 13] = [
    "detect", "ingest", "inspect", "validate", "brief", "repro", "verify", "gate", "run", "mcp",
    "setup", "doctor", "config",
];

/// Accept both full process argv (`argv[0]` is the program name, as scaffold's
/// binary passes) and bare argv (the first token is the command). Only a token
/// that is exactly one of the 13 frozen commands triggers the synthetic
/// program name, so global flags before a subcommand are left untouched. The
/// frozen grammar, flags, and exit codes are unchanged.
fn normalize_argv(argv: &[String]) -> Vec<String> {
    if argv
        .first()
        .is_some_and(|first| COMMAND_NAMES.contains(&first.as_str()))
    {
        let mut normalized = Vec::with_capacity(argv.len().saturating_add(1));
        normalized.push("repro-anything".to_owned());
        normalized.extend_from_slice(argv);
        normalized
    } else {
        argv.to_vec()
    }
}

/// Parse argv without any process exit or I/O side effect.
pub fn parse(argv: &[String]) -> Result<Parsed, ClapError> {
    let normalized = normalize_argv(argv);
    let matches = build_command().try_get_matches_from(normalized.iter().map(String::as_str))?;
    let workspace = string(&matches, "workspace");
    let config = string(&matches, "config");
    let format = matches
        .get_one::<String>("format")
        .map_or(OutputFormat::Text, |value| OutputFormat::parse(value));

    let command = match matches.subcommand() {
        Some(("detect", sub)) => Command::Detect {
            input: string(sub, "input"),
            stdin: sub.get_flag("stdin"),
            adapter: string(sub, "adapter"),
        },
        Some(("ingest", sub)) => Command::Ingest {
            input: string(sub, "input"),
            stdin: sub.get_flag("stdin"),
            adapter: string(sub, "adapter"),
        },
        Some(("inspect", sub)) => Command::Inspect {
            session_id: string(sub, SESSION_ID).unwrap_or_default(),
            span: string(sub, "span"),
        },
        Some(("validate", sub)) => Command::Validate {
            input: string(sub, "input"),
            stdin: sub.get_flag("stdin"),
        },
        Some(("brief", sub)) => Command::Brief {
            session_id: string(sub, SESSION_ID).unwrap_or_default(),
            budget: string(sub, "budget")
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(4000),
            llm_rerank: sub.get_flag("llm-rerank"),
        },
        Some(("repro", sub)) => Command::Repro {
            session_id: string(sub, SESSION_ID).unwrap_or_default(),
            output: string(sub, "output"),
        },
        Some(("verify", sub)) => Command::Verify {
            session_id: string(sub, SESSION_ID).unwrap_or_default(),
            check_command: string(sub, "check-command"),
            fix_command: string(sub, "fix-command"),
            repeats: string(sub, "repeats")
                .and_then(|value| value.parse::<u8>().ok())
                .unwrap_or(3),
        },
        Some(("gate", sub)) => Command::Gate {
            session_id: string(sub, SESSION_ID).unwrap_or_default(),
            profile: string(sub, "profile").unwrap_or_else(|| "standard".to_owned()),
        },
        Some(("run", sub)) => Command::Run {
            session_id: string(sub, SESSION_ID).unwrap_or_default(),
            check_command: string(sub, "check-command"),
            trailing: sub
                .get_many::<String>("argv")
                .map(|values| values.cloned().collect())
                .unwrap_or_default(),
        },
        Some(("mcp", _)) => Command::Mcp,
        Some(("setup", sub)) => Command::Setup {
            harness: string(sub, "harness").unwrap_or_default(),
            version: string(sub, "version").unwrap_or_default(),
        },
        Some(("doctor", _)) => Command::Doctor,
        Some(("config", sub)) => {
            let action = match sub.subcommand() {
                Some(("get", inner)) => ConfigAction::Get(string(inner, "key").unwrap_or_default()),
                Some(("set", inner)) => ConfigAction::Set(
                    string(inner, "key").unwrap_or_default(),
                    string(inner, "value").unwrap_or_default(),
                ),
                Some(("validate", _)) => ConfigAction::Validate,
                _ => {
                    return Err(build_command()
                        .error(clap::error::ErrorKind::InvalidSubcommand, "config action"));
                }
            };
            Command::Config { action }
        }
        _ => {
            return Err(build_command().error(clap::error::ErrorKind::InvalidSubcommand, "command"));
        }
    };

    Ok(Parsed {
        workspace,
        config,
        format,
        command,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn all_thirteen_commands_parse() {
        for name in [
            "detect", "ingest", "inspect", "validate", "brief", "repro", "verify", "gate", "run",
            "mcp", "setup", "doctor", "config",
        ] {
            let mut values = vec![name];
            match name {
                "detect" | "validate" => values.push("--stdin"),
                "ingest" => values.extend(["--stdin", "--adapter", "text-stack"]),
                "inspect" | "brief" | "repro" | "verify" | "gate" | "run" => values
                    .push("ses_0000000000000000000000000000000000000000000000000000000000000000"),
                "setup" => values.extend(["codex", "--version", "1.2.3"]),
                "config" => values.push("validate"),
                _ => {}
            }
            let parsed = parse(&argv(&values)).expect(name);
            assert_eq!(parsed.format, OutputFormat::Text);
        }
    }

    #[test]
    fn forbidden_flags_are_unknown() {
        assert!(parse(&argv(&["detect", "--stdin", "--allow-shell"])).is_err());
        assert!(parse(&argv(&["detect", "--stdin", "--no-redact"])).is_err());
        assert!(parse(&argv(&["detect", "--stdin", "--include-pii"])).is_err());
        assert!(parse(&argv(&["detect", "--stdin", "--allow-local-db"])).is_err());
    }

    #[test]
    fn source_group_is_exclusive() {
        assert!(parse(&argv(&["detect", "--stdin", "--input", "x"])).is_err());
        assert!(parse(&argv(&["detect"])).is_err());
    }

    #[test]
    fn trailing_argv_is_captured() {
        let parsed = parse(&argv(&[
            "run",
            "ses_0000000000000000000000000000000000000000000000000000000000000000",
            "--",
            "cargo",
            "test",
        ]))
        .expect("run");
        assert!(matches!(
            parsed.command,
            Command::Run { trailing, .. } if trailing == ["cargo", "test"]
        ));
    }

    #[test]
    fn full_process_argv_with_program_name_parses() {
        let session = "ses_0000000000000000000000000000000000000000000000000000000000000000";
        let parsed = parse(&argv(&[
            "repro-anything",
            "run",
            session,
            "--",
            "cargo",
            "nextest",
            "run",
        ]))
        .expect("full run argv");
        assert!(matches!(
            parsed.command,
            Command::Run { trailing, .. } if trailing == ["cargo", "nextest", "run"]
        ));

        let stdin_parsed = parse(&argv(&[
            "C:\\bin\\repro-anything.exe",
            "--format",
            "json",
            "detect",
            "--stdin",
        ]))
        .expect("full detect argv");
        assert_eq!(stdin_parsed.format, OutputFormat::Json);
        assert!(matches!(
            stdin_parsed.command,
            Command::Detect {
                stdin: true,
                input: None,
                ..
            }
        ));
    }

    #[test]
    fn every_stdin_command_parses() {
        for name in ["detect", "ingest", "validate"] {
            let parsed = parse(&argv(&[name, "--stdin"])).expect(name);
            match parsed.command {
                Command::Detect { stdin, .. }
                | Command::Ingest { stdin, .. }
                | Command::Validate { stdin, .. } => assert!(stdin, "{name}"),
                other => panic!("unexpected command for {name}: {other:?}"),
            }
        }
    }
}
