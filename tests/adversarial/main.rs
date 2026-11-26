#![forbid(unsafe_code)]

//! Adversarial fail-closed suite for repro-anything contract 1.1.0.
//! Independent test role: no source edits, no skips, no ignores, no retries.

mod cli_surface;
mod common;
mod config;
mod executor;
mod paths;
mod taint;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use repro_anything::security::{ENV_ALLOW_LIST, ENV_DENY_LIST, EnvAllowList};

const ENV_MARKER: &str = "REPRO_ADVERSARIAL_ENV_CHILD";

/// DECISION-053/054: the only PATH value a clean runner may receive — the
/// product directory followed by exactly the two enumerated trusted Windows
/// toolchain directories. No host PATH entry and no wildcard is accepted.
fn pinned_toolchain_path(product_dir: &Path) -> std::ffi::OsString {
    #[cfg(windows)]
    {
        let dirs = [
            product_dir.to_path_buf(),
            PathBuf::from(
                r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64",
            ),
            PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64"),
        ];
        std::env::join_paths(dirs).expect("pinned toolchain PATH")
    }
    #[cfg(not(windows))]
    {
        product_dir.as_os_str().to_owned()
    }
}

/// Runs only when spawned by `injected_environment_is_dropped_before_spawn`.
/// The parent injects hostile keys with `Command::env`, which stays within the
/// edition-2024 no-unsafe rule while exercising the real `env_clear()` path.
#[test]
fn env_child_probe() {
    if std::env::var_os(ENV_MARKER).is_none() {
        return;
    }
    let product_dir = std::env::current_dir().expect("current directory");
    let mut built = Command::new("probe");
    let keys = EnvAllowList.apply(&mut built, &product_dir);

    assert!(keys.iter().any(|key| key == "PATH"));
    let path_value = built
        .get_envs()
        .find(|(key, _)| key.to_str() == Some("PATH"))
        .and_then(|(_, value)| value)
        .expect("pinned PATH value");
    assert_eq!(
        path_value.to_os_string(),
        pinned_toolchain_path(&product_dir),
        "PATH must be pinned to the product dir plus exactly the trusted toolchain dirs (DECISION-054)"
    );

    for (key, value) in built.get_envs() {
        let key = key.to_str().expect("UTF-8 environment key");
        let allowed = key == "PATH" || ENV_ALLOW_LIST.contains(&key) || key.starts_with("LC_");
        assert!(allowed, "unexpected env key survived: {key}");
        assert!(
            !ENV_DENY_LIST
                .iter()
                .any(|denied| key.eq_ignore_ascii_case(denied)),
            "denied env key survived: {key}"
        );
        if let Some(value) = value {
            let lowered = value.to_string_lossy().to_ascii_lowercase();
            for shape in ["sk-", "ghp_", "akia", "password=", "token="] {
                assert!(!lowered.contains(shape), "credential-shaped value survived");
            }
        }
    }
    // DECISION-046 / BUG-067: cover CARGO_HOME passthrough explicitly instead of
    // letting it be silently inherited from ENV_ALLOW_LIST. It is a trusted
    // toolchain cache path from the parent, never artifact-derived data. The
    // child retains it exactly when the frozen allow-list names it and the
    // parent supplied it; env_clear() still drops every other key.
    let cargo_home_allow_listed = ENV_ALLOW_LIST.contains(&"CARGO_HOME");
    let observed_cargo_home = built
        .get_envs()
        .find(|(key, _)| key.to_str() == Some("CARGO_HOME"))
        .and_then(|(_, value)| value);
    let parent_cargo_home = std::env::var_os("CARGO_HOME");
    assert_eq!(
        observed_cargo_home.is_some(),
        cargo_home_allow_listed && parent_cargo_home.is_some(),
        "CARGO_HOME passthrough must track its explicit allow-list membership (DECISION-046)"
    );
    assert!(
        !ENV_DENY_LIST
            .iter()
            .any(|denied| "CARGO_HOME".eq_ignore_ascii_case(denied)),
        "CARGO_HOME must never be deny-listed (DECISION-046)"
    );
    if let Some(value) = observed_cargo_home {
        assert_eq!(
            value,
            parent_cargo_home.expect("parent CARGO_HOME"),
            "CARGO_HOME must be the trusted parent-supplied toolchain cache path"
        );
        let lowered = value.to_string_lossy().to_ascii_lowercase();
        for shape in ["sk-", "ghp_", "akia", "password=", "token="] {
            assert!(
                !lowered.contains(shape),
                "credential-shaped CARGO_HOME survived"
            );
        }
    }

    for injected in [
        "BASH_ENV",
        "ENV",
        "CDPATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "HTTP_PROXY",
        "https_proxy",
        "MY_API_KEY",
        "MY_GITHUB",
        "AWS_ACCESS_KEY_ID",
    ] {
        assert!(
            !keys.iter().any(|key| key == injected),
            "injected key survived: {injected}"
        );
    }
}

#[test]
fn injected_environment_is_dropped_before_spawn() {
    let exe = std::env::current_exe().expect("current test executable");
    let output = Command::new(exe)
        .args(["--exact", "env_child_probe", "--nocapture"])
        .env(ENV_MARKER, "1")
        .env("BASH_ENV", "C:\\tmp\\evil.sh")
        .env("ENV", "C:\\tmp\\evil")
        .env("CDPATH", "C:\\tmp")
        .env("LD_PRELOAD", "C:\\tmp\\evil.so")
        .env("DYLD_INSERT_LIBRARIES", "C:\\tmp\\evil.dylib")
        .env("HTTP_PROXY", "http://evil.invalid")
        .env("https_proxy", "http://evil.invalid")
        .env("MY_API_KEY", "sk-abcdefghijklmnopqrstuvwxyz")
        .env("MY_GITHUB", "ghp_abcdefghijklmnopqrstuvwxyz0123456789")
        .env("AWS_ACCESS_KEY_ID", "AKIAABCDEFGHIJKLMNOP")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn environment probe child");
    assert!(
        output.status.success(),
        "environment probe child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
