//! Shared helpers. These read frozen contract artifacts from the manifest
//! directory so the checks work from any current working directory.

pub fn read_repo(rel: &str) -> String {
    let path = repo_root().join(rel);
    let display = path.display();
    std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("fail-closed: unable to read {display}: {err}"))
}

pub fn repo_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Canonicalize line endings and outer whitespace without changing content.
pub fn normalize(text: &str) -> String {
    text.replace("\r\n", "\n").trim().to_string()
}

pub fn contains_all(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            haystack.contains(needle),
            "fail-closed: frozen contract is missing required text: {needle:?}"
        );
    }
}

pub fn contains_none(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(
            !haystack.contains(needle),
            "fail-closed: frozen contract contains forbidden text: {needle:?}"
        );
    }
}

pub fn count(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}
