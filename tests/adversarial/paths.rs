#![forbid(unsafe_code)]

//! Capability-rooted path containment rejects absolute paths, `..`, UNC and
//! `\\?\` prefixes, drive letters, device names, NTFS alternate data streams,
//! trailing dot/space, symlink or junction prefixes, and archive link entries.

use std::path::{Component, Path};

use repro_anything::security::{SecurityError, Workspace, reject_archive_link};

use crate::common::workspace_root;

/// Test-only fixture helper: on Windows a directory junction needs no
/// elevation, unlike a symbolic link. No product executor is involved.
#[cfg(windows)]
fn make_link(link: &Path, target: &Path) -> std::io::Result<()> {
    let status = std::process::Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("mklink /J failed"))
    }
}

#[cfg(unix)]
fn make_link(link: &Path, target: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[test]
fn uncontained_path_arguments_are_rejected() {
    let root = workspace_root("paths-reject");
    let workspace = Workspace::open(&root).expect("open adversarial workspace");
    for value in [
        "",
        "/etc/passwd",
        "C:\\temp\\leak.txt",
        "\\\\server\\share\\leak.txt",
        "//server/share/leak.txt",
        "../escape",
        "a/../b",
        ".",
        "..",
        "CON",
        "com1.txt",
        "LPT9",
        "file.txt:stream",
        "file.",
        "file ",
        "a\u{0000}b",
    ] {
        assert!(
            workspace.contain(value).is_err(),
            "accepted unsafe path argument: {value:?}"
        );
    }
    assert!(workspace.contain_arg("../escape").is_err());
    assert!(matches!(
        Workspace::open(&root.join("..")),
        Err(SecurityError::PathRejected(_))
    ));
}

#[test]
fn contained_relative_paths_are_accepted() {
    let root = workspace_root("paths-accept");
    let workspace = Workspace::open(&root).expect("open adversarial workspace");
    for value in ["logs/step.txt", "a/b/c", "report.json"] {
        let contained = workspace.contain(value).expect(value);
        assert!(!contained.as_path().is_absolute());
        assert!(
            !contained
                .as_path()
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        );
        assert!(!contained.as_str().is_empty());
    }
}

#[test]
fn link_prefix_and_archive_links_are_rejected() {
    let root = workspace_root("paths-link");
    let workspace = Workspace::open(&root).expect("open adversarial workspace");
    let target = root.join("real");
    std::fs::create_dir_all(&target).expect("link target directory");
    let link = root.join("linked");
    make_link(&link, &target).expect("create link fixture");

    assert!(
        workspace.contain("linked").is_err(),
        "accepted a link-prefix path"
    );
    assert!(
        workspace.contain("linked/child.txt").is_err(),
        "accepted a path through a link prefix"
    );
    assert!(
        Workspace::open(&link).is_err(),
        "accepted a link as the capability root"
    );

    assert!(matches!(
        reject_archive_link(true),
        Err(SecurityError::PathRejected(_))
    ));
    assert!(reject_archive_link(false).is_ok());
}

#[test]
fn contained_writes_never_escape_the_capability_root() {
    let root = workspace_root("paths-write");
    let workspace = Workspace::open(&root).expect("open adversarial workspace");
    let contained = workspace
        .contain("nested/output.txt")
        .expect("contained output");
    let parent = workspace.contain("nested").expect("contained parent");
    workspace
        .create_dir_all(&parent)
        .expect("create contained parent");
    workspace
        .write(&contained, b"bounded output")
        .expect("write contained file");
    let (bytes, truncated) = workspace
        .read_capped(&contained)
        .expect("read contained file");
    assert!(!truncated);
    assert_eq!(bytes, b"bounded output");
    assert!(root.join("nested").join("output.txt").is_file());
}
