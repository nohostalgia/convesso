//! The toy KEM, which has no security at all, stays where it belongs: only
//! the core itself, the fuzz targets, and the relay's and the stream's tests
//! name it, the relay and the stream enabling it among their
//! dev-dependencies alone. A driver that enabled
//! the `toy-kem` feature, or named `upgrade::toy`, would run upgrades that
//! protect nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "a test")]

use std::fs;
use std::path::{Path, PathBuf};

/// The repository's root, two levels above this crate.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the repository")
}

/// Every manifest and Rust source under `dir`, build output and history
/// left out.
fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a directory") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if !matches!(name, "target" | ".git" | "node_modules") {
                sources(&path, found);
            }
        } else if name == "Cargo.toml" || path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// Whether `text`, a manifest, names the toy KEM only in its
/// `[dev-dependencies]`.
fn only_among_dev_dependencies(text: &str) -> bool {
    let mut section = "";
    text.lines().all(|line| {
        let line = line.trim();
        if line.starts_with('[') {
            section = line;
        }
        !line.contains("toy-kem") || section == "[dev-dependencies]"
    })
}

#[test]
fn only_the_core_the_fuzz_targets_and_the_tests_name_the_toy_kem() {
    let root = root();
    let allowed = [
        root.join("crates/convesso-core"),
        root.join("fuzz"),
        root.join("crates/convesso-relay/src/tests"),
        root.join("crates/convesso-stream/tests"),
    ];
    let manifests = [
        root.join("crates/convesso-relay/Cargo.toml"),
        root.join("crates/convesso-stream/Cargo.toml"),
    ];
    for path in &manifests {
        let manifest = fs::read_to_string(path).expect("a manifest");
        assert!(
            manifest.contains("toy-kem") && only_among_dev_dependencies(&manifest),
            "{path:?} enables the toy KEM among its dev-dependencies alone"
        );
    }
    assert!(!only_among_dev_dependencies(
        "[dependencies]\nconvesso-core = { features = [\"toy-kem\"] }\n[dev-dependencies]\n"
    ));
    let mut found = Vec::new();
    sources(&root, &mut found);
    assert!(found.len() > 10, "the walk finds the sources");
    let named: Vec<&PathBuf> = found
        .iter()
        .filter(|path| !allowed.iter().any(|dir| path.starts_with(dir)))
        .filter(|path| !manifests.contains(path))
        .filter(|path| {
            let text = fs::read_to_string(path).unwrap_or_default();
            text.contains("toy-kem") || text.contains("upgrade::toy")
        })
        .collect();
    assert!(
        named.is_empty(),
        "the toy KEM named outside the core, the fuzz targets and the tests: {named:?}"
    );
}
