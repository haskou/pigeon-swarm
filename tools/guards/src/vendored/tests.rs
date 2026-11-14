// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed row table and the controls C1-C10 of SL-RULE-PS1216 R1b. Every tree is built
//! in `temp_dir` at test time (a static fixture folder named `vendor` could be dropped by an
//! ignore rule, SL-HOLD-PS1110).

use super::problems;
use crate::deps::check_local_packages;
use crate::error::Error;
use crate::packagekinds::DependencyMetadata;
use crate::report::{Options, Report};
use crate::rules::{VENDORED_PACKAGES, VendoredPackage};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::path::PathBuf;

const MANIFEST: &str = "[package]\nname = \"yamux\"\n";
const LIBRARY: &str = "pub fn run() {}\n";

/// A fixture workspace in `temp_dir`, removed on drop.
struct Tree(PathBuf);

impl Tree {
    /// `vendor/yamux` with `Cargo.toml` and `src/lib.rs` (the files of [`row`]) and a lock that
    /// lists `yamux 0.14.1`.
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "pigeon-guards-vendored-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let tree = Tree(std::fs::canonicalize(&root).unwrap());
        tree.write("vendor/yamux/Cargo.toml", MANIFEST);
        tree.write("vendor/yamux/src/lib.rs", LIBRARY);
        tree.lock(&[("yamux", "0.14.1")]);
        tree
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.0.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// The lock with the given source-less packages.
    fn lock(&self, packages: &[(&str, &str)]) {
        let mut text = String::from("version = 4\n");
        for (name, version) in packages {
            writeln!(
                text,
                "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\""
            )
            .unwrap();
        }
        self.write("Cargo.lock", &text);
    }

    /// `cargo metadata` output whose source-less `yamux 0.14.1` packages have these manifests.
    fn metadata(&self, manifests: &[&str]) -> DependencyMetadata {
        let packages: Vec<Value> = manifests
            .iter()
            .map(|manifest| {
                json!({"name": "yamux", "version": "0.14.1", "source": null,
                    "manifest_path": self.0.join(manifest).to_str().unwrap()})
            })
            .collect();
        DependencyMetadata::Given(json!({ "packages": packages }))
    }

    /// What is wrong with the tree against the test row, the metadata naming `manifests`.
    fn problems(&self, manifests: &[&str]) -> Vec<String> {
        problems(&row(), &self.0, &self.metadata(manifests)).unwrap()
    }

    fn passes(&self) -> Vec<String> {
        self.problems(&["vendor/yamux/Cargo.toml"])
    }

    /// The whole local-package rule, with the reviewed table, over the lock as written.
    fn violations(&self, require_all_members: bool) -> Result<Vec<String>, Error> {
        let options = Options {
            require_all_members,
            dependency_metadata: self.metadata(&["vendor/yamux/Cargo.toml"]),
        };
        let mut report = Report::default();
        check_local_packages(&self.0, &[], &options, &mut report)?;
        Ok(report.violations.iter().map(ToString::to_string).collect())
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text))
}

/// The row of the files [`Tree::new`] writes.
fn row() -> VendoredPackage {
    let files = format!(
        "{}  Cargo.toml\n{}  src/lib.rs\n",
        digest(MANIFEST),
        digest(LIBRARY)
    );
    VendoredPackage {
        name: "yamux",
        version: "0.14.1",
        directory: "vendor/yamux",
        files: Box::leak(files.into_boxed_str()),
    }
}

/// There is a problem and every problem says `needle`.
fn mentions(found: &[String], needle: &str) -> bool {
    !found.is_empty() && found.iter().all(|problem| problem.contains(needle))
}

#[test]
fn the_reviewed_table_is_well_formed() {
    assert!(!VENDORED_PACKAGES.is_empty());
    for row in VENDORED_PACKAGES {
        let relative = |path: &str| {
            !path.is_empty()
                && !path.starts_with('/')
                && !path.split('/').any(|part| part.is_empty() || part == "..")
        };
        assert!(relative(row.directory), "{}", row.directory);
        let paths: Vec<&str> = row
            .files
            .lines()
            .map(|line| {
                let (digest, path) = line.split_once("  ").expect("sha256sum line");
                assert!(
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
                    "{line}"
                );
                assert!(relative(path), "{line}");
                path
            })
            .collect();
        assert_ne!(paths.len(), 0, "a row lists no file");
        let mut unique = paths.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), paths.len(), "a path is listed twice");
    }
}

#[test]
fn c1_a_tree_that_matches_its_row_passes() {
    assert_eq!(Tree::new("c1").passes(), Vec::<String>::new());
}

#[test]
fn c2_another_source_less_non_member_is_still_a_violation() {
    let tree = Tree::new("c2");
    tree.lock(&[("serde", "1.0.0")]);
    let found = tree.violations(false).unwrap();
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with(
            "[local-package] serde: Cargo.lock:3: local package serde 1.0.0 (no source) is not a workspace member"
        ),
        "{found:#?}"
    );
}

#[test]
fn c3_the_same_name_at_another_version_is_a_violation() {
    let tree = Tree::new("c3");
    tree.lock(&[("yamux", "0.14.2")]);
    let found = tree.violations(false).unwrap();
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with(
            "[local-package] yamux: Cargo.lock:3: local package yamux 0.14.2 (no source)"
        ),
        "{found:#?}"
    );
}

#[test]
fn c4_one_changed_byte_of_a_listed_file_is_a_violation() {
    let tree = Tree::new("c4");
    tree.write("vendor/yamux/src/lib.rs", "pub fn run() { }\n");
    assert!(mentions(&tree.passes(), "src/lib.rs"));
}

#[test]
fn c5_a_file_that_is_not_listed_is_a_violation() {
    for extra in ["build.rs", "src/extra.rs"] {
        let tree = Tree::new("c5");
        tree.write(&format!("vendor/yamux/{extra}"), "");
        assert!(mentions(&tree.passes(), extra), "{extra}");
    }
}

#[test]
fn c6_a_listed_file_that_is_missing_is_a_violation() {
    let tree = Tree::new("c6");
    std::fs::remove_file(tree.0.join("vendor/yamux/Cargo.toml")).unwrap();
    assert!(mentions(&tree.passes(), "Cargo.toml"));
}

#[test]
fn c7_a_symlink_in_the_tree_is_a_violation() {
    let tree = Tree::new("c7");
    std::os::unix::fs::symlink("lib.rs", tree.0.join("vendor/yamux/src/link.rs")).unwrap();
    assert!(mentions(&tree.passes(), "non-regular  src/link.rs"));
}

#[test]
fn c8_a_package_that_cargo_takes_from_another_folder_is_a_violation() {
    let tree = Tree::new("c8");
    tree.write("elsewhere/yamux/Cargo.toml", MANIFEST);
    tree.write("elsewhere/yamux/src/lib.rs", LIBRARY);
    let unbound = "does not bind it to vendor/yamux alone";
    assert!(mentions(
        &tree.problems(&["elsewhere/yamux/Cargo.toml"]),
        unbound
    ));
    let both = ["vendor/yamux/Cargo.toml", "elsewhere/yamux/Cargo.toml"];
    assert!(mentions(&tree.problems(&both), unbound));
}

#[test]
fn c9_a_case_folded_spelling_of_the_directory_is_a_violation() {
    // On a case-sensitive host `vendor/YAMUX` does not exist; on a folding host the listing of
    // `vendor/yamux` still gives the on-disk names, never the spelling of the metadata.
    let found = Tree::new("c9").problems(&["vendor/YAMUX/Cargo.toml"]);
    assert!(
        mentions(&found, "does not bind it to vendor/yamux alone"),
        "{found:#?}"
    );
}

#[test]
fn c10_a_row_without_a_local_package_in_the_lock_is_an_error() {
    let tree = Tree::new("c10");
    tree.lock(&[("serde", "1.0.0")]);
    let error = tree.violations(true).unwrap_err();
    assert!(matches!(error, Error::StaleVendoredRow("yamux")), "{error}");
}

#[test]
fn a_tree_that_is_not_the_reviewed_one_is_refused_by_the_rule() {
    // The fixture holds two files, the reviewed row lists 18: the rule reports the difference.
    let tree = Tree::new("reviewed-row");
    tree.lock(&[("yamux", "0.14.1")]);
    let found = tree.violations(true).unwrap();
    assert_ne!(found.len(), 0);
    assert!(
        found.iter().all(|violation| violation.starts_with(
            "[local-package] yamux: Cargo.lock:3: vendored package yamux 0.14.1 at vendor/yamux: "
        )),
        "{found:#?}"
    );
}
