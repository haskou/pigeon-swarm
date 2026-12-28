// SPDX-License-Identifier: AGPL-3.0-only
//! The scan of the workspace for string literals that start with `pigeon.`: every
//! one is registered, every registered one is still in the code, and the retired
//! proof domains are named only where they are defined or tested. Its known
//! escapes: ADR 0011 section 2.6.8, `signing_domains.rs`.

use std::fs;
use std::path::{Path, PathBuf};

use super::registry::PIGEON_PREFIX;

/// The workspace directories whose `.rs` files are scanned (every workspace member lives in one).
const SCANNED_DIRS: &[&str] = &["crates", "apps"];
/// Directory names skipped only directly under a crate root (a directory that
/// holds a `Cargo.toml`): build output and third-party code. The same name
/// deeper down, such as `src/target/`, is an ordinary module and is scanned.
const SKIPPED_DIR_NAMES: &[&str] = &["target", "node_modules"];
/// The files that write out registered strings to list or to plant them,
/// relative to the workspace root: they are not scanned, or every registered
/// string would be found here.
const REGISTRY_FILES: &[&str] = &[
    "crates/proto/src/signing_domains/registry.rs",
    "crates/proto/src/signing_domains/scan.rs",
    "crates/proto/src/signing_domains/adr_table.rs",
];

/// The contents of every string literal in `source` that starts with
/// `pigeon.`, skipping lines that are comments. An unterminated literal runs
/// to the end of the line, so it still shows up (and fails the registry check).
fn pigeon_literals(source: &str) -> Vec<String> {
    let quoted_prefix = format!("\"{PIGEON_PREFIX}");
    let mut found = Vec::new();
    for line in source.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find(&quoted_prefix) {
            let literal_and_after = &rest[start + 1..];
            let end = literal_and_after
                .find('"')
                .unwrap_or(literal_and_after.len());
            found.push(literal_and_after[..end].to_owned());
            rest = literal_and_after.get(end + 1..).unwrap_or("");
        }
    }
    found
}

pub(super) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `.rs` file under `dir`, recursively, sorted, without hidden
/// directories and without the build output or third-party code of a crate root.
fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in fs::read_dir(&current).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if !name.starts_with('.') && !is_crate_root_output(&current, &name) {
                    pending.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Whether `name`, a directory inside `parent`, is the build output or the
/// third-party code of a crate (or of the workspace, whose root also holds a
/// `Cargo.toml`).
fn is_crate_root_output(parent: &Path, name: &str) -> bool {
    SKIPPED_DIR_NAMES.contains(&name) && parent.join("Cargo.toml").is_file()
}

/// `(path relative to the workspace root, literal)` for every `pigeon.`
/// literal in the scanned directories, [`REGISTRY_FILES`] excluded.
fn workspace_literals() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut found = Vec::new();
    for dir in SCANNED_DIRS {
        for path in rust_files(&root.join(dir)) {
            let relative = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if REGISTRY_FILES.contains(&relative.as_str()) {
                continue;
            }
            let source = fs::read_to_string(&path).unwrap();
            for literal in pigeon_literals(&source) {
                found.push((relative.clone(), literal));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::super::registry::{
        DESIGNED_NOT_YET_IN_CODE, all_signing_domains, registered_strings,
    };
    use super::*;

    const RETIRED_PROOF_NAMES: [&str; 4] = [
        "GET_PROOF_DOMAIN",
        "REGISTER_PROOF_DOMAIN",
        "get_proof_message",
        "register_proof_message",
    ];
    const RETIRED_PROOF_LITERALS: [&str; 2] =
        ["pigeon.mailbox-get.v1", "pigeon.mailbox-register.v1"];
    // Files that may hold the retired names or strings: their definition, the
    // registry and this scan, and the crypto negative tests that sign the old layout.
    const RETIRED_PROOF_ALLOWED: [&str; 6] = [
        "crates/proto/src/challenge.rs",
        "crates/proto/src/signing_domains/registry.rs",
        "crates/proto/src/signing_domains/scan.rs",
        "crates/crypto/src/mailbox_read_proof/tests.rs",
        "crates/crypto/src/mailbox_write_proof/tests.rs",
        "crates/crypto/src/intro_read_proof/tests.rs",
    ];

    /// Every use of a retired proof identifier or string literal in `source`
    /// (the file at workspace-relative path `relative`); empty for an allowed file.
    /// Identifiers and bare strings are matched on non-comment lines only. A
    /// string literal (the text right after a `"`) is also matched on a line that
    /// starts with `//`, because inside a multi-line string such a line is data.
    fn retired_proof_uses(relative: &str, source: &str) -> Vec<String> {
        if RETIRED_PROOF_ALLOWED.contains(&relative) {
            return Vec::new();
        }
        let mut found = Vec::new();
        for (number, line) in source.lines().enumerate() {
            let comment = line.trim_start().starts_with("//");
            if comment {
                for literal in RETIRED_PROOF_LITERALS {
                    if line.contains(&format!("\"{literal}")) {
                        found.push(format!(
                            "{relative}:{} holds the retired string `{literal}`",
                            number + 1
                        ));
                    }
                }
            } else {
                for name in RETIRED_PROOF_NAMES.iter().chain(&RETIRED_PROOF_LITERALS) {
                    if line.contains(name) {
                        found.push(format!(
                            "{relative}:{} names the retired `{name}`",
                            number + 1
                        ));
                    }
                }
            }
        }
        found
    }

    #[test]
    fn no_code_path_uses_the_retired_get_and_register_proof_domains() {
        // Spec §3.13.10 [A21]: the two device-key mailbox domains stay registered as
        // retired; only the files in RETIRED_PROOF_ALLOWED may name them.
        let root = workspace_root();
        let mut found = Vec::new();
        for dir in SCANNED_DIRS {
            for file in rust_files(&root.join(dir)) {
                let relative = file
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let source = fs::read_to_string(&file).unwrap();
                found.extend(retired_proof_uses(&relative, &source));
            }
        }
        assert!(found.is_empty(), "{found:#?}");
    }

    #[test]
    fn the_retired_proof_scan_fires_on_planted_uses() {
        // Negative controls: each source is planted in a file that is not allowed.
        let planted = [
            "let d = b\"pigeon.mailbox-get.v1\";",
            "let d = b\"pigeon.mailbox-register.v1\";",
            "let d = \"pigeon.mailbox-get.v1\".as_bytes();",
            "sign(GET_PROOF_DOMAIN, m)",
            "register_proof_message(a)",
            // Inside a raw multi-line string a `//` line is data, not a comment.
            "let s = r#\"\n// \"pigeon.mailbox-register.v1\"\n\"#;",
        ];
        for source in planted {
            assert!(
                !retired_proof_uses("crates/sdk/src/lib.rs", source).is_empty(),
                "{source}"
            );
            assert!(
                retired_proof_uses("crates/proto/src/challenge.rs", source).is_empty(),
                "allowed file: {source}"
            );
        }
        // Corpus that must pass: comments naming the string in backticks.
        for fine in [
            "// the retired `pigeon.mailbox-get.v1` layout",
            "/// `pigeon_proto::challenge::get_proof_message`",
            "let d = b\"pigeon.mailbox-read.v1\";",
        ] {
            assert!(
                retired_proof_uses("crates/sdk/src/lib.rs", fine).is_empty(),
                "{fine}"
            );
        }
    }

    #[test]
    fn every_pigeon_literal_in_the_workspace_is_registered() {
        let registered: Vec<String> = registered_strings().into_iter().map(|(s, _)| s).collect();
        let unregistered: Vec<_> = workspace_literals()
            .into_iter()
            .filter(|(_, literal)| !registered.contains(literal))
            .collect();
        assert!(
            unregistered.is_empty(),
            "register these in signing_domains/registry.rs and the registry table (ADR 0001 §2.3.1): {unregistered:?}"
        );
    }

    #[test]
    fn every_registered_string_is_still_found_in_the_code() {
        let literals = workspace_literals();
        for (string, _) in registered_strings() {
            if DESIGNED_NOT_YET_IN_CODE.contains(&string.as_str()) {
                continue;
            }
            assert!(
                literals.iter().any(|(_, literal)| *literal == string),
                "`{string}` is registered but no longer in the code; the scan may be blind"
            );
        }
    }

    #[test]
    fn no_designed_string_is_in_the_code_yet() {
        let found: Vec<_> = workspace_literals()
            .into_iter()
            .filter(|(_, literal)| DESIGNED_NOT_YET_IN_CODE.contains(&literal.as_str()))
            .collect();
        assert!(
            found.is_empty(),
            "now in the code: take these off DESIGNED_NOT_YET_IN_CODE and fix the registry \"Defined in\" cell: {found:?}"
        );
    }

    #[test]
    fn every_signing_domain_is_defined_in_pigeon_proto() {
        let literals = workspace_literals();
        for domain in all_signing_domains() {
            let domain = String::from_utf8_lossy(domain);
            if DESIGNED_NOT_YET_IN_CODE.contains(&domain.as_ref()) {
                continue;
            }
            assert!(
                literals
                    .iter()
                    .any(|(path, literal)| path.starts_with("crates/proto/src/")
                        && *literal == domain),
                "`{domain}` is not written in crates/proto/src"
            );
        }
    }

    #[test]
    fn the_scan_reads_the_known_definitions() {
        let literals = workspace_literals();
        for (path, string) in [
            ("crates/proto/src/challenge.rs", "pigeon.mailbox-get.v1"),
            (
                "crates/proto/src/challenge.rs",
                "pigeon.mailbox-register.v1",
            ),
            ("crates/crypto-primitives/src/seed.rs", "pigeon.identity.v1"),
            ("crates/crypto/src/account.rs", "pigeon.account-id.v2"),
            (
                "crates/crypto/src/account.rs",
                "pigeon.identity-pq-key-hash.v1",
            ),
            (
                "crates/crypto/src/identity_records/linking_bundle/temporary_id.rs",
                "pigeon.account-id.v1",
            ),
        ] {
            assert!(
                literals.contains(&(path.to_owned(), string.to_owned())),
                "the scan did not find `{string}` in {path}"
            );
        }
    }

    // Planted-bug controls for the scanner.

    #[test]
    fn the_scanner_finds_byte_and_str_literals_several_per_line() {
        let source =
            r#"const A: &[u8] = b"pigeon.a.v1"; let b = ("pigeon.b.v1", "x", "pigeon.c.v1");"#;
        assert_eq!(
            pigeon_literals(source),
            ["pigeon.a.v1", "pigeon.b.v1", "pigeon.c.v1"]
        );
    }

    #[test]
    fn the_scanner_skips_comment_lines_but_not_code_after_indentation() {
        let source =
            "/// \"pigeon.doc.v1\"\n    // \"pigeon.comment.v1\"\n    let x = b\"pigeon.code.v1\";";
        assert_eq!(pigeon_literals(source), ["pigeon.code.v1"]);
    }

    #[test]
    fn the_scanner_ignores_paths_that_contain_pigeon() {
        let source = r#"include!(concat!(env!("OUT_DIR"), "/pigeon.mailbox.v1.rs"));"#;
        assert_eq!(pigeon_literals(source), Vec::<String>::new());
    }

    #[test]
    fn the_scanner_reports_an_unterminated_literal() {
        assert_eq!(
            pigeon_literals("let x = b\"pigeon.open.v1"),
            ["pigeon.open.v1"]
        );
    }

    #[test]
    fn the_walk_skips_output_dirs_only_at_a_crate_root() {
        let root = std::env::temp_dir().join(format!(
            "pigeon-signing-domains-walk-{}",
            std::process::id()
        ));
        let crate_dir = root.join("crate");
        let files = [
            ("crate/Cargo.toml", ""),
            (
                "crate/src/target/mod.rs",
                "const X: &[u8] = b\"pigeon.x.v1\";",
            ),
            (
                "crate/src/node_modules/lib.rs",
                "const Y: &[u8] = b\"pigeon.y.v1\";",
            ),
            ("crate/target/foo.rs", "const Z: &[u8] = b\"pigeon.z.v1\";"),
            ("crate/node_modules/dep.rs", ""),
            ("crate/.hidden/h.rs", ""),
        ];
        for (relative, contents) in files {
            let path = root.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
        }
        let found: Vec<String> = rust_files(&crate_dir)
            .iter()
            .map(|path| {
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let literals =
            pigeon_literals(&fs::read_to_string(crate_dir.join("src/target/mod.rs")).unwrap());
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            found,
            ["crate/src/node_modules/lib.rs", "crate/src/target/mod.rs"]
        );
        assert_eq!(literals, ["pigeon.x.v1"]);
    }
}
