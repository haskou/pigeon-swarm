// SPDX-License-Identifier: AGPL-3.0-only
//! A malformed or stale allow-list of the transitive-crypto rule (PS-237,
//! `tools/guards/crypto-exceptions.txt`) stops the guard with an error: the
//! run cannot be trusted, so it is never a pass. Each directory of
//! `fixtures/bad-crypto-exceptions/` is a workspace with one broken list,
//! and must be listed in [`CASES`] (checked in both directions) with what
//! the error must say.

mod common;

use pigeon_guards::{Error, Options, check_workspace};
use std::path::{Path, PathBuf};
use std::process::Command;

/// `(fixture, text the error must contain)`.
const CASES: &[(&str, &str)] = &[
    ("unknown-member", "`pigeon-ghost` is not a workspace member"),
    (
        "crypto-member",
        "pigeon-crypto may have any toolkit and needs no exception",
    ),
    (
        "feature-not-declared",
        "pigeon-store has no normal dependency on `rusqlite` with the feature `bundled-sqlcipher`",
    ),
    (
        "dependency-not-declared",
        "pigeon-store has no normal dependency on `sqlx` with the feature",
    ),
    ("unknown-key", "unknown key `reason`"),
    ("missing-key", "missing key(s): feature"),
    (
        "not-a-toolkit",
        "`rustls` is not a native cryptographic toolkit",
    ),
    (
        "package-not-in-lock",
        "`openssl-probe` is not a package of Cargo.lock",
    ),
    (
        "duplicate-entry",
        "the same exception is listed twice (first on line",
    ),
    ("not-a-directive", "expected `allow member=…"),
    (
        "dev-dependency-only",
        "pigeon-store has no normal dependency on `rusqlite` with the feature `bundled-sqlcipher-vendored-openssl` (a dev or build dependency does not count)",
    ),
    ("git-gateway", "names no crates.io package `rusqlite`"),
    (
        "unreached-package",
        "`openssl-src` is not reached below `rusqlite` from pigeon-store",
    ),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/bad-crypto-exceptions")
}

fn manifest(case: &str) -> PathBuf {
    root().join(case).join("Cargo.toml")
}

#[test]
fn every_case_directory_is_listed_and_every_entry_exists() {
    let on_disk = common::directory_names(&root());
    let listed = common::unique_names("CASES", CASES.iter().map(|(case, _)| *case));
    if let Err(problem) = common::compare_in_both_directions("CASES", &on_disk, &listed) {
        panic!("{problem}");
    }
}

#[test]
fn every_broken_allow_list_is_an_error_naming_the_problem() {
    for (case, needle) in CASES {
        match check_workspace(&manifest(case), &Options::default()) {
            Err(Error::CryptoExceptions { path, line, reason }) => {
                assert!(
                    reason.contains(needle),
                    "{case}: `{needle}` not in `{reason}`"
                );
                assert!(line >= 1, "{case}: line {line}");
                assert!(
                    path.ends_with("tools/guards/crypto-exceptions.txt"),
                    "{case}: {path:?}"
                );
            }
            other => panic!("{case}: expected a crypto exception error, got {other:?}"),
        }
    }
}

#[test]
fn the_binary_exits_with_two_on_every_broken_allow_list() {
    let binary = env!("CARGO_BIN_EXE_pigeon-guards");
    for (case, _) in CASES {
        let output = Command::new(binary)
            .arg("--manifest-path")
            .arg(manifest(case))
            .arg("--no-file-size")
            .output()
            .expect("run pigeon-guards");
        assert_eq!(
            output.status.code(),
            Some(2),
            "{case}:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
