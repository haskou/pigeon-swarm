// SPDX-License-Identifier: AGPL-3.0-only
//! The device-key rule (PS-724, ADR 0013 row 9): `DeviceAuthKey::generate`
//! only where no profile is unlocked, every associated function of the type
//! reviewed, and no second name for the type. The unit tests of the scan are
//! in `src/devicekey/tests.rs`; the escapes a lexical scan could miss are in
//! `tests/adversarial.rs` (`device-key-escapes`).

use pigeon_guards::devicekey::{
    ASSOCIATED_FUNCTIONS, Callers, DEFINING_FILE, FIELD_CONSTRUCTORS, SourceFile, TYPE_NAME,
    UNHEDGED_CONSTRUCTOR, UNHEDGED_SITES, associated_functions,
};
use pigeon_guards::lexer::{Token, tokens};
use pigeon_guards::testcode::test_code;
use pigeon_guards::{Options, Rule, check_workspace};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn fixture_manifest(fixture: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture)
        .join("Cargo.toml")
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `crate: file:line` of every device-key violation in the workspace of
/// `manifest`, sorted.
fn device_key_violations(manifest: &Path) -> Vec<String> {
    let report = check_workspace(manifest, &Options::default())
        .unwrap_or_else(|error| panic!("guard could not run on {}: {error}", manifest.display()));
    let mut found: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::UnhedgedDeviceKey)
        .map(|violation| {
            let place: Vec<&str> = violation.detail.splitn(3, ':').take(2).collect();
            format!("{}: {}", violation.crate_name, place.join(":"))
        })
        .collect();
    found.sort();
    found
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn source_path(file: &SourceFile) -> PathBuf {
    workspace_root()
        .join("crates")
        .join(file.crate_name.trim_start_matches("pigeon-"))
        .join(file.file)
}

/// Whether `src` calls `DeviceAuthKey::generate` in non-test code, read as
/// tokens so a comment or a string does not keep a stale row alive.
fn calls_the_unhedged_constructor(src: &str) -> bool {
    let tokens = tokens(src);
    let test = test_code(&tokens);
    tokens.windows(4).enumerate().any(|(index, window)| {
        !test.contains(index)
            && window[0].ident() == Some(TYPE_NAME)
            && window[1].is_punct(':')
            && window[2].is_punct(':')
            && window[3].ident() == Some(UNHEDGED_CONSTRUCTOR)
    })
}

fn rust_files(directory: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}: {error}", directory.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("{}: {error}", directory.display()))
            .path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn only_the_sites_may_make_an_unhedged_device_key() {
    // Planted (see the file comments): the defining file's new field
    // constructor (24), free builder (27), free function named `generate`
    // (29), trait function named `zeroed` (33), child module (36), included
    // file (37) and macro call that declares a child module (38, PS-724 r2
    // finding 2); a key block opened in a site
    // that is not the key wrap (temporary.rs:7); `Self::generate` in the key
    // wrap, which is no site (8); four calls in a crypto file that is no site
    // (other.rs:5 to 8: a call, a full path, the function as a value, an
    // unreviewed associated function); the node's crate root (lib.rs:5); the
    // node's site file name in the sdk (intro/service.rs:3); a rename and a
    // macro fragment in the sdk (lib.rs:18 and 19). Clean: the three sites,
    // the key wrap's `Self::zeroed`, the benign control of sdk lib.rs (7 to
    // 17), the `#[cfg(test)]` modules and `tests/`.
    let mut expected = vec![
        "pigeon-crypto: src/device_auth.rs:24",
        "pigeon-crypto: src/device_auth.rs:27",
        "pigeon-crypto: src/device_auth.rs:29",
        "pigeon-crypto: src/device_auth.rs:33",
        "pigeon-crypto: src/device_auth.rs:36",
        "pigeon-crypto: src/device_auth.rs:37",
        "pigeon-crypto: src/device_auth.rs:38",
        "pigeon-crypto: src/identity_records/linking_bundle/temporary.rs:7",
        "pigeon-crypto: src/local_protection/device_key_wrap.rs:8",
        "pigeon-crypto: src/other.rs:5",
        "pigeon-crypto: src/other.rs:6",
        "pigeon-crypto: src/other.rs:7",
        "pigeon-crypto: src/other.rs:8",
        "pigeon-node: src/lib.rs:5",
        "pigeon-sdk: src/intro/service.rs:3",
        "pigeon-sdk: src/lib.rs:18",
        "pigeon-sdk: src/lib.rs:19",
    ];
    expected.sort_unstable();
    assert_eq!(
        device_key_violations(&fixture_manifest("bad-unhedged-device-key")),
        expected
    );
}

#[test]
fn the_pass_fixture_has_no_device_key_violation() {
    assert_eq!(
        device_key_violations(&fixture_manifest("pass")),
        Vec::<String>::new()
    );
}

#[test]
fn the_real_workspace_has_no_device_key_violation() {
    assert_eq!(
        device_key_violations(&workspace_root().join("Cargo.toml")),
        Vec::<String>::new()
    );
}

#[test]
fn every_unhedged_site_exists_and_calls_the_unhedged_constructor() {
    assert_ne!(UNHEDGED_SITES.len(), 0, "no unhedged site listed");
    for site in UNHEDGED_SITES {
        let path = source_path(site);
        assert!(
            calls_the_unhedged_constructor(&read(&path)),
            "{} does not call {TYPE_NAME}::{UNHEDGED_CONSTRUCTOR} in non-test code: stale UNHEDGED_SITES entry",
            path.display()
        );
        assert!(!site.reason.is_empty(), "{}: no reason", site.file);
    }
}

#[test]
fn the_table_lists_exactly_the_associated_functions_of_the_type() {
    let mut files = Vec::new();
    rust_files(&workspace_root().join("crates/crypto/src"), &mut files);
    let defined: BTreeSet<String> = files
        .iter()
        .flat_map(|path| associated_functions(&read(path)))
        .collect();
    let listed: BTreeSet<String> = ASSOCIATED_FUNCTIONS
        .iter()
        .map(|row| row.name.to_owned())
        .collect();
    assert_eq!(
        listed.len(),
        ASSOCIATED_FUNCTIONS.len(),
        "a name is listed twice"
    );
    assert_eq!(
        defined, listed,
        "ASSOCIATED_FUNCTIONS (tools/guards/src/devicekey/table.rs) must list every function of every `impl {TYPE_NAME}` in pigeon-crypto, after review"
    );
}

#[test]
fn every_file_a_row_names_exists() {
    for row in ASSOCIATED_FUNCTIONS {
        if let Callers::Only(files) = row.callers {
            assert!(!files.is_empty(), "{}: an empty list", row.name);
            for file in files {
                let path = source_path(file);
                assert!(
                    path.is_file(),
                    "{}: {} is missing",
                    row.name,
                    path.display()
                );
                assert!(!file.reason.is_empty(), "{}: no reason", file.file);
            }
        }
    }
}

#[test]
fn the_defining_file_defines_the_type_and_its_field_constructors() {
    let src = read(&source_path(&DEFINING_FILE));
    let tokens: Vec<Token> = tokens(&src);
    let defines = tokens
        .windows(2)
        .any(|pair| pair[0].is_keyword("struct") && pair[1].ident() == Some(TYPE_NAME));
    assert!(
        defines,
        "{} does not define {TYPE_NAME}",
        DEFINING_FILE.file
    );
    let functions = associated_functions(&src);
    for constructor in FIELD_CONSTRUCTORS {
        assert!(
            functions.iter().any(|name| name == constructor),
            "{constructor} is not a function of {TYPE_NAME} in {}: stale FIELD_CONSTRUCTORS entry",
            DEFINING_FILE.file
        );
    }
}
