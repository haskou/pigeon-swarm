// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the root key handle, seen from a dependent. Each file of
//! `tests/ui/fail/*.rs` tries one forbidden shape and must **not compile**; the
//! expected compiler output sits in the `.stderr` next to it, so a file that fails
//! for another reason is also caught. `tests/ui/pass/*.rs` are the controls: the
//! permitted shapes compile, so no failure is the harness.
//!
//! The handle has no `Clone`, `Debug`, `Display` or `Serialize`, its field is
//! private, nothing outside the crate makes one, and the crate does not export
//! the key type (ADR 0028 section 2.5.5).
//!
//! The key protection charter of ADR 0004 section 13.3 has no literal, `Default`, `From`,
//! `Clone` or `Copy`, and no static charter exists: a value comes only from
//! `KeyProtectionCharter::mint`, which this crate alone turns on in a product build (the
//! `key_protection_charter_*` cases, whose error codes `KEY_PROTECTION_CHARTER_CASES` pins).
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-key-protection --test handle_ui`
//! and review the diff: every file must still complain about the shape named by its
//! file name.

use pigeon_test_support::trybuild::refused_error_lines;

#[test]
fn the_handle_of_the_root_key_lends_nothing_and_is_made_only_by_the_crate() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}

/// Each case of the key protection charter with the only error codes its `.stderr` may carry.
const KEY_PROTECTION_CHARTER_CASES: &[(&str, &[&str])] = &[
    ("key_protection_charter_has_no_braced_literal", &["E0451"]),
    ("key_protection_charter_has_no_default", &["E0277"]),
    ("key_protection_charter_has_no_from", &["E0277"]),
    ("key_protection_charter_has_no_tuple_literal", &["E0423"]),
    ("key_protection_charter_is_not_clone", &["E0599"]),
    ("key_protection_charter_is_not_copy", &["E0382"]),
    ("key_protection_charter_is_not_made_in_a_static", &["E0015"]),
];

/// The file name prefix of the family: a case on disk with it is in
/// [`KEY_PROTECTION_CHARTER_CASES`].
const KEY_PROTECTION_CHARTER_PREFIX: &str = "key_protection_charter_";

/// The directory of the compile-fail cases, relative to the crate root.
const FAIL_DIR: &str = "tests/ui/fail";

#[test]
fn every_key_protection_charter_case_fails_only_with_its_listed_error_codes() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FAIL_DIR);
    let mut on_disk: Vec<String> = std::fs::read_dir(&root)
        .unwrap_or_else(|error| panic!("{}: {error}", root.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}: {error}", root.display()))
                .file_name()
        })
        .filter_map(|name| name.to_str().map(str::to_owned))
        .filter_map(|name| name.strip_suffix(".rs").map(str::to_owned))
        .filter(|name| name.starts_with(KEY_PROTECTION_CHARTER_PREFIX))
        .collect();
    on_disk.sort();
    let listed: Vec<&str> = KEY_PROTECTION_CHARTER_CASES
        .iter()
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(
        on_disk, listed,
        "the cases on disk are not the listed cases"
    );
    let mut broken = Vec::new();
    for (name, allowed) in KEY_PROTECTION_CHARTER_CASES {
        let Ok(stderr) = std::fs::read_to_string(root.join(format!("{name}.stderr"))) else {
            broken.push(format!("{name}: no .stderr"));
            continue;
        };
        if !root.join(format!("{name}.stderr.license")).is_file() {
            broken.push(format!("{name}: no .stderr.license"));
        }
        for line in refused_error_lines(&stderr, allowed) {
            broken.push(format!("{name}: {line}"));
        }
    }
    assert!(
        broken.is_empty(),
        "key protection charter cases off their rule:\n{}",
        broken.join("\n")
    );
}
