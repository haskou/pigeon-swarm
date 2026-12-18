// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the store charter (ADR 0004 section 3, ADR 0011
//! section 2.6.7): the stored revoked set and the stored reload state of a
//! contact are made from rows only with a `&StoreCharter`, and only
//! `pigeon-crypto` and `pigeon-store` may depend on `pigeon-store-charter`.
//! Even here, where the edge exists, a charter has no literal, `Default`,
//! `Clone` or `Copy`: a value exists only through `StoreCharter::mint`.
//!
//! `tests/store_charter_ui/fail/*.rs` each try one forbidden shape and must
//! **not compile**; the expected compiler output sits in the `.stderr` next to
//! each, and `STORE_CHARTER_CASES` pins the error codes it may carry.
//! `tests/store_charter_ui/pass/*.rs` is the control: the store mints a charter
//! and names both raw constructors with it, so no failure is the harness.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo nextest run -p pigeon-store --test store_charter_ui`
//! and review the diff: every file must still complain about the shape named
//! by its file name.

use pigeon_test_support::trybuild::refused_error_lines;

#[test]
fn a_store_charter_comes_only_from_its_mint() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/store_charter_ui/pass/*.rs");
    ui.compile_fail("tests/store_charter_ui/fail/*.rs");
}

/// Each case of `tests/store_charter_ui/fail/` with the only error codes its
/// `.stderr` may carry.
const STORE_CHARTER_CASES: &[(&str, &[&str])] = &[
    ("store_charter_has_no_braced_literal", &["E0451"]),
    ("store_charter_has_no_default", &["E0277"]),
    ("store_charter_has_no_tuple_literal", &["E0423", "E0603"]),
    ("store_charter_is_not_clone", &["E0277"]),
    ("store_charter_is_not_copy", &["E0382"]),
];

/// The directory of the compile-fail cases, relative to the crate root.
const FAIL_DIR: &str = "tests/store_charter_ui/fail";

#[test]
fn every_store_charter_case_fails_only_with_its_listed_error_codes() {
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
        .collect();
    on_disk.sort();
    let listed: Vec<String> = STORE_CHARTER_CASES
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    assert_eq!(
        on_disk, listed,
        "the cases on disk are not the listed cases"
    );
    let mut broken = Vec::new();
    for (name, allowed) in STORE_CHARTER_CASES {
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
        "store charter cases off their rule:\n{}",
        broken.join("\n")
    );
}
