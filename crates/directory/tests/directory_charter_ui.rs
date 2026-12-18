// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the directory charter (ADR 0004 section 3, ADR 0011
//! section 2.6.5): a fetched device list is made only with a
//! `&DirectoryCharter`, and only `pigeon-crypto` and `pigeon-directory` may
//! depend on `pigeon-directory-charter`. Even here, where the edge exists, a
//! charter has no literal, `Default`, `Clone` or `Copy`: a value exists only
//! through `DirectoryCharter::mint`.
//!
//! `tests/directory_charter_ui/fail/*.rs` each try one forbidden shape and must
//! **not compile**; the expected compiler output sits in the `.stderr` next to
//! each, and `DIRECTORY_CHARTER_CASES` pins the error codes it may carry.
//! `tests/directory_charter_ui/pass/*.rs` is the control: the seam crate mints a
//! charter and names the constructor of a fetched list with it, so no failure
//! is the harness.
//!
//! The `directory_charter_answers_*` cases hold the set of every answer of one
//! rotation (ADR 0025 section 9.7) in the crate that runs the rotation: no
//! struct expression and no way to drop an answer, with the twin
//! `pass/directory_charter_mints_every_answer.rs`.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo nextest run -p pigeon-directory --test directory_charter_ui`
//! and review the diff: every file must still complain about the shape named
//! by its file name.

use pigeon_test_support::trybuild::refused_error_lines;

#[test]
fn a_directory_charter_comes_only_from_its_mint() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/directory_charter_ui/pass/*.rs");
    ui.compile_fail("tests/directory_charter_ui/fail/*.rs");
}

/// Each case of `tests/directory_charter_ui/fail/` with the only error codes its
/// `.stderr` may carry.
const DIRECTORY_CHARTER_CASES: &[(&str, &[&str])] = &[
    ("directory_charter_answers_drop_no_answer", &["E0599"]),
    ("directory_charter_answers_have_no_literal", &["E0451"]),
    ("directory_charter_has_no_braced_literal", &["E0451"]),
    ("directory_charter_has_no_default", &["E0599"]),
    ("directory_charter_has_no_tuple_literal", &["E0603"]),
    ("directory_charter_is_not_clone", &["E0599"]),
    ("directory_charter_is_not_copy", &["E0382"]),
];

/// The directory of the compile-fail cases, relative to the crate root.
const FAIL_DIR: &str = "tests/directory_charter_ui/fail";

#[test]
fn every_directory_charter_case_fails_only_with_its_listed_error_codes() {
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
    let listed: Vec<String> = DIRECTORY_CHARTER_CASES
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    assert_eq!(
        on_disk, listed,
        "the cases on disk are not the listed cases"
    );
    let mut broken = Vec::new();
    for (name, allowed) in DIRECTORY_CHARTER_CASES {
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
        "directory charter cases off their rule:\n{}",
        broken.join("\n")
    );
}
