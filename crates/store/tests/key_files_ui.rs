// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the key files (spec section 3.15.7; ADR 0008 section 2.10): every write or
//! removal of a key file takes the profile lock, a target is minted from the lock one at a time
//! and named by a `SiblingFile`, the kind change takes the token of its checked re-wrap, a
//! reported file is only shown, the staging promotion and the recorded attempt are held by one
//! borrow of the lock, the confirmation of a remove-anyway is made only where the user
//! confirmed and spent by one call, and the profile database is built over no backend from
//! outside the store (ADR 0028 section 2.1, the set of backends is closed).
//!
//! `tests/key_files_ui/fail/*.rs` each try one forbidden shape and must **not compile**; the
//! family is named by the file name (`key_files_*`, `key_file_target_*`, `profile_lock_*`,
//! `reported_key_file_*`, `staging_promotion_*`, `key_protection_*_while_an_attempt_lives`,
//! `remove_anyway_confirmation_*`, `database_with_backend_*`). The expected compiler output sits
//! in the `.stderr` next to each file, so a file that stops compiling for another reason (a typo,
//! a missing import) is also caught.
//! `FAIL_CASES` pins the error codes each `.stderr` may carry, as a closed list in both directions,
//! so an overwrite of the expected output cannot move a case to another error: the eleven
//! `key_protection_*_takes_the_charter` cases carry E0061 only (the key protection charter of ADR 0004
//! section 13.3), and the borrow cases carry the borrow codes (E0499, E0505).
//! `tests/key_files_ui/pass/*.rs` is the negative control: the same imports and the permitted
//! call shapes compile, so the failures cannot be the harness.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo nextest run -p pigeon-store --test key_files_ui` and review
//! the diff: every file must still complain about the shape named by its file name.

use pigeon_test_support::trybuild::refused_error_lines;

#[test]
fn a_key_file_is_changed_only_under_the_profile_lock() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/key_files_ui/pass/*.rs");
    ui.compile_fail("tests/key_files_ui/fail/*.rs");
}

/// The error codes each case of `tests/key_files_ui/fail` may carry, one row per case.
const FAIL_CASES: &[(&str, &[&str])] = &[
    ("database_with_backend_is_private", &["E0603", "E0624"]),
    ("key_file_target_cannot_be_cloned", &["E0599"]),
    ("key_file_target_is_not_an_as_ref_path", &["E0277"]),
    ("key_file_target_made_by_hand", &["E0451"]),
    ("key_file_target_outlives_its_lock", &["E0505"]),
    ("key_file_target_path_is_private", &["E0624"]),
    ("key_file_target_sibling_takes_no_str", &["E0308"]),
    ("key_file_target_two_at_once", &["E0499"]),
    ("key_files_change_kind_to_t1_attempt_used_twice", &["E0382"]),
    ("key_files_change_kind_to_t1_without_an_attempt", &["E0308"]),
    ("key_files_change_kind_without_a_lock", &["E0061", "E0277"]),
    (
        "key_files_change_kind_without_a_t1_source",
        &["E0061", "E0277"],
    ),
    (
        "key_files_clear_incomplete_creation_without_a_lock",
        &["E0061"],
    ),
    (
        "key_files_create_staging_database_without_a_lock",
        &["E0061"],
    ),
    ("key_files_create_without_a_lock", &["E0061"]),
    (
        "key_files_file_system_without_the_superseded_record",
        &["E0046"],
    ),
    ("key_files_key_file_path_is_private", &["E0624"]),
    ("key_files_locator_path_is_private", &["E0624"]),
    ("key_files_lock_dropped_while_borrowed", &["E0505"]),
    ("key_files_platform_files_remove_takes_no_path", &["E0308"]),
    ("key_files_platform_files_write_takes_no_path", &["E0308"]),
    ("key_files_platform_remove_takes_no_path", &["E0308"]),
    ("key_files_promote_staging_without_a_lock", &["E0061"]),
    ("key_files_remove_as_a_value_without_a_lock", &["E0061"]),
    ("key_files_remove_profile_without_a_lock", &["E0061"]),
    ("key_files_remove_profile_without_a_t1_source", &["E0061"]),
    ("key_files_remove_staging_without_a_lock", &["E0061"]),
    ("key_files_remove_without_a_lock", &["E0061"]),
    ("key_files_superseded_name_has_no_default", &["E0599"]),
    (
        "key_files_superseded_name_has_no_public_constructor",
        &["E0624"],
    ),
    (
        "key_files_superseded_name_has_no_struct_literal",
        &["E0451"],
    ),
    ("key_files_superseded_name_is_not_clone", &["E0599"]),
    ("key_files_two_uses_of_one_lock_at_once", &["E0499"]),
    ("key_protection_change_kind_takes_the_charter", &["E0061"]),
    (
        "key_protection_change_kind_to_t1_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_clean_up_attempts_takes_the_charter",
        &["E0061"],
    ),
    ("key_protection_clean_up_while_an_attempt_lives", &["E0499"]),
    (
        "key_protection_confirmed_by_the_user_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_create_staging_database_for_attempt_takes_the_charter",
        &["E0061"],
    ),
    ("key_protection_create_t1_takes_the_charter", &["E0061"]),
    ("key_protection_create_takes_the_charter", &["E0061"]),
    (
        "key_protection_lock_dropped_while_an_attempt_lives",
        &["E0505"],
    ),
    (
        "key_protection_record_attempt_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_remove_anyway_preview_takes_the_charter",
        &["E0061"],
    ),
    ("key_protection_remove_anyway_takes_the_charter", &["E0061"]),
    (
        "key_protection_replace_root_key_takes_the_charter",
        &["E0061"],
    ),
    (
        "key_protection_second_lock_use_while_an_attempt_lives",
        &["E0499"],
    ),
    ("profile_lock_canonical_database_is_private", &["E0624"]),
    ("remove_anyway_confirmation_has_no_default", &["E0599"]),
    (
        "remove_anyway_confirmation_is_not_clone_or_copy",
        &["E0308", "E0382"],
    ),
    (
        "remove_anyway_confirmation_is_not_debug_or_display",
        &["E0277"],
    ),
    ("remove_anyway_confirmation_made_by_hand", &["E0451"]),
    ("reported_key_file_field_is_private", &["E0616"]),
    ("reported_key_file_has_no_path_accessor", &["E0599"]),
    ("reported_key_file_is_not_an_as_ref_path", &["E0277"]),
    ("reported_key_file_rebuilt_into_platform_create", &["E0308"]),
    (
        "reported_key_file_rebuilt_into_platform_files_create",
        &["E0308"],
    ),
    (
        "reported_key_file_rebuilt_into_platform_files_remove",
        &["E0308"],
    ),
    (
        "reported_key_file_rebuilt_into_platform_files_write",
        &["E0308"],
    ),
    ("reported_key_file_rebuilt_into_platform_remove", &["E0308"]),
    ("reported_key_file_rebuilt_into_platform_write", &["E0308"]),
    ("staging_promotion_cannot_be_cloned", &["E0599"]),
    ("staging_promotion_made_by_hand", &["E0451"]),
    ("staging_promotion_outlives_its_lock", &["E0505"]),
    ("staging_promotion_paths_are_private", &["E0624"]),
    ("staging_promotion_takes_no_key_file_target", &["E0308"]),
    ("staging_promotion_two_at_once", &["E0499"]),
];

/// The one case with no error code: a lint denied in the file itself, with the error line it shows.
const NO_CODE_CASE: (&str, &str) = (
    "key_files_profile_removed_is_must_use",
    "error: unused `ProfileRemoved` that must be used",
);

/// The directory of the compile-fail cases, relative to the crate root.
const FAIL_DIR: &str = "tests/key_files_ui/fail";

#[test]
fn every_fail_case_fails_only_with_its_pinned_codes() {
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
    let mut listed: Vec<&str> = FAIL_CASES.iter().map(|(name, _)| *name).collect();
    listed.push(NO_CODE_CASE.0);
    listed.sort_unstable();
    assert_eq!(
        on_disk, listed,
        "the cases on disk are not the listed cases"
    );
    let mut broken = Vec::new();
    for (name, allowed) in FAIL_CASES
        .iter()
        .copied()
        .chain([(NO_CODE_CASE.0, &[][..])])
    {
        let Ok(stderr) = std::fs::read_to_string(root.join(format!("{name}.stderr"))) else {
            broken.push(format!("{name}: no .stderr"));
            continue;
        };
        if !root.join(format!("{name}.stderr.license")).is_file() {
            broken.push(format!("{name}: no .stderr.license"));
        }
        let refused = refused_error_lines(&stderr, allowed);
        let wanted: &[String] = if name == NO_CODE_CASE.0 {
            &[NO_CODE_CASE.1.to_owned()]
        } else {
            &[]
        };
        if refused != wanted {
            broken.push(format!("{name}: {refused:?}"));
        }
        for code in allowed {
            if !stderr.contains(&format!("error[{code}]")) {
                broken.push(format!("{name}: pinned {code} is not in the output"));
            }
        }
    }
    assert!(
        broken.is_empty(),
        "compile-fail cases off their pinned codes:\n{}",
        broken.join("\n")
    );
}
