// SPDX-License-Identifier: AGPL-3.0-only
//! The scan's question against the checked-in table.

use super::*;

/// The files with a row, as `(package, file)`. The row, site and gated counts of the table are
/// pinned only by the asserts of `the_checked_in_table_parses_and_has_the_migrated_rows`: a change
/// that adds or removes a row or a site in `tools/guards/keylint/suppression-sites.txt` updates those
/// asserts in the same change.
fn rows() -> Vec<(String, String)> {
    table()
        .expect("the checked-in table parses")
        .rows
        .iter()
        .map(|row| (row.package.clone(), row.file.clone()))
        .collect()
}

#[test]
fn the_checked_in_table_parses_and_has_the_migrated_rows() {
    let table = table().expect("the checked-in table parses");
    assert_eq!(table.rows.len(), 55);
    assert_eq!(
        table.rows.iter().map(|row| row.sites.len()).sum::<usize>(),
        85
    );
    assert_eq!(table.gated.len(), 0);
}

#[test]
fn a_file_allows_exactly_the_lints_it_has_a_row_for() {
    let table = table().expect("the checked-in table parses");
    for row in &table.rows {
        for lint in GuardedLint::ALL {
            let has_row = table.row(&row.package, &row.file, lint).is_some();
            for gated in [false, true] {
                assert_eq!(
                    suppression_allowed(&row.package, &row.file, lint.name(), gated),
                    has_row,
                    "{} {}",
                    row.key_text(),
                    lint.name()
                );
            }
        }
    }
}

#[test]
fn the_moved_primitive_paths_are_no_longer_rows_and_no_such_file_may_suppress_a_lint() {
    for path in [
        "src/kdf.rs",
        "src/kdf/mod.rs",
        "src/kdf/memory/wipe.rs",
        "src/kdf",
        "src/kdf/derivation.rs",
        "src/kdf/combine.rs",
        "src/kdf/vectors.rs",
        "src/factor.rs",
        "src/history/keys.rs",
        "src/history/vector_tests.rs",
        "src/local_protection/database_key.rs",
        "src/local_protection/record_tag.rs",
    ] {
        for lint in ["disallowed_types", "disallowed_methods"] {
            assert!(
                !suppression_allowed("pigeon-crypto", path, lint, false),
                "{path} {lint}"
            );
        }
    }
}

#[test]
fn a_row_belongs_to_its_package_and_names_a_file_never_a_directory_or_a_neighbour() {
    for (package, file) in rows() {
        assert!(crate::pinned_sites::is_file_path(&file), "{file}");
        let other_package = if package == "pigeon-sdk" {
            "pigeon-core"
        } else {
            "pigeon-sdk"
        };
        let in_other = rows().contains(&(other_package.to_owned(), file.clone()));
        if !in_other {
            assert!(
                !suppression_allowed(other_package, &file, "disallowed_methods", true)
                    && !suppression_allowed(other_package, &file, "disallowed_types", true),
                "{file} is not a row of {other_package}"
            );
        }
        let neighbour = format!("{file}.x/other.rs");
        assert!(
            !suppression_allowed(&package, &neighbour, "disallowed_methods", true)
                && !suppression_allowed(&package, &neighbour, "disallowed_types", true),
            "{neighbour}"
        );
    }
}

#[test]
fn no_file_of_the_crypto_or_key_adapter_crates_may_suppress_a_lint_behind_the_audit_cfg() {
    for lint in ["disallowed_types", "disallowed_methods"] {
        for (package, path) in [
            ("pigeon-crypto", "src/keys/mod.rs"),
            ("pigeon-keys", "src/lib.rs"),
            ("pigeon-keys", "src/curve.rs"),
        ] {
            for gated in [false, true] {
                assert!(
                    !suppression_allowed(package, path, lint, gated),
                    "{package} {path} {lint} gated={gated}"
                );
            }
        }
    }
}

#[test]
fn groups_and_unknown_names_are_never_allowed() {
    for (package, file) in rows() {
        for name in [
            "clippy::all",
            "all",
            "style",
            "warnings",
            "disallowed_names",
            "",
        ] {
            assert!(
                !suppression_allowed(&package, &file, name, true),
                "{file} {name}"
            );
        }
    }
}

#[test]
fn a_crate_with_no_row_may_not_suppress_anything() {
    for lint in ["disallowed_types", "disallowed_methods"] {
        for gated in [false, true] {
            assert!(!suppression_allowed(
                "pigeon-node",
                "src/lib.rs",
                lint,
                gated
            ));
            assert!(!suppression_allowed(
                "pigeon-crypto",
                "src/lib.rs",
                lint,
                gated
            ));
            assert!(!suppression_allowed(
                "pigeon-platform",
                "src/lib.rs",
                lint,
                gated
            ));
        }
    }
}
