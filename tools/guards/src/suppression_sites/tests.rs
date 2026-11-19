// SPDX-License-Identifier: AGPL-3.0-only
//! The scan's question against the checked-in table.

use super::*;

/// The files with a row, as `(package, file)`: PS-833 migrates 16 rows (17 sites), PS-863 adds
/// the banned AEAD, cipher, MAC, KDF and raw-output sites of `pigeon-crypto`: 31 rows, 38 sites;
/// PS-491 adds the two promotion sites of `confirm_send_ready` (core and sdk): 33 rows, 40 sites;
/// PS-881 adds the three reads of `from_stored_bytes` (the store table and the two core test
/// stores): 36 rows, 43 sites; PS-952 adds the two test sites of `plant_row_for_a_test` (sdk and
/// store): 38 rows, 45 sites; PS-816 removes 9 and adds 2: 31 rows, 38 sites; PS-868 adds the
/// file-mutator helpers of the cli and sdk test files (one per form, `test_files`) and the sdk
/// support helpers: 34 rows, 60 sites; PS-839 adds the two reviewed zbus sites of the Secret
/// Service adapter in one row: 35 rows, 62 sites; PS-765 adds the three starts of the suspend-counting clock
/// (`with_platform_clock`, `Environment::system` and `Environment::without_raise`, two rows): 37 rows, 65 sites;
/// PS-960 adds the four sites of the `first_records` and `with_trusted_revocations` bans (the product
/// call of each, the `test_signing` and `tests/support` calls of `first_records`; two new rows): 39 rows,
/// 69 sites; PS-397 adds the one start of the record verification gate in `DirectoryStores::open_for`
/// (one new row): 40 rows, 70 sites; the key-protection slice (PS-959 on) adds the set-up, unlock, plan and
/// clean-up sites of the sdk and their test sites, and PS-978 re-pins the table from a keylint run:
/// 49 rows, 91 sites; PS-023 adds the two re-wrap sites of the password change (`change.rs`, one new
/// row): 50 rows, 93 sites; the counting sender of answers in `pigeon-node` (`drop_summary.rs`) and the test peer
/// of the half-open test (`half_open.rs`) add one site each, in two new rows: 52 rows, 95 sites;
/// the test-cost slice deletes three sdk test helpers (`create_dir_all`, `remove_dir_all` and
/// `open_lock_file` of `src/test_files.rs`): 52 rows, 92 sites; the second unsigned rebuild of a
/// contact list in `contacts::revoked::with_stored_set` (the reload guard of ADR 0011 section 2.6,
/// merge list, point 5) adds one site in its row: 52 rows, 93 sites; the two reviewed calls of the
/// challenge nonce draw (`pigeon-node` `nonce_source.rs`, `pigeon-crypto` `random.rs` test helper, PS-774)
/// add one site each in two new rows: the test counts go from 51 rows and 91 sites to 53 and 93.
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
        95
    );
    assert_eq!(table.gated.len(), 2);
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
fn the_old_kdf_paths_are_no_longer_rows_and_only_the_vector_tests_read_raw_output() {
    for path in [
        "src/kdf.rs",
        "src/kdf/mod.rs",
        "src/kdf/memory/wipe.rs",
        "src/kdf",
    ] {
        assert!(
            !suppression_allowed("pigeon-crypto", path, "disallowed_types", false),
            "{path}"
        );
    }
    for path in ["src/kdf/derivation.rs", "src/kdf/vectors.rs"] {
        assert!(
            suppression_allowed("pigeon-crypto", path, "disallowed_types", false),
            "{path}"
        );
    }
    assert!(!suppression_allowed(
        "pigeon-crypto",
        "src/kdf/derivation.rs",
        "disallowed_methods",
        false
    ));
    assert!(suppression_allowed(
        "pigeon-crypto",
        "src/kdf/vectors.rs",
        "disallowed_methods",
        false
    ));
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
fn the_key_adapter_module_file_may_suppress_both_lints_only_gated_by_the_audit_cfg() {
    for lint in ["disallowed_types", "disallowed_methods"] {
        assert!(suppression_allowed(
            "pigeon-crypto",
            "src/keys/mod.rs",
            lint,
            true
        ));
        assert!(
            !suppression_allowed("pigeon-crypto", "src/keys/mod.rs", lint, false),
            "an ungated allow in mod.rs would blind the audit pass"
        );
        for path in [
            "src/keys/curve.rs",
            "src/keys/a/b.rs",
            "src/keys/mod.rs/x.rs",
        ] {
            for gated in [false, true] {
                assert!(
                    !suppression_allowed("pigeon-crypto", path, lint, gated),
                    "{path}"
                );
            }
        }
        assert!(!suppression_allowed(
            "pigeon-core",
            "src/keys/mod.rs",
            lint,
            true
        ));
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
