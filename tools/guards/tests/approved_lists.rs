// SPDX-License-Identifier: AGPL-3.0-only
//! The approved lists of PS-376 against the real workspace, in both
//! directions: nothing is refused that the lists do not name (the same run
//! `just guards` ends with), and every entry is still used, so a list cannot
//! outlive what it approves.
//!
//! The run asks cargo for the kinds of the locked packages
//! (`cargo metadata --offline --locked`), as the real `just guards` run does:
//! the cargo cache of the dev image holds them.

use pigeon_guards::clippycfg::{self, REVIEWED_ATOM_STRINGS};
use pigeon_guards::{Options, Report, Rule, buildcode, check_workspace, macrorng};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// One run over the real workspace, shared by the tests of this file.
fn real_run() -> &'static Report {
    static REPORT: OnceLock<Report> = OnceLock::new();
    REPORT.get_or_init(|| {
        check_workspace(
            &repository_root().join("Cargo.toml"),
            &Options {
                require_all_members: true,
                ..Options::default()
            },
        )
        .unwrap_or_else(|error| panic!("guard could not run on the real workspace: {error}"))
    })
}

#[test]
fn the_real_workspace_has_no_unlisted_macro_package_or_build_script() {
    let refused: Vec<String> = real_run()
        .violations
        .iter()
        .filter(|violation| matches!(violation.rule, Rule::MacroRng | Rule::GeneratedCode))
        .map(ToString::to_string)
        .collect();
    assert_eq!(refused, Vec::<String>::new());
}

#[test]
fn the_real_run_looked_at_candidate_packages() {
    // A pass over zero candidates would prove nothing: the real lock has
    // packages that reach `rand_core` (rand, getrandom, the libsignal crates).
    assert!(
        real_run().macro_candidates_checked > 10,
        "only {} candidates",
        real_run().macro_candidates_checked
    );
}

#[test]
fn every_approved_macro_package_is_still_used_by_the_real_workspace() {
    for entry in macrorng::APPROVED_MACRO_PACKAGES {
        let key = macrorng::approval_key(entry);
        assert!(
            real_run().approvals_used.contains(&key),
            "stale APPROVED_MACRO_PACKAGES entry `{key}`: the lock has no such procedural macro \
             with rand_core below it (remove the entry, or fix its version)"
        );
    }
}

#[test]
fn every_approved_build_script_and_generated_file_is_still_used_by_the_real_workspace() {
    for row in buildcode::APPROVED_BUILD_SCRIPTS {
        let key = buildcode::script_key(row);
        assert!(
            real_run().approvals_used.contains(&key),
            "stale APPROVED_BUILD_SCRIPTS row `{key}`: the member has no such build script"
        );
        for file in row.generated_files {
            let key = buildcode::file_key(row.member, file);
            assert!(
                real_run().approvals_used.contains(&key),
                "stale APPROVED_BUILD_SCRIPTS file `{key}`: no non-test code includes it from OUT_DIR"
            );
        }
    }
}

#[test]
fn nothing_the_real_run_used_is_missing_from_the_lists() {
    // The other way round: every approval the run recorded is a list entry.
    let listed: Vec<String> = macrorng::APPROVED_MACRO_PACKAGES
        .iter()
        .map(macrorng::approval_key)
        .chain(buildcode::APPROVED_BUILD_SCRIPTS.iter().flat_map(|row| {
            std::iter::once(buildcode::script_key(row)).chain(
                row.generated_files
                    .iter()
                    .map(|file| buildcode::file_key(row.member, file)),
            )
        }))
        .chain(REVIEWED_ATOM_STRINGS.iter().map(clippycfg::row_key))
        .collect();
    for used in &real_run().approvals_used {
        assert!(listed.contains(used), "`{used}` was used but is not listed");
    }
}

#[test]
fn every_reviewed_atom_string_row_is_still_used_by_the_real_workspace() {
    for row in REVIEWED_ATOM_STRINGS {
        let key = clippycfg::row_key(row);
        assert!(
            real_run().approvals_used.contains(&key),
            "stale REVIEWED_ATOM_STRINGS row `{key}`: the run scanned no such file"
        );
    }
}
