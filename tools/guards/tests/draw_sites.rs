// SPDX-License-Identifier: AGPL-3.0-only
//! The draw-site rule (PS-242, ADR 0013 section 3.3): the OS generator is
//! named only in the approved draw sites, and `getrandom` nowhere. The
//! escapes a lexical scan could miss are in `tests/adversarial.rs`
//! (`draw-site-escapes`); the unit tests of the scan are in
//! `src/drawsite.rs`.

use pigeon_guards::lexer::tokens;
use pigeon_guards::pinned_sites::{GuardedLint, NodeKind};
use pigeon_guards::rules::{DRAW_SITES, OS_GENERATOR_NAMES};
use pigeon_guards::suppression_sites;
use pigeon_guards::{Options, Rule, check_workspace};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn manifest(fixture: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture)
        .join("Cargo.toml")
}

/// `crate: file:line` of every draw-site violation of `fixture`, sorted.
fn draw_site_violations(fixture: &str) -> Vec<String> {
    let report = check_workspace(&manifest(fixture), &Options::default())
        .unwrap_or_else(|error| panic!("guard could not run on {fixture}: {error}"));
    let mut found: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::DrawSite)
        .map(|violation| {
            let place: Vec<&str> = violation.detail.splitn(3, ':').take(2).collect();
            format!("{}: {}", violation.crate_name, place.join(":"))
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

#[test]
fn only_the_approved_files_may_name_the_generator_their_row_lists() {
    // Planted: `getrandom` through a manifest rename (crypto lib.rs:9), the
    // 0.10 generator in the crypto site (random.rs:13), the 0.9 generator in a
    // file that is not a site (other.rs:5 and 8), the sdk's `SysRng` outside
    // `messenger.rs` (lib.rs:7 and 10), `SysRng` and `OsRng` in `messenger.rs`,
    // which is no site since PS-501 removed the drawn mailbox id (5, 8, 11), the node's
    // `OsRng` (lib.rs:7) and renamed `getrandom` (lib.rs:12), the node's
    // `nonce_source.rs` (5 and 8), which named `SysRng` as the approved site of
    // row 12 until PS-774 and is no site now, and the same file name in
    // another crate (net: nonce_source.rs:5 and 8),
    // and the constructors that seed from the OS without naming a generator,
    // in crypto outside the site (other.rs:12 to 14) and inside it
    // (random.rs:17), and the value positions that `disallowed_types` does not see: a unit struct reached
    // through each `OsRng` and `SysRng` path of the generator census (other.rs:20 to 29, outside the site).
    // Inside the site the allowance is per function (ADR 0013 section 3.3): a `use` outside any body
    // (random.rs:6), the three `OsRng` census paths in a third function (21 to 23), a fourth function
    // (27) with a nested fn (29), and the second impl block (43).
    // Clean: crypto `random.rs` 9 (`random::fill`) and 37 (`random::{impl#0}::try_fill`), and the
    // `#[cfg(test)]` module and `tests/`.
    assert_eq!(
        draw_site_violations("bad-draw-sites"),
        [
            "pigeon-crypto: src/lib.rs:9",
            "pigeon-crypto: src/other.rs:12",
            "pigeon-crypto: src/other.rs:13",
            "pigeon-crypto: src/other.rs:14",
            "pigeon-crypto: src/other.rs:20",
            "pigeon-crypto: src/other.rs:21",
            "pigeon-crypto: src/other.rs:22",
            "pigeon-crypto: src/other.rs:23",
            "pigeon-crypto: src/other.rs:24",
            "pigeon-crypto: src/other.rs:25",
            "pigeon-crypto: src/other.rs:26",
            "pigeon-crypto: src/other.rs:27",
            "pigeon-crypto: src/other.rs:28",
            "pigeon-crypto: src/other.rs:29",
            "pigeon-crypto: src/other.rs:5",
            "pigeon-crypto: src/other.rs:8",
            "pigeon-crypto: src/random.rs:13",
            "pigeon-crypto: src/random.rs:17",
            "pigeon-crypto: src/random.rs:21",
            "pigeon-crypto: src/random.rs:22",
            "pigeon-crypto: src/random.rs:23",
            "pigeon-crypto: src/random.rs:27",
            "pigeon-crypto: src/random.rs:29",
            "pigeon-crypto: src/random.rs:43",
            "pigeon-crypto: src/random.rs:6",
            "pigeon-net: src/nonce_source.rs:5",
            "pigeon-net: src/nonce_source.rs:8",
            "pigeon-node: src/lib.rs:12",
            "pigeon-node: src/lib.rs:7",
            "pigeon-node: src/nonce_source.rs:5",
            "pigeon-node: src/nonce_source.rs:8",
            "pigeon-sdk: src/lib.rs:10",
            "pigeon-sdk: src/lib.rs:7",
            "pigeon-sdk: src/messenger.rs:11",
            "pigeon-sdk: src/messenger.rs:5",
            "pigeon-sdk: src/messenger.rs:8",
        ]
    );
}

#[test]
fn the_pass_fixture_has_approved_sites_that_are_clean() {
    assert_eq!(draw_site_violations("pass"), Vec::<String>::new());
}

#[test]
fn every_approved_draw_site_exists_and_names_what_the_table_says() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for site in DRAW_SITES {
        let crate_dir = root
            .join("crates")
            .join(site.crate_name.trim_start_matches("pigeon-"));
        let path = crate_dir.join(site.file);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error} (stale DRAW_SITES entry)", path.display()));
        assert!(!site.names.is_empty(), "{}: no names", site.file);
        for name in site.names {
            assert!(OS_GENERATOR_NAMES.contains(name), "{name}");
            // Tokens, not text: a name in a comment or a string does not keep
            // a stale row alive.
            let named = tokens(&text)
                .iter()
                .any(|token| token.ident() == Some(name));
            assert!(
                named,
                "{} does not name {name} in code: stale DRAW_SITES entry",
                path.display()
            );
        }
    }
}

#[test]
fn the_real_workspace_has_no_draw_site_violation_outside_the_table() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let report = check_workspace(&root, &Options::default()).expect("the guard runs");
    let found: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::DrawSite)
        .map(ToString::to_string)
        .collect();
    assert_eq!(found, Vec::<String>::new());
}

/// The generators a draw function may list: the two operating-system generators (ADR 0013 section 3.1).
const OS_GENERATOR_TYPES: &[&str] = &["rand_core::OsRng", "getrandom::SysRng"];

/// The `disallowed_types` suppression sites of a draw file that are not draw functions, as
/// `(package, file, owner path)`: the `Hkdf` expander of `random::extract_with_salt`, which names no
/// generator. An entry that is no pinned site of its file fails `every_non_draw_type_site_is_pinned`.
const NON_DRAW_TYPE_SITES: &[(&str, &str, &str)] = &[(
    "pigeon-crypto",
    "src/random.rs",
    "random::extract_with_salt",
)];

#[test]
fn the_draw_functions_and_the_function_level_type_expects_of_their_files_are_the_same_set() {
    let table = suppression_sites::table().expect("the suppression table parses");
    for site in DRAW_SITES {
        let row = table
            .row(site.crate_name, site.file, GuardedLint::Types)
            .unwrap_or_else(|| {
                panic!("{} {}: no disallowed_types row", site.crate_name, site.file)
            });
        let drawn: BTreeSet<&str> = site
            .functions
            .iter()
            .map(|function| function.owner)
            .collect();
        let pinned: BTreeSet<&str> = row
            .sites
            .iter()
            .filter(|pinned| matches!(pinned.kind, NodeKind::FnItem | NodeKind::ImplFn))
            .map(|pinned| pinned.owner.as_str())
            .collect();
        let missing: Vec<&&str> = drawn.difference(&pinned).collect();
        assert!(
            missing.is_empty(),
            "{}: draw functions without a pinned function-level expect: {missing:?}",
            site.file
        );
        for pinned_site in &row.sites {
            let listed = NON_DRAW_TYPE_SITES.contains(&(
                site.crate_name,
                site.file,
                pinned_site.owner.as_str(),
            ));
            assert!(
                drawn.contains(pinned_site.owner.as_str()) || listed,
                "{} {}: the type expect on `{}` is neither a draw function nor on NON_DRAW_TYPE_SITES",
                site.crate_name,
                site.file,
                pinned_site.owner
            );
        }
    }
}

#[test]
fn a_draw_function_lists_only_operating_system_generators_and_every_row_has_one() {
    for site in DRAW_SITES {
        assert!(
            !site.functions.is_empty(),
            "{}: no draw function",
            site.file
        );
        for function in site.functions {
            assert!(!function.generators.is_empty(), "{}", function.owner);
            for generator in function.generators {
                assert!(
                    OS_GENERATOR_TYPES.contains(generator),
                    "{} lists {generator}, which is not an operating-system generator",
                    function.owner
                );
            }
        }
    }
}

#[test]
fn every_non_draw_type_site_is_pinned() {
    let table = suppression_sites::table().expect("the suppression table parses");
    for (package, file, owner) in NON_DRAW_TYPE_SITES {
        let row = table
            .row(package, file, GuardedLint::Types)
            .unwrap_or_else(|| panic!("{package} {file}: no disallowed_types row"));
        assert!(
            row.sites.iter().any(|pinned| pinned.owner == *owner),
            "{package} {file}: NON_DRAW_TYPE_SITES lists `{owner}`, which is no pinned site of the file"
        );
    }
}
