// SPDX-License-Identifier: AGPL-3.0-only
//! The generator-trait rule (PS-243, ADR 0013 sections 3.1 and 3.6): no
//! hand-written `RngCore`, `CryptoRng`, `SeedableRng`, … implementation in
//! non-test code, outside the files of `RNG_IMPL_SITES`. The escapes a
//! lexical scan could miss are in `tests/adversarial.rs`
//! (`rng-impl-escapes`); the unit tests of the scan are in
//! `src/rngimpl/tests.rs`.

use pigeon_guards::rngimpl::{RNG_IMPL_SITES, RNG_TRAIT_NAMES, findings};
use pigeon_guards::{Options, Rule, check_workspace};
use std::path::{Path, PathBuf};

fn manifest(fixture: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture)
        .join("Cargo.toml")
}

/// The rule-`rng-impl` violations of `fixture` as `crate: file:line: text`.
fn rng_impl_violations(fixture: &str) -> Vec<(String, String)> {
    let report = check_workspace(&manifest(fixture), &Options::default())
        .unwrap_or_else(|error| panic!("guard could not run on {fixture}: {error}"));
    let mut found: Vec<(String, String)> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::RngImpl)
        .map(|violation| {
            let (place, text) = violation
                .detail
                .split_once(": ")
                .unwrap_or_else(|| panic!("no place in {violation}"));
            (
                format!("{}: {place}", violation.crate_name),
                text.to_owned(),
            )
        })
        .collect();
    found.sort();
    found
}

fn places(fixture: &str) -> Vec<String> {
    rng_impl_violations(fixture)
        .into_iter()
        .map(|(place, _)| place)
        .collect()
}

#[test]
fn every_trait_and_spelling_is_refused_and_the_approved_sites_stay_clean() {
    // Planted in `net` (no approved site): each trait plainly spelled
    // (`traits.rs`, 7 to 17, derived from `RNG_TRAIT_NAMES` below); the
    // spellings: generic (spellings.rs:7), leading `::` with a where clause
    // (8), `unsafe impl` (9), nested modules (13), a function body (19), a
    // `macro_rules!` body (24), a re-export through a local module (31), a
    // rename (33); a site's file name in the wrong crate (random.rs:5 and 6);
    // an example (demo.rs:6) and a benchmark (throughput.rs:6), which are
    // product code here.
    // Planted in `crypto`: a trait the site's row does not list (random.rs:8,
    // identity_pq.rs:8, the example :8) and a file that is no site (other.rs).
    // Clean: `crypto` random.rs 6 and 7, identity_pq.rs 6 and 7, the example
    // 6 and 7; in `net` the `#[cfg(test)]` module of lib.rs, `only_tests.rs`
    // (`#![cfg(test)]`), `tests.rs` (`#[cfg(test)] mod tests;`),
    // `tests/integration.rs`, and every form in `spellings.rs` that
    // implements nothing.
    let mut expected: Vec<String> = [
        "pigeon-crypto: examples/forbidden_ml_dsa_calls.rs:8",
        "pigeon-crypto: src/identity_pq.rs:8",
        "pigeon-crypto: src/other.rs:6",
        "pigeon-crypto: src/other.rs:7",
        "pigeon-crypto: src/other.rs:8",
        "pigeon-crypto: src/other.rs:9",
        "pigeon-crypto: src/random.rs:8",
        "pigeon-net: benches/throughput.rs:6",
        "pigeon-net: examples/demo.rs:6",
        "pigeon-net: src/random.rs:5",
        "pigeon-net: src/random.rs:6",
        "pigeon-net: src/spellings.rs:13",
        "pigeon-net: src/spellings.rs:19",
        "pigeon-net: src/spellings.rs:24",
        "pigeon-net: src/spellings.rs:31",
        "pigeon-net: src/spellings.rs:33",
        "pigeon-net: src/spellings.rs:7",
        "pigeon-net: src/spellings.rs:8",
        "pigeon-net: src/spellings.rs:9",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    let first_trait_line = 7;
    expected.extend(
        (first_trait_line..first_trait_line + RNG_TRAIT_NAMES.len())
            .map(|line| format!("pigeon-net: src/traits.rs:{line}")),
    );
    expected.sort();
    assert_eq!(places("bad-rng-impls"), expected);
}

#[test]
fn the_traits_fixture_has_one_line_per_listed_trait_in_list_order() {
    // Derived from the list: a trait added to `RNG_TRAIT_NAMES` without a
    // line in `traits.rs` fails here.
    let traits_file: Vec<(String, String)> = rng_impl_violations("bad-rng-impls")
        .into_iter()
        .filter(|(place, _)| place.starts_with("pigeon-net: src/traits.rs:"))
        .collect();
    assert_eq!(traits_file.len(), RNG_TRAIT_NAMES.len(), "{traits_file:?}");
    for name in RNG_TRAIT_NAMES {
        assert!(
            traits_file
                .iter()
                .any(|(_, text)| text.starts_with(&format!("`impl {name} for"))),
            "no finding for {name}: {traits_file:?}"
        );
    }
}

#[test]
fn the_message_names_the_adr_and_the_sites_table() {
    let found = rng_impl_violations("bad-rng-impls");
    let (_, text) = found
        .iter()
        .find(|(place, _)| place == "pigeon-net: src/traits.rs:7")
        .expect("a finding for the first trait");
    assert!(text.contains("ADR 0013 sections 3.1 and 3.6"), "{text}");
    assert!(text.contains("RNG_IMPL_SITES"), "{text}");
}

#[test]
fn the_pass_fixture_has_no_generator_implementation() {
    assert_eq!(places("pass"), Vec::<String>::new());
}

#[test]
fn every_approved_site_exists_and_implements_exactly_the_traits_its_row_lists() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for site in RNG_IMPL_SITES {
        let path = root
            .join("crates")
            .join(site.crate_name.trim_start_matches("pigeon-"))
            .join(site.file);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!("{}: {error} (stale RNG_IMPL_SITES entry)", path.display())
        });
        // With no exception, the rule fires on exactly the listed traits: the
        // table is neither stale (a row for an impl that is gone) nor short.
        let implemented: Vec<&str> = RNG_TRAIT_NAMES
            .iter()
            .copied()
            .filter(|name| {
                findings(&text, &[])
                    .iter()
                    .any(|found| found.detail.starts_with(&format!("`impl {name} for")))
            })
            .collect();
        let mut listed = site.traits.to_vec();
        listed.sort_unstable();
        let mut actual = implemented.clone();
        actual.sort_unstable();
        assert_eq!(actual, listed, "{}", path.display());
        // No other kind of finding hides in an approved site.
        let others: Vec<String> = findings(&text, site.traits)
            .into_iter()
            .map(|found| format!("{}: {}", found.line, found.detail))
            .collect();
        assert_eq!(others, Vec::<String>::new(), "{}", path.display());
    }
}

#[test]
fn the_site_table_has_no_duplicate_row() {
    let mut seen = std::collections::BTreeSet::new();
    for site in RNG_IMPL_SITES {
        assert!(
            seen.insert((site.crate_name, site.file)),
            "{} {} twice",
            site.crate_name,
            site.file
        );
    }
}

#[test]
fn the_real_workspace_has_no_generator_implementation_outside_the_table() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let report = check_workspace(&root, &Options::default()).expect("the guard runs");
    let found: Vec<String> = report
        .violations
        .iter()
        .filter(|violation| violation.rule == Rule::RngImpl)
        .map(ToString::to_string)
        .collect();
    assert_eq!(found, Vec::<String>::new());
}
