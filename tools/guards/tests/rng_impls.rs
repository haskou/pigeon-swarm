// SPDX-License-Identifier: AGPL-3.0-only
//! The generator-trait rule (ADR 0013 sections 3.1 and 3.6): no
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
    // product code here, and `tests.rs` (4, 5), which only
    // `#[cfg(test)] mod tests;` reaches: no test location.
    // Planted in `crypto` and `crypto-primitives` (random.rs): a trait the site's row does not list
    // (random.rs:8, identity_pq.rs:8, the example :8), a second impl of a listed pair
    // (random.rs:9, identity_pq.rs:9), a listed trait for another type
    // (random.rs:10, the example :13), a macro fragment as the self type
    // (identity_pq.rs:10) and a file that is no site (other.rs).
    // Clean: `crypto-primitives` random.rs 6 and 7, `crypto` identity_pq.rs 6 and 7, the example
    // 6 and 7; in `net` the `#[cfg(test)]` module of lib.rs, `only_tests.rs`
    // (`#![cfg(test)]`), `tests/integration.rs`, and every form in
    // `spellings.rs` that implements nothing.
    let mut expected: Vec<String> = [
        "pigeon-crypto: examples/forbidden_ml_dsa_calls.rs:13",
        "pigeon-crypto: examples/forbidden_ml_dsa_calls.rs:8",
        "pigeon-crypto: src/identity_pq.rs:10",
        "pigeon-crypto: src/identity_pq.rs:8",
        "pigeon-crypto: src/identity_pq.rs:9",
        "pigeon-crypto: src/other.rs:6",
        "pigeon-crypto: src/other.rs:7",
        "pigeon-crypto: src/other.rs:8",
        "pigeon-crypto: src/other.rs:9",
        "pigeon-crypto-primitives: src/random.rs:10",
        "pigeon-crypto-primitives: src/random.rs:8",
        "pigeon-crypto-primitives: src/random.rs:9",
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
        "pigeon-net: src/tests.rs:4",
        "pigeon-net: src/tests.rs:5",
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

/// The refused `impl` findings of `text` as `(trait, self type)` pairs, with
/// nothing allowed: every implementation of a generator trait the file holds.
fn implemented_pairs(text: &str) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = findings(text, &[])
        .into_iter()
        .filter_map(|found| {
            let rest = found.detail.strip_prefix("`impl ")?;
            let (trait_name, rest) = rest.split_once(" for ")?;
            let (self_type, _) = rest.split_once("` is ")?;
            Some((trait_name.to_owned(), self_type.to_owned()))
        })
        .collect();
    pairs.sort();
    pairs
}

#[test]
fn every_approved_site_exists_and_implements_exactly_the_pairs_its_row_pins() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for site in RNG_IMPL_SITES {
        let path = root
            .join("crates")
            .join(site.crate_name.trim_start_matches("pigeon-"))
            .join(site.file);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
            panic!("{}: {error} (stale RNG_IMPL_SITES entry)", path.display())
        });
        // With nothing allowed, the rule fires on exactly the pinned pairs,
        // each as many times as the row lists it: the table is neither stale
        // (a row for an impl that is gone, or for another type) nor short (an
        // impl, or a second one, the row does not pin).
        let mut pinned: Vec<(String, String)> = site
            .impls
            .iter()
            .map(|entry| (entry.trait_name.to_owned(), entry.self_type.to_owned()))
            .collect();
        pinned.sort();
        assert_eq!(implemented_pairs(&text), pinned, "{}", path.display());
        // With the row allowed, nothing else hides in an approved site.
        let others: Vec<String> = findings(&text, site.impls)
            .into_iter()
            .map(|found| format!("{}: {}", found.line, found.detail))
            .collect();
        assert_eq!(others, Vec::<String>::new(), "{}", path.display());
    }
}

#[test]
fn a_second_impl_added_to_an_approved_site_is_refused_while_the_site_still_matches_its_row() {
    // Both ways for the count: the real file passes with its row, and the
    // same file with one more impl of a pinned pair, or of a pinned trait for
    // another type, does not.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for site in RNG_IMPL_SITES {
        let path = root
            .join("crates")
            .join(site.crate_name.trim_start_matches("pigeon-"))
            .join(site.file);
        let text = std::fs::read_to_string(&path).expect("the site file exists");
        assert_eq!(
            findings(&text, site.impls),
            Vec::new(),
            "{}",
            path.display()
        );
        let first = site.impls[0];
        for extra in [
            format!("\nimpl {} for {} {{}}\n", first.trait_name, first.self_type),
            format!("\nimpl {} for Intruder {{}}\n", first.trait_name),
        ] {
            let planted = format!("{text}{extra}");
            let found = findings(&planted, site.impls);
            assert_eq!(found.len(), 1, "{}: {found:?}", path.display());
        }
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
