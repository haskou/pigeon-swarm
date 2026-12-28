// SPDX-License-Identifier: AGPL-3.0-only
//! Which names look like a reserved one, and which do not.

use super::*;
use crate::name_key::tests::number_that_starts_with_letters;

const NONE: [&str; 0] = [];

/// The names of `shown` that look like a reserved name of `config`, on an account whose number
/// starts with ABCD.
fn found_by<'name>(config: &UsernameConfig, shown: &[&'name str]) -> Vec<&'name str> {
    let number = number_that_starts_with_letters();
    let found = |name: &&str| config.imitates_reserved_name(name, &number);
    shown.iter().copied().filter(found).collect()
}

/// [`found_by`] with the shipped configuration.
fn found<'name>(shown: &[&'name str]) -> Vec<&'name str> {
    found_by(&UsernameConfig::standard().unwrap(), shown)
}

#[test]
fn every_reserved_name_of_the_shipped_configuration_is_found() {
    assert_eq!(
        found(&DEFAULT_RESERVED_HANDLE_NAMES),
        DEFAULT_RESERVED_HANDLE_NAMES
    );
}

#[test]
fn a_name_that_looks_like_a_reserved_one_is_found() {
    let shown = [
        "Support",
        "SUPPORT",
        "supp0rt",
        "p1geon",
        "supp\u{43e}rt",
        "sup.port",
        "sup\u{200b}port",
    ];
    assert_eq!(found(&shown), shown);
}

/// No name of the shipped configuration has an l.
#[test]
fn a_1_for_an_l_is_found_with_a_configured_name_that_has_one() {
    let config = UsernameConfig::new(["official"], DEFAULT_MAX_CLOCK_SKEW_SECONDS).unwrap();
    assert_eq!(found_by(&config, &["officia1", "support"]), ["officia1"]);
}

#[test]
fn a_reserved_name_before_an_end_part_like_a_number_is_found() {
    let shown = ["Support 1234", "Support #K7Q2", "Support (K7Q2 9XYZ)"];
    assert_eq!(found(&shown), shown);
}

#[test]
fn a_reserved_name_before_the_letters_of_its_own_number_is_found() {
    assert_eq!(found(&["Support ABCD"]), ["Support ABCD"]);
}

#[test]
fn a_reserved_name_before_the_letters_of_another_number_is_not_found() {
    assert_eq!(found(&["Support WXYZ"]), NONE);
}

#[test]
fn a_name_that_only_starts_like_a_reserved_one_is_not_found() {
    assert_eq!(found(&["administration", "Rooted", "Supporter"]), NONE);
}

#[test]
fn a_name_that_draws_nothing_is_not_found() {
    assert_eq!(found(&["", " ", "\u{200b}"]), NONE);
}

#[test]
fn an_empty_list_finds_nothing() {
    let none = UsernameConfig::new([""; 0], DEFAULT_MAX_CLOCK_SKEW_SECONDS).unwrap();
    assert_eq!(found_by(&none, &["", "support"]), NONE);
}
