// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of the account safety number (ADR 0001 section 2.11, card PS-970), read
//! by the public API of `pigeon-crypto`. `tests/vectors/safety_number_v1.txt` holds the three
//! accounts of ADR 0001 section 2.4 taken in pairs and their numbers;
//! `tests/vectors/safety_number_oracle.py` computes every number with SHA-256 and SHA-512 from the
//! Python standard library, after it reproduces libsignal's own known answer, so the expected
//! numbers are not computed by the code under test.
//!
//! Under `AccountId` v2 each side is the [`AccountKeys`] of an account (spec section 3.13.7),
//! which only a seed or a verified `IdentityDoc` gives, so a case names the vector account of each
//! side and the file carries the classical key and the `AccountId` the oracle hashed. The test
//! derives each side's keys from the vector seed (the input, through the test mothers), checks
//! them against the file's key and `AccountId`, and only then compares the number. libsignal's
//! own pair has no account and stays in the oracle's self-check.
//!
//! Format, one per line: `<case>.local_vector=<1..3>`, `<case>.local_key=hex`,
//! `<case>.local_account_id=hex`, the same three for `remote`, and `<case>.number=60 digits`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::BTreeMap;

use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::mothers;
use pigeon_crypto::safety_number::SafetyNumber;
use support::hex;

const VECTORS: &str = crate::vector_files::SAFETY_NUMBER_V1;

/// Exact on purpose: a case added to the file or dropped from it fails here. The three vector
/// accounts in pairs.
const CASE_COUNT: usize = 3;

struct Case {
    name: String,
    local: AccountKeys,
    remote: AccountKeys,
    number: String,
}

/// The keys of ADR 0001 section 2.4 vector `number`, from its seed.
fn vector_account(number: &str) -> AccountKeys {
    match number {
        "1" => mothers::account_keys_a(),
        "2" => mothers::account_keys_b(),
        "3" => mothers::account_keys_c(),
        other => panic!("no vector account {other}"),
    }
    .expect("the keys of a vector seed")
}

/// The keys of one side of `case`, checked against the key and the `AccountId` the file holds.
fn side(case: &BTreeMap<String, String>, side: &str) -> AccountKeys {
    let keys = vector_account(&case[&format!("{side}_vector")]);
    assert_eq!(
        hex(&keys.identity_public_key().serialize()),
        case[&format!("{side}_key")],
        "{side} key"
    );
    assert_eq!(
        hex(keys.account_id().as_bytes()),
        case[&format!("{side}_account_id")],
        "{side} account id"
    );
    keys
}

/// The cases of the vector file.
fn cases() -> Vec<Case> {
    let mut fields: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for line in VECTORS
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let (name, value) = line.split_once('=').expect("name=value");
        let (case, field) = name.split_once('.').expect("case.field");
        fields
            .entry(case.to_owned())
            .or_default()
            .insert(field.to_owned(), value.to_owned());
    }
    fields
        .into_iter()
        .map(|(name, case)| Case {
            local: side(&case, "local"),
            remote: side(&case, "remote"),
            number: case["number"].clone(),
            name,
        })
        .collect()
}

#[test]
fn the_vector_file_has_the_expected_cases() {
    assert_eq!(cases().len(), CASE_COUNT);
}

#[test]
fn every_case_has_the_number_of_the_oracle_from_both_sides() {
    for case in cases() {
        let from_local = SafetyNumber::between(&case.local, &case.remote).unwrap();
        let from_remote = SafetyNumber::between(&case.remote, &case.local).unwrap();
        assert_eq!(from_local.digits(), case.number, "{}", case.name);
        assert_eq!(from_remote.digits(), case.number, "{}", case.name);
    }
}

#[test]
fn every_case_is_shown_in_12_groups_of_5_digits() {
    for case in cases() {
        let shown = SafetyNumber::between(&case.local, &case.remote)
            .unwrap()
            .to_string();
        let groups: Vec<&str> = shown.split(' ').collect();
        assert_eq!(groups.len(), 12, "{}", case.name);
        assert!(groups.iter().all(|group| group.len() == 5), "{}", case.name);
        assert_eq!(groups.concat(), case.number, "{}", case.name);
    }
}

#[test]
fn the_oracle_numbers_of_different_pairs_differ() {
    let cases = cases();
    for (index, first) in cases.iter().enumerate() {
        for second in &cases[index + 1..] {
            assert_ne!(
                first.number, second.number,
                "{} {}",
                first.name, second.name
            );
        }
    }
}

#[test]
fn a_number_in_the_vector_file_matches_when_typed_with_spaces() {
    for case in cases() {
        let number = SafetyNumber::between(&case.local, &case.remote).unwrap();
        assert!(number.matches_typed(&number.to_string()), "{}", case.name);
        assert!(number.matches_typed(&case.number), "{}", case.name);
    }
}
