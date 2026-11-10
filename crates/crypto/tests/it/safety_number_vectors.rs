// SPDX-License-Identifier: AGPL-3.0-only
//! The frozen vectors of the account safety number (ADR 0001 section 2.11, card PS-970), read
//! by the public API of `pigeon-crypto`. `tests/vectors/safety_number_v1.txt` holds four pairs of
//! real canonical identity keys and their numbers; `tests/vectors/safety_number_oracle.py`
//! computes every number with SHA-256 and SHA-512 from the Python standard library, after it
//! reproduces libsignal's own known answer, so the expected numbers are not computed by the code
//! under test.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::collections::BTreeMap;

use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::safety_number::SafetyNumber;
use support::from_hex;

const VECTORS: &str = crate::vector_files::SAFETY_NUMBER_V1;

/// Exact on purpose: a case added to the file or dropped from it fails here.
const CASE_COUNT: usize = 4;

/// The public key of the libsignal test pair of `fingerprint_test_v1` that must be a case.
const LIBSIGNAL_ALICE_BOB: &str = "libsignal_alice_bob";

struct Case {
    name: String,
    local: IdentityPublicKey,
    remote: IdentityPublicKey,
    number: String,
}

/// The cases of the vector file, keys parsed with the canonical-form check.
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
        .map(|(name, case)| {
            let key = |field: &str| {
                IdentityPublicKey::from_serialized(&from_hex(&case[field]))
                    .expect("the vector keys are canonical identity keys")
            };
            Case {
                local: key("local_key"),
                remote: key("remote_key"),
                number: case["number"].clone(),
                name,
            }
        })
        .collect()
}

#[test]
fn the_vector_file_has_the_expected_cases() {
    let cases = cases();
    assert_eq!(cases.len(), CASE_COUNT);
    assert!(cases.iter().any(|case| case.name == LIBSIGNAL_ALICE_BOB));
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
