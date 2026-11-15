// SPDX-License-Identifier: AGPL-3.0-only
//! The account safety number with real libsignal `Fingerprint`, real SHA-512 and the real
//! canonical-key check (ADR 0001 section 2.11). The known answers are in
//! `tests/it/safety_number_vectors.rs`, computed by an independent oracle; the cases here are the
//! properties of the type: both sides agree, either key matters, the display form, and the
//! typed comparison.

use super::*;
use crate::account::{AccountId, IdentityPqKeyHash};
use crate::identity_records::RecordSigner;
use crate::identity_records::identity_doc::VerifiedIdentityDoc;
use crate::mothers;

/// The keys of test account A (ADR 0001 section 2.4 vector 1 seed).
fn key_one() -> AccountKeys {
    mothers::account_keys_a().expect("keys")
}

/// The keys of test account B (vector 2 seed).
fn key_two() -> AccountKeys {
    mothers::account_keys_b().expect("keys")
}

/// The keys of test account C (vector 3 seed).
fn key_three() -> AccountKeys {
    mothers::account_keys_c().expect("keys")
}

/// The keys of the account that shares the classical identity key of account
/// A and has the ML-DSA-87 key of account B: the conflicting signer's mode (b),
/// read back through the verifier.
fn key_one_with_the_pq_key_of_two() -> AccountKeys {
    let identity = mothers::seed_a()
        .expect("seed")
        .identity()
        .expect("identity");
    let foreign_pq = mothers::seed_b()
        .expect("seed")
        .identity_pq()
        .expect("pq identity");
    let doc = RecordSigner::shared_classical_key_identity_doc_for_tests(
        &identity,
        &foreign_pq,
        1,
        Vec::new(),
    )
    .expect("signed doc");
    let account = AccountId::of(
        &identity.public_key().expect("public key"),
        &IdentityPqKeyHash::of(&foreign_pq.public_key().expect("pq public")),
    );
    VerifiedIdentityDoc::verify(&doc, &account, None, None)
        .expect("a self-consistent doc")
        .keys()
        .clone()
}

fn number(local: &AccountKeys, remote: &AccountKeys) -> SafetyNumber {
    SafetyNumber::between(local, remote).expect("the number of two accounts")
}

#[test]
fn the_number_covers_the_pq_key() {
    let (honest, shared) = (key_one(), key_one_with_the_pq_key_of_two());
    assert_eq!(honest.identity_public_key(), shared.identity_public_key());
    assert_ne!(honest.account_id(), shared.account_id());
    assert_ne!(
        number(&honest, &key_three()).digits(),
        number(&shared, &key_three()).digits()
    );
    assert_ne!(
        number(&key_three(), &honest).digits(),
        number(&key_three(), &shared).digits()
    );
}

#[test]
fn both_sides_compute_the_same_number() {
    for (first, second) in [
        (&key_one(), &key_two()),
        (&key_one(), &key_three()),
        (&key_two(), &key_three()),
    ] {
        let from_first = number(first, second);
        let from_second = number(second, first);
        assert_eq!(from_first.digits(), from_second.digits());
        assert_eq!(from_first.to_string(), from_second.to_string());
    }
}

#[test]
fn a_different_remote_key_changes_the_number() {
    assert_ne!(
        number(&key_one(), &key_two()).digits(),
        number(&key_one(), &key_three()).digits()
    );
}

#[test]
fn a_different_local_key_changes_the_number() {
    assert_ne!(
        number(&key_one(), &key_three()).digits(),
        number(&key_two(), &key_three()).digits()
    );
}

#[test]
fn a_key_changes_only_its_own_half_of_the_number() {
    // Each half of the 60 digits is one account's 30 digits, the smaller half first: the half
    // of the unchanged account is still there when the other account changes. Each half is
    // checked against the fixed digits 0..30 and 30..60, so a wrong half length fails here and
    // cannot make the count trivially true (an empty first half is shared by every number).
    let one_two = number(&key_one(), &key_two());
    let one_three = number(&key_one(), &key_three());
    let halves = |number: &SafetyNumber| {
        let digits = number.digits();
        let (first, second) = digits.split_at(HALF_DIGIT_COUNT);
        assert_eq!(first.len(), 30, "first half of {digits}");
        assert_eq!(second.len(), 30, "second half of {digits}");
        assert_eq!(first, &digits[..30]);
        assert_eq!(second, &digits[30..]);
        [first.to_owned(), second.to_owned()]
    };
    let shared = halves(&one_two)
        .iter()
        .filter(|half| halves(&one_three).contains(half))
        .count();
    assert_eq!(shared, 1);
}

#[test]
fn the_number_of_one_pair_is_the_same_on_every_computation() {
    assert_eq!(
        number(&key_one(), &key_two()).digits(),
        number(&key_one(), &key_two()).digits()
    );
}

#[test]
fn the_digits_are_60_ascii_digits() {
    let digits = number(&key_one(), &key_two());
    assert_eq!(digits.digits().len(), 60);
    assert!(digits.digits().bytes().all(|byte| byte.is_ascii_digit()));
}

#[test]
fn the_display_is_12_groups_of_5_ascii_digits() {
    let shown = number(&key_one(), &key_two()).to_string();
    let groups: Vec<&str> = shown.split(' ').collect();
    assert_eq!(groups.len(), 12);
    for group in &groups {
        assert_eq!(group.len(), 5, "{group}");
        assert!(group.bytes().all(|byte| byte.is_ascii_digit()), "{group}");
    }
    assert_eq!(groups.concat(), number(&key_one(), &key_two()).digits());
    assert_eq!(shown.len(), 71);
}

/// `digits` with every ASCII digit written as the digit of another script, from `zero`.
fn in_script(digits: &str, zero: u32) -> String {
    digits
        .chars()
        .map(|digit| {
            let value = digit.to_digit(10).expect("an ASCII digit");
            char::from_u32(zero + value).expect("a code point")
        })
        .collect()
}

#[test]
fn the_typed_number_matches_with_or_without_spaces() {
    let number = number(&key_one(), &key_two());
    assert!(number.matches_typed(number.digits()));
    assert!(number.matches_typed(&number.to_string()));
    assert!(number.matches_typed(&format!("  {}  ", number.to_string().replace(' ', "   "))));
}

#[test]
fn the_typed_number_matches_only_exactly() {
    let number = number(&key_one(), &key_two());
    let digits = number.digits().to_owned();
    assert!(!number.matches_typed(&digits[..59]), "59 digits");
    assert!(!number.matches_typed(&digits[..30]), "a prefix");
    assert!(!number.matches_typed(&format!("{digits}0")), "61 digits");
    assert!(!number.matches_typed(&format!("{digits}{digits}")), "twice");
    assert!(!number.matches_typed(&digits[1..]), "a suffix");
    assert!(!number.matches_typed(&digits.replacen('0', "O", 1).replacen('1', "l", 1)));
    let other = self::number(&key_one(), &key_three());
    assert!(!number.matches_typed(other.digits()), "another number");
}

#[test]
fn a_typed_number_with_any_one_digit_changed_does_not_match() {
    let number = number(&key_one(), &key_two());
    let digits: Vec<char> = number.digits().chars().collect();
    for position in 0..digits.len() {
        let mut changed = digits.clone();
        let next = (digits[position].to_digit(10).expect("a digit") + 1) % 10;
        changed[position] = char::from_digit(next, 10).expect("a digit");
        let typed: String = changed.into_iter().collect();
        assert!(!number.matches_typed(&typed), "position {position}");
    }
}

#[test]
fn a_typed_number_with_a_letter_instead_of_a_digit_does_not_match() {
    let number = number(&key_one(), &key_two());
    for position in [0, 29, 30, 59] {
        let mut typed = number.digits().to_owned();
        typed.replace_range(position..=position, "a");
        assert!(!number.matches_typed(&typed), "position {position}");
    }
}

#[test]
fn only_the_space_character_is_removed_from_a_typed_number() {
    let number = number(&key_one(), &key_two());
    let digits = number.digits().to_owned();
    for separator in [
        "\t", "\n", "\r", "\u{a0}", "\u{2007}", "\u{3000}", "-", ".", "\u{200b}",
    ] {
        let typed = format!("{}{separator}{}", &digits[..30], &digits[30..]);
        assert!(!number.matches_typed(&typed), "{separator:?}");
        let trailing = format!("{digits}{separator}");
        assert!(!number.matches_typed(&trailing), "{separator:?}");
    }
}

#[test]
fn digits_of_another_script_never_match_a_typed_number() {
    let number = number(&key_one(), &key_two());
    for zero in [0xff10, 0x0660, 0x06f0, 0x0966, 0x1d7ce, 0x1d7d8] {
        let typed = in_script(number.digits(), zero);
        assert_eq!(typed.chars().count(), 60);
        assert!(!number.matches_typed(&typed), "{zero:x}");
    }
}

#[test]
fn an_empty_or_blank_typed_number_does_not_match() {
    let number = number(&key_one(), &key_two());
    assert!(!number.matches_typed(""));
    assert!(!number.matches_typed(" "));
    assert!(!number.matches_typed(&" ".repeat(200)));
}

#[test]
fn the_digits_check_accepts_exactly_60_ascii_digits() {
    let sixty = "0123456789".repeat(6);
    assert_eq!(checked_digits(sixty.clone()), Ok(sixty.clone()));
    assert_eq!(
        checked_digits(sixty[..59].to_owned()),
        Err(CryptoError::Internal)
    );
    assert_eq!(
        checked_digits(format!("{sixty}0")),
        Err(CryptoError::Internal)
    );
    assert_eq!(checked_digits(String::new()), Err(CryptoError::Internal));
    assert_eq!(
        checked_digits(format!("{} ", &sixty[..59])),
        Err(CryptoError::Internal)
    );
    assert_eq!(
        checked_digits(sixty.replacen('7', "x", 1)),
        Err(CryptoError::Internal)
    );
    assert_eq!(
        checked_digits(in_script(&sixty, 0x0660)),
        Err(CryptoError::Internal)
    );
}
