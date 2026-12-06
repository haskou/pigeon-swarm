// SPDX-License-Identifier: AGPL-3.0-only
//! The safety number is the lower number: same digits, same text, same typed check. The
//! derivation is tested in `pigeon-crypto`.

use pigeon_crypto::mothers;

use super::*;

#[test]
fn the_safety_number_between_two_accounts_is_the_lower_number() {
    let local = mothers::account_keys_a().unwrap();
    let remote = mothers::account_keys_b().unwrap();
    let number = SafetyNumber::between(&local, &remote).unwrap();
    let lower = CryptoSafetyNumber::between(&local, &remote).unwrap();
    assert_eq!(number.digits(), lower.digits());
    assert_eq!(number.to_string(), lower.to_string());
    assert_eq!(format!("{number:?}"), format!("{lower:?}"));
}

#[test]
fn a_typed_number_matches_only_when_the_lower_number_matches() {
    let local = mothers::account_keys_a().unwrap();
    let remote = mothers::account_keys_b().unwrap();
    let number = SafetyNumber::between(&local, &remote).unwrap();
    let lower = CryptoSafetyNumber::between(&local, &remote).unwrap();
    let mut wrong = number.to_string();
    wrong.pop();
    for typed in [
        number.to_string(),
        number.digits().to_owned(),
        wrong,
        String::new(),
    ] {
        assert_eq!(number.matches_typed(&typed), lower.matches_typed(&typed));
    }
    assert!(number.matches_typed(&number.to_string()));
    assert!(!number.matches_typed("0"));
}
