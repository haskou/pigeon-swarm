// SPDX-License-Identifier: AGPL-3.0-only
//! The conversions of the keys and the id of an account: a lower value
//! round-trips, a refused encoding stays refused with the cause of the lower
//! error, and the id is the one the lower crate computes from the same keys.
//! The hashing itself is tested in `pigeon-crypto`.

use pigeon_crypto::{error::CryptoError, mothers};

use super::*;
use crate::test_type_probes::assert_no_from;

assert_no_from!(AccountId, CryptoAccountId);
assert_no_from!(AccountKeys, CryptoAccountKeys);
assert_no_from!(IdentityPublicKey, CryptoIdentityPublicKey);
assert_no_from!(IdentityPqPublicKey, CryptoIdentityPqPublicKey);

fn lower_keys() -> CryptoAccountKeys {
    mothers::account_keys_a().unwrap()
}

fn id_of(keys: &CryptoAccountKeys) -> AccountId {
    AccountId::of(
        &IdentityPublicKey::from_crypto(*keys.identity_public_key()),
        &IdentityPqPublicKey::from_crypto(keys.identity_pq_public_key().clone()),
    )
}

#[test]
fn an_identity_key_of_the_lower_crate_comes_back_unchanged() {
    let lower = *lower_keys().identity_public_key();
    let key = IdentityPublicKey::from_crypto(lower);
    assert_eq!(key.as_crypto(), &lower);
    assert_eq!(key.serialize(), lower.serialize());
    assert_eq!(
        IdentityPublicKey::from_serialized(&lower.serialize()).unwrap(),
        key
    );
    assert_eq!(format!("{key:?}"), format!("{lower:?}"));
}

#[test]
fn bytes_the_lower_crate_refuses_as_an_identity_key_are_refused_with_the_same_cause() {
    let mut off_curve = lower_keys().identity_public_key().serialize();
    off_curve[0] = 0x00;
    for bytes in [vec![], vec![0x05; 32], vec![0x05; 34], off_curve.to_vec()] {
        assert_eq!(
            IdentityPublicKey::from_serialized(&bytes).unwrap_err(),
            IdentityKeyCause(CryptoIdentityPublicKey::from_serialized(&bytes).unwrap_err())
        );
    }
}

#[test]
fn a_pq_key_of_the_lower_crate_comes_back_unchanged() {
    let keys = lower_keys();
    let lower = keys.identity_pq_public_key();
    let key = IdentityPqPublicKey::from_crypto(lower.clone());
    assert_eq!(key.as_crypto(), lower);
    assert_eq!(key.as_bytes(), lower.as_bytes());
    assert_eq!(
        IdentityPqPublicKey::from_bytes(lower.as_bytes()).unwrap(),
        key
    );
    assert_eq!(format!("{key:?}"), format!("{lower:?}"));
}

#[test]
fn a_length_the_lower_crate_refuses_as_a_pq_key_is_refused_with_the_same_cause() {
    for length in [0, 1, IDENTITY_PQ_KEY_BYTES - 1, IDENTITY_PQ_KEY_BYTES + 1] {
        let bytes = vec![7; length];
        assert_eq!(
            IdentityPqPublicKey::from_bytes(&bytes).unwrap_err(),
            CryptoCause(CryptoError::InvalidSignature)
        );
        assert_eq!(
            CryptoIdentityPqPublicKey::from_bytes(&bytes).unwrap_err(),
            CryptoError::InvalidSignature
        );
    }
}

#[test]
fn the_lengths_are_the_ones_the_lower_crate_writes() {
    let keys = lower_keys();
    assert_eq!(
        keys.identity_public_key().serialize().len(),
        IDENTITY_KEY_BYTES
    );
    assert_eq!(
        keys.identity_pq_public_key().as_bytes().len(),
        IDENTITY_PQ_KEY_BYTES
    );
    assert_eq!(keys.account_id().as_bytes().len(), ACCOUNT_ID_BYTES);
}

#[test]
fn an_account_id_of_the_lower_crate_comes_back_unchanged() {
    let lower = *lower_keys().account_id();
    let id = AccountId::from_crypto(lower);
    assert_eq!(id.to_crypto(), lower);
    assert_eq!(id.as_crypto(), &lower);
    assert_eq!(id.as_bytes(), lower.as_bytes());
    assert_eq!(format!("{id:?}"), format!("{lower:?}"));
}

#[test]
fn the_id_of_two_keys_is_the_id_the_lower_crate_computes() {
    let keys = lower_keys();
    assert_eq!(id_of(&keys).to_crypto(), *keys.account_id());
}

#[test]
fn another_pair_of_keys_gives_another_id() {
    assert_ne!(
        id_of(&lower_keys()),
        id_of(&mothers::account_keys_b().unwrap())
    );
}

#[test]
fn account_keys_of_the_lower_crate_come_back_unchanged_and_name_the_same_account() {
    let lower = lower_keys();
    let keys = AccountKeys::from_crypto(lower.clone());
    assert_eq!(keys.as_crypto(), &lower);
    assert_eq!(keys.account_id().to_crypto(), *lower.account_id());
    assert_eq!(
        keys.identity_public_key().as_crypto(),
        lower.identity_public_key()
    );
    assert_eq!(
        keys.identity_pq_public_key().as_crypto(),
        lower.identity_pq_public_key()
    );
    assert_eq!(
        AccountId::of(&keys.identity_public_key(), &keys.identity_pq_public_key()),
        keys.account_id(),
        "the id the keys give out is the id of the keys they give out"
    );
    assert_eq!(format!("{keys:?}"), format!("{lower:?}"));
}
