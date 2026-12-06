// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary id of a linking is the one the lower crate derives from the
//! same key, and a lower value round-trips. The derivation itself is tested in
//! `pigeon-crypto`.

use pigeon_crypto::mothers;

use super::*;
use crate::test_type_probes::assert_no_from;

assert_no_from!(LinkingTemporaryId, CryptoLinkingTemporaryId);

fn lower_key() -> pigeon_crypto::identity::IdentityPublicKey {
    *mothers::account_keys_a().unwrap().identity_public_key()
}

#[test]
fn an_id_of_the_lower_crate_comes_back_unchanged() {
    let lower = CryptoLinkingTemporaryId::of(&lower_key());
    let id = LinkingTemporaryId::from_crypto(lower);
    assert_eq!(id.as_crypto(), &lower);
    assert_eq!(id.as_bytes(), lower.as_bytes());
    assert_eq!(format!("{id:?}"), format!("{lower:?}"));
}

#[test]
fn the_id_of_a_key_is_the_id_the_lower_crate_derives() {
    let key = IdentityPublicKey::from_crypto(lower_key());
    assert_eq!(
        LinkingTemporaryId::of(&key).as_crypto(),
        &CryptoLinkingTemporaryId::of(&lower_key())
    );
}

#[test]
fn another_key_gives_another_id() {
    let other = *mothers::account_keys_b().unwrap().identity_public_key();
    assert_ne!(
        LinkingTemporaryId::of(&IdentityPublicKey::from_crypto(lower_key())),
        LinkingTemporaryId::of(&IdentityPublicKey::from_crypto(other))
    );
}

#[test]
fn the_length_is_the_one_the_lower_crate_writes() {
    assert_eq!(
        CryptoLinkingTemporaryId::of(&lower_key()).as_bytes().len(),
        LINKING_TEMPORARY_ID_BYTES
    );
}
