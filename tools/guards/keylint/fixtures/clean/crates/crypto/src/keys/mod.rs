// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter module of the clean fixture: every shape of key use, all inside, all silent.
#![cfg_attr(
    not(pigeon_keys_audit),
    allow(
        clippy::disallowed_types,
        clippy::disallowed_methods,
        reason = "the fixture adapter names key types on purpose"
    )
)]

use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};
use libsignal_protocol::{IdentityKey, kem};

#[cfg(test)]
mod test_support;

pub fn fingerprint_of_a_fresh_key() -> usize {
    let parsed: Option<PublicKey> = [5_u8; 33].as_slice().try_into().ok();
    let pair: Option<KeyPair> = Some(KeyPair::new(PublicKey([5; 33]), PrivateKey([1; 32])));
    let result: Result<IdentityKey, ()> = Err(());
    let alias: kem::PublicKey = [1_u8, 2].as_slice().try_into().unwrap();
    let closure = { let key = PublicKey([5; 33]); move || key.serialize().len() };
    assert!(parsed.is_some());
    let _ = (pair, result, alias.bytes.len());
    parsed.map_or(0, |key| key.0.len()).max(closure() - closure() + 33)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_may_be_used_in_adapter_tests() {
        assert_eq!(fingerprint_of_a_fresh_key(), 33);
        let _ = test_support::test_pair();
    }
}
