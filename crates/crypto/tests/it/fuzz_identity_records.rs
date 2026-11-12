// SPDX-License-Identifier: AGPL-3.0-only
//! The three record verifiers never panic on network input and accept nothing
//! but the frozen records themselves (card PS-020; ADR 0012 section 2.8: lengths
//! before any decode, no panic on malformed input). Arbitrary bytes and
//! mutations of the frozen vectors go through the public verifiers with the
//! real keys of the `SEED_V1` account.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::sync::OnceLock;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_crypto::identity_records::profile::VerifiedProfile;
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::seed::Seed;
use proptest::prelude::*;
use support::{SEED_V1, from_hex};

const VECTORS: &str = crate::vector_files::IDENTITY_RECORDS;

fn vector(name: &str) -> Vec<u8> {
    let prefix = format!("{name} = ");
    let line = VECTORS
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("vector {name}"));
    from_hex(&line[prefix.len()..])
}

/// The keys of the account that signed the vectors, derived once.
fn keys() -> &'static AccountKeys {
    static KEYS: OnceLock<AccountKeys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let seed = Seed::from_provisioning(SEED_V1).expect("canonical");
        let identity = seed.identity().expect("identity");
        let identity_pq = seed.identity_pq().expect("pq");
        RecordSigner::new(&identity, &identity_pq)
            .expect("signer")
            .keys()
            .clone()
    })
}

fn account() -> AccountId {
    *keys().account_id()
}

/// Whether each verifier accepts `bytes` (panics propagate and fail the test).
fn accepted(bytes: &[u8]) -> [bool; 3] {
    [
        VerifiedIdentityDoc::verify(bytes, &account(), None, None).is_ok(),
        VerifiedDeviceList::verify(bytes, keys(), None).is_ok(),
        VerifiedProfile::verify(bytes, keys(), None).is_ok(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn arbitrary_bytes_are_refused_without_a_panic(bytes in prop::collection::vec(any::<u8>(), 0..8192)) {
        prop_assert_eq!(accepted(&bytes), [false; 3]);
    }

    #[test]
    fn a_mutated_frozen_record_is_refused_without_a_panic(
        record in prop::sample::select(vec!["identity_doc", "device_list", "profile"]),
        position in any::<prop::sample::Index>(),
        mask in 1..=u8::MAX,
        cut in any::<prop::sample::Index>(),
        truncate in any::<bool>(),
    ) {
        let mut bytes = vector(&format!("{record}.encoded"));
        if truncate {
            bytes.truncate(cut.index(bytes.len()));
        } else {
            let at = position.index(bytes.len());
            bytes[at] ^= mask;
        }
        prop_assert_eq!(accepted(&bytes), [false; 3]);
    }
}

/// Control: the unmutated vectors are accepted, each by its own verifier only.
#[test]
fn each_frozen_record_is_accepted_by_its_own_verifier_only() {
    assert_eq!(
        accepted(&vector("identity_doc.encoded")),
        [true, false, false]
    );
    assert_eq!(
        accepted(&vector("device_list.encoded")),
        [false, true, false]
    );
    assert_eq!(accepted(&vector("profile.encoded")), [false, false, true]);
}
