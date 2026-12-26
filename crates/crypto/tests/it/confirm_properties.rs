// SPDX-License-Identifier: AGPL-3.0-only
//! Properties of the two confirms of ADR 0021 (sections 2.7, 2.8 and 2.12):
//! the wire codec of `pigeon-proto` decodes exactly what it encodes, for any
//! legal value, and a signed confirm verifies only for the values it signed.
//! Here and not in `pigeon-proto`, which has no `proptest` dependency; the
//! keys and signatures are real.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthSignature};
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_pq::{IdentityPqPublicKey, PQ_PUBLIC_KEY_LEN};
use pigeon_crypto::intro_confirm_proof::IntroConfirmProof;
use pigeon_crypto::mailbox_confirm_proof::MailboxConfirmProof;
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_proto::mailbox_v1::{
    ConfirmIntro, ConfirmMailbox, INTRO_CONFIRM_DOMAIN, IntroBlobName, IntroBlobNames,
    MailboxBlobDigest, MailboxBlobDigests, Request,
};
use proptest::prelude::*;

/// 1 to 64 distinct 32-byte values, in ascending order (a set sorts them).
fn ascending_values() -> impl Strategy<Value = Vec<[u8; 32]>> {
    prop::collection::btree_set(any::<[u8; 32]>(), 1..=64)
        .prop_map(|set: BTreeSet<[u8; 32]>| set.into_iter().collect())
}

fn digests_of(values: &[[u8; 32]]) -> MailboxBlobDigests {
    MailboxBlobDigests::new(values.iter().copied().map(MailboxBlobDigest::new).collect()).unwrap()
}

fn names_of(values: &[[u8; 32]]) -> IntroBlobNames {
    IntroBlobNames::new(values.iter().copied().map(IntroBlobName::new).collect()).unwrap()
}

/// A new account nobody holds: a fresh device key is a canonical classical key,
/// and its bytes repeated to 2 592 are an ML-DSA-87 public key (every string of
/// that length is one, spec section 3.13.7).
fn new_account() -> AccountId {
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let serialized = key.public_key().unwrap().serialize();
    let identity = IdentityPublicKey::from_serialized(&serialized).unwrap();
    let pq_bytes: Vec<u8> = serialized
        .iter()
        .copied()
        .cycle()
        .take(PQ_PUBLIC_KEY_LEN)
        .collect();
    let identity_pq = IdentityPqPublicKey::from_bytes(&pq_bytes).unwrap();
    AccountId::of(&identity, &IdentityPqKeyHash::of(&identity_pq))
}

proptest! {
    // No regression files in the source tree; the cost is real signatures.
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn both_confirm_kinds_decode_what_they_encode(
        mailbox_id in any::<[u8; 32]>(),
        confirm_ts_ms in any::<u64>(),
        digests in ascending_values(),
        signature in any::<[u8; 64]>(),
        account_id in any::<[u8; 32]>(),
        device_id in 1_u8..=127,
        names in ascending_values(),
        auth_proof in any::<[u8; 64]>(),
        nonce in any::<[u8; 32]>(),
    ) {
        let mailbox = Request::ConfirmMailbox(ConfirmMailbox {
            mailbox_id: MailboxId::new(mailbox_id),
            confirm_ts_ms,
            digests: digests_of(&digests),
            signature,
        });
        let intro = Request::ConfirmIntro(ConfirmIntro {
            account_id,
            device_id,
            names: names_of(&names),
            auth_proof,
            challenge_nonce: ChallengeNonce::new(nonce),
        });
        for request in [mailbox, intro] {
            let bytes = request.encode().unwrap();
            // `Request` has no `PartialEq`: the decoded request encodes to the same bytes.
            prop_assert_eq!(Request::decode(&bytes).unwrap().encode(), request.encode());
        }
    }

    #[test]
    fn a_signed_confirm_is_refused_after_any_one_byte_change_of_its_statement(
        confirm_ts_ms in any::<u64>(),
        digests in ascending_values(),
        names in ascending_values(),
        nonce in any::<[u8; 32]>(),
        device_id in 1_u8..=127,
        position in any::<prop::sample::Index>(),
        mask in 1..=u8::MAX,
    ) {
        // The intro confirm: its fields rebuilt and changed in one byte
        // fail the device key's check.
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let device_public = device_key.public_key().unwrap();
        let account = new_account();
        let device = DeviceId::new(device_id).unwrap();
        let nonce = ChallengeNonce::new(nonce);
        let list = names_of(&names);
        let peer = [0x00_u8, 0x24, 0x08, 0x01];
        let proof =
            IntroConfirmProof::sign(&device_key, &peer, &account, device, &nonce, &list).unwrap();
        let signature = DeviceAuthSignature::from_bytes(proof.as_bytes()).unwrap();
        let mut statement =
            IntroConfirmProof::signed_fields(&peer, &account, device, &nonce, &list).unwrap();
        prop_assert!(device_public.verify(INTRO_CONFIRM_DOMAIN, &statement, &signature).is_ok());
        let index = position.index(statement.len());
        statement[index] ^= mask;
        prop_assert!(device_public.verify(INTRO_CONFIRM_DOMAIN, &statement, &signature).is_err());

        // The mailbox confirm: one byte of its time or of one digest changed
        // is a statement the mailbox key never signed.
        let mailbox_key = MailboxKey::generate_for_tests().unwrap();
        let mailbox_public = mailbox_key.public_key().unwrap();
        let list = digests_of(&digests);
        let proof = MailboxConfirmProof::sign(&mailbox_key, confirm_ts_ms, &list).unwrap();
        prop_assert_eq!(proof.verify(&mailbox_public, confirm_ts_ms, &list), Ok(()));
        let field_index = position.index(8 + 32 * digests.len());
        let refused = if field_index < 8 {
            let mut time = confirm_ts_ms.to_be_bytes();
            time[field_index] ^= mask;
            proof.verify(&mailbox_public, u64::from_be_bytes(time), &list)
        } else {
            let mut changed = digests.clone();
            let byte = field_index - 8;
            changed[byte / 32][byte % 32] ^= mask;
            match MailboxBlobDigests::new(
                changed.iter().copied().map(MailboxBlobDigest::new).collect(),
            ) {
                Ok(changed_list) => proof.verify(&mailbox_public, confirm_ts_ms, &changed_list),
                // A change that breaks the order is no list to sign at all.
                Err(_) => Err(MailboxProofError::InvalidSignature),
            }
        };
        prop_assert_eq!(refused, Err(MailboxProofError::InvalidSignature));
    }
}
