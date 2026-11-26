// SPDX-License-Identifier: AGPL-3.0-only
//! What the [`IntroSigner`] signs, and what it and the key it borrows do not
//! implement. The compiler answers, not a reading of the source: an
//! implementation in any module or crate of the build shows here.

use std::fmt;

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthKey,
    intro_confirm_proof::IntroConfirmProof, intro_read_proof::IntroReadProof,
    mothers::provisioning_a, registration_id::RegistrationId,
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{IntroBlobName, IntroBlobNames, limits::INTRO_BLOB_NAME_BYTES},
};

use super::{IntroSigner, OwnIntroQueue};

const NODE_PEER_ID: &[u8] = b"the peer id the handshake proved";

/// Fails to build when `$type` implements `$trait`: the blanket implementation
/// and the one for `$trait` both apply to such a type, so the path is
/// ambiguous (the technique of `static_assertions::assert_not_impl_any`, as in
/// `pigeon_crypto::creation`).
macro_rules! assert_not_impl {
    ($type:ty, $trait:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn probe() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            impl<T: ?Sized + $trait> AmbiguousIfImplemented<u8> for T {}
            let _ = <$type as AmbiguousIfImplemented<_>>::probe;
        };
    };
}

/// `assert_not_impl!` of the copy, print and serialize traits for each type.
macro_rules! assert_no_copy_print_or_serialize {
    ($($type:ty),+ $(,)?) => {$(
        assert_not_impl!($type, Clone);
        assert_not_impl!($type, Copy);
        assert_not_impl!($type, Default);
        assert_not_impl!($type, fmt::Debug);
        assert_not_impl!($type, fmt::Display);
        assert_not_impl!($type, serde::Serialize);
        assert_not_impl!($type, serde::de::DeserializeOwned);
    )+};
}

assert_no_copy_print_or_serialize!(IntroSigner<'static>, OwnIntroQueue<'static>, DeviceAuthKey);

/// The signer holds exactly its two ids and a borrow of the key: no other
/// field, and no key bytes of its own (a `Vec<u8>` or an array would not
/// compile here). The key zeroizes on drop where it is owned, in
/// `pigeon-crypto` (`device_auth_key_is_zeroize_on_drop_heap_storage`).
const _: for<'a> fn(IntroSigner<'a>) -> (AccountId, DeviceId, &'a DeviceAuthKey) =
    |IntroSigner {
         account_id,
         device_id,
         device_key,
     }| (account_id, device_id, device_key);

fn account_id() -> AccountId {
    Account::from_seed_bytes(provisioning_a(), RegistrationId::generate())
        .unwrap()
        .account_id()
        .unwrap()
}

fn device_id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn names(byte: u8) -> IntroBlobNames {
    IntroBlobNames::new(vec![IntroBlobName::new([byte; INTRO_BLOB_NAME_BYTES])]).unwrap()
}

#[test]
fn the_intro_signer_signs_the_read_the_old_call_signed() {
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let public = key.public_key().unwrap();
    let own = OwnIntroQueue::for_test(account_id(), device_id(2), &key);
    let nonce = ChallengeNonce::new([7; 32]);
    let other_nonce = ChallengeNonce::new([8; 32]);

    // Signatures are randomized (`DeviceAuthKey::sign`): the two proofs differ
    // in bytes and are compared by what verifies.
    let old = IntroReadProof::sign(
        &key,
        NODE_PEER_ID,
        own.account_id(),
        own.device_id(),
        &nonce,
    )
    .unwrap();
    let new = own
        .intro_signer()
        .sign_intro_read(NODE_PEER_ID, &nonce)
        .unwrap();

    for proof in [&old, &new] {
        let verify = |peer: &[u8], nonce: &ChallengeNonce, device: DeviceId| {
            proof.verify(&public, peer, own.account_id(), device, nonce)
        };
        assert_eq!(verify(NODE_PEER_ID, &nonce, own.device_id()), Ok(()));
        assert!(
            verify(NODE_PEER_ID, &other_nonce, own.device_id()).is_err(),
            "another nonce"
        );
        assert!(
            verify(b"another node", &nonce, own.device_id()).is_err(),
            "another node"
        );
        assert!(
            verify(NODE_PEER_ID, &nonce, device_id(1)).is_err(),
            "another device"
        );
    }
}

#[test]
fn the_intro_signer_signs_the_confirm_the_old_call_signed() {
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let public = key.public_key().unwrap();
    let own = OwnIntroQueue::for_test(account_id(), device_id(2), &key);
    let nonce = ChallengeNonce::new([7; 32]);
    let other_nonce = ChallengeNonce::new([8; 32]);
    let (signed_names, other_names) = (names(1), names(2));

    let old = IntroConfirmProof::sign(
        &key,
        NODE_PEER_ID,
        own.account_id(),
        own.device_id(),
        &nonce,
        &signed_names,
    )
    .unwrap();
    let new = own
        .intro_signer()
        .sign_intro_confirm(NODE_PEER_ID, &nonce, &signed_names)
        .unwrap();

    for proof in [&old, &new] {
        let verify = |nonce: &ChallengeNonce, names: &IntroBlobNames, device: DeviceId| {
            proof.verify(
                &public,
                NODE_PEER_ID,
                own.account_id(),
                device,
                nonce,
                names,
            )
        };
        assert_eq!(verify(&nonce, &signed_names, own.device_id()), Ok(()));
        assert!(
            verify(&other_nonce, &signed_names, own.device_id()).is_err(),
            "another nonce"
        );
        assert!(
            verify(&nonce, &other_names, own.device_id()).is_err(),
            "other names"
        );
        assert!(
            verify(&nonce, &signed_names, device_id(1)).is_err(),
            "another device"
        );
    }
}

#[test]
fn the_intro_signer_refuses_an_empty_peer_id_for_both_statements() {
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let own = OwnIntroQueue::for_test(account_id(), device_id(1), &key);
    let nonce = ChallengeNonce::new([7; 32]);

    assert!(own.intro_signer().sign_intro_read(b"", &nonce).is_err());
    assert!(
        own.intro_signer()
            .sign_intro_confirm(b"", &nonce, &names(1))
            .is_err()
    );
}
