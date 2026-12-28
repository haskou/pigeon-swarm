// SPDX-License-Identifier: AGPL-3.0-only
//! The holders H2 and H3 of ADR 0028 section 2.5.5 for the three values that
//! sign. `PermittedSigner`, `IntroSigner` and `AccessSigner` leak and copy nothing, hold exactly
//! the signer and the two ids of one profile (`AccessSigner` its network too), and every method that signs takes
//! the value itself, so one refusal covers one signature. The compiler answers.

use std::fmt;

use pigeon_core::{
    account::Account,
    error::CoreError,
    outbound::{OutboundConversation, SendingDevice},
    payload::{OutgoingPayload, SizeClass},
    recovery::RecoveryBundle,
    registration::{DrawnPrekeys, FirstRecords},
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    creation::CreationWitness,
    device::DeviceId,
    error::DirectoryError,
    identity_records::{AccountKeys, device_list::VerifiedDeviceList},
    intro_confirm_proof::IntroConfirmProof,
    intro_notify_proof::IntroNotifySubscribe,
    intro_read_proof::IntroReadProof,
    mailbox_proof::MailboxProofError,
    network_access_proof::NetworkAccessProofError,
    prekeys::{PrivateOneTimePrekeys, PrivatePrekeys, PublicBundle},
    seed::Seed,
    session::linking::{
        error::ProvisioningError,
        initiator::{PendingProvisioning, ProvisioningSession},
    },
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    directory::{DeviceBundle, PrekeyBatch, ProveAccess},
    identity_records::NetworkId,
    mailbox_v1::{IntroBlobName, IntroBlobNames, limits::INTRO_BLOB_NAME_BYTES},
};

use super::super::{AccessSigner, BatchOrder, DeviceSigner, IntroSigner, PermittedSigner};
use crate::{
    error::SdkError,
    port::OwnIntroQueue,
    profile::{
        Profile, devices::own_observation::tests::Scene, devices::own_records::PublishedRecords,
    },
    test_type_probes::assert_not_impl,
};

const NODE_PEER_ID: &[u8] = b"the peer id the handshake proved";

/// The seven traits that would print, store or copy a signer.
macro_rules! assert_leaks_and_copies_nothing {
    ($($type:ty),+ $(,)?) => {$(
        assert_not_impl!($type, fmt::Debug);
        assert_not_impl!($type, fmt::Display);
        assert_not_impl!($type, serde::Serialize);
        assert_not_impl!($type, serde::Deserialize<'static>);
        assert_not_impl!($type, Clone);
        assert_not_impl!($type, Copy);
        assert_not_impl!($type, Default);
    )+};
}

#[test]
fn the_values_that_sign_implement_no_print_copy_serialize_or_default() {
    assert_leaks_and_copies_nothing!(
        PermittedSigner<'static>,
        IntroSigner<'static>,
        AccessSigner<'static>,
        SendingDevice<'static>,
    );
}

/// Destructuring without `..`: a new field, another field type, or a key held
/// in place of the signer does not compile.
#[test]
fn the_values_that_sign_hold_exactly_the_signer_and_the_ids_of_one_profile() {
    const _: for<'a> fn(PermittedSigner<'a>) -> (&'a DeviceSigner, AccountId, DeviceId) =
        |PermittedSigner {
             signer,
             account_id,
             device_id,
         }| (signer, account_id, device_id);
    const _: for<'a> fn(IntroSigner<'a>) -> (&'a DeviceSigner, AccountId, DeviceId) =
        |IntroSigner {
             signer,
             account_id,
             device_id,
         }| (signer, account_id, device_id);
    const _: for<'a> fn(AccessSigner<'a>) -> (&'a DeviceSigner, AccountId, DeviceId, NetworkId) =
        |AccessSigner {
             signer,
             account_id,
             device_id,
             network,
         }| (signer, account_id, device_id, network);
}

/// One pin for each method that signs, and one for the only way to get a
/// signer. A method that borrows the signer, or that takes a key, an id or
/// bytes to sign, does not coerce. The lifetime of the signer is a parameter of
/// its `impl`, so the pins are inside a function that names it.
#[expect(
    clippy::type_complexity,
    clippy::extra_unused_lifetimes,
    reason = "each binding is a pin the compiler checks, written as the signature it pins; the lifetimes are used by those signatures"
)]
fn signature_pins<'a, 's>() {
    let _: fn(&'a Profile) -> Result<PermittedSigner<'a>, SdkError> = Profile::permitted_signer;
    let _: fn(
        PermittedSigner<'a>,
        &AccountKeys,
        u64,
        &PublicBundle,
    ) -> Result<DeviceBundle, DirectoryError> = PermittedSigner::device_bundle;
    let _: fn(
        PermittedSigner<'a>,
        &Account,
        Vec<NetworkId>,
        &dyn Clock,
        CreationWitness,
    ) -> Result<FirstRecords, CoreError> = PermittedSigner::first_records;
    let _: fn(PermittedSigner<'a>, &Account, u64, &dyn Clock) -> Result<RecoveryBundle, CoreError> =
        PermittedSigner::recovery_bundle;
    let _: fn(PermittedSigner<'a>, &Seed, u64, &dyn Clock) -> Result<RecoveryBundle, CoreError> =
        PermittedSigner::linked_device_bundle;
    let _: fn(
        PermittedSigner<'a>,
        BatchOrder<'_>,
        DrawnPrekeys,
    ) -> Result<(PrekeyBatch, PrivateOneTimePrekeys), CoreError> = PermittedSigner::prekey_batch;
    let _: fn(
        PermittedSigner<'a>,
        &[u8],
        u64,
        DrawnPrekeys,
        &mut PrivatePrekeys,
    ) -> Result<PrekeyBatch, CoreError> = PermittedSigner::sign_drawn_prekeys;
    let _: fn(
        PermittedSigner<'a>,
        &mut OutboundConversation,
        &OutgoingPayload<'_>,
        SizeClass,
        &PublishedRecords,
    ) -> Result<Vec<u8>, SdkError> = PermittedSigner::seal_from_device;
    let _: fn(
        PermittedSigner<'a>,
        &'s mut ProvisioningSession,
        &VerifiedDeviceList,
    ) -> Result<PendingProvisioning<'s>, ProvisioningError> = PermittedSigner::bind_provisioning;
    let _: fn(PermittedSigner<'a>) -> IntroSigner<'a> = PermittedSigner::intro_signer;
    let _: fn(PermittedSigner<'a>, NetworkId) -> AccessSigner<'a> = PermittedSigner::access_signer;
    let _: fn(
        AccessSigner<'a>,
        &[u8],
        &[u8],
        &ChallengeNonce,
    ) -> Result<ProveAccess, NetworkAccessProofError> = AccessSigner::sign;
    let _: fn(
        IntroSigner<'a>,
        &[u8],
        &ChallengeNonce,
    ) -> Result<IntroReadProof, MailboxProofError> = IntroSigner::sign_intro_read;
    let _: fn(
        IntroSigner<'a>,
        &[u8],
        &ChallengeNonce,
    ) -> Result<IntroNotifySubscribe, MailboxProofError> = IntroSigner::sign_intro_notify;
    let _: fn(
        IntroSigner<'a>,
        &[u8],
        &ChallengeNonce,
        &IntroBlobNames,
    ) -> Result<IntroConfirmProof, MailboxProofError> = IntroSigner::sign_intro_confirm;
}

#[test]
fn every_method_that_signs_takes_the_signer_by_value() {
    signature_pins();
}

/// The one constructor refuses a removed device and serves a listed one.
#[test]
fn permitted_signer_is_not_made_for_a_removed_device() {
    let scene = Scene::new();
    assert!(scene.profile.permitted_signer().is_ok());

    scene.remove_this_device();

    assert_eq!(
        scene.profile.permitted_signer().err(),
        Some(SdkError::OwnDeviceRemoved)
    );
}

#[test]
fn intro_proofs_sign_nothing_for_a_removed_device() {
    let scene = Scene::new();
    assert!(scene.profile.intro_signer_for_test().is_ok());

    scene.remove_this_device();

    assert_eq!(
        scene.profile.intro_signer_for_test().err(),
        Some(SdkError::OwnDeviceRemoved)
    );
}

#[test]
fn the_intro_signer_and_the_intro_queue_of_one_profile_name_the_same_device() {
    let scene = Scene::new();
    let queue = OwnIntroQueue::of(&scene.profile);

    let signer = scene.profile.permitted_signer().unwrap().intro_signer();

    assert_eq!(signer.account_id, *queue.account_id());
    assert_eq!(signer.device_id, queue.device_id());
    assert_eq!(signer.account_id, scene.account_id());
    assert_eq!(signer.device_id, scene.own_id());
}

#[test]
fn the_intro_proofs_verify_under_the_public_key_of_the_profile_only() {
    let scene = Scene::new();
    let (account, device) = (scene.account_id(), scene.own_id());
    let (own, other) = (
        scene.own_key(),
        pigeon_crypto::mothers::device_auth_public_key(),
    );
    let nonce = ChallengeNonce::new([7; 32]);
    let names = IntroBlobNames::new(vec![IntroBlobName::new([1; INTRO_BLOB_NAME_BYTES])]).unwrap();
    let signer = || scene.profile.permitted_signer().unwrap().intro_signer();

    let read = signer().sign_intro_read(NODE_PEER_ID, &nonce).unwrap();
    let confirm = signer()
        .sign_intro_confirm(NODE_PEER_ID, &nonce, &names)
        .unwrap();

    assert_eq!(
        read.verify(&own, NODE_PEER_ID, &account, device, &nonce),
        Ok(())
    );
    assert_eq!(
        read.verify(&other, NODE_PEER_ID, &account, device, &nonce),
        Err(MailboxProofError::InvalidSignature)
    );
    let notify = signer().sign_intro_notify(NODE_PEER_ID, &nonce).unwrap();
    assert_eq!(notify.verify(&own, NODE_PEER_ID, &nonce), Ok(()));
    assert_eq!(
        notify.verify(&other, NODE_PEER_ID, &nonce),
        Err(MailboxProofError::InvalidSignature)
    );
    assert_eq!(
        confirm.verify(&own, NODE_PEER_ID, &account, device, &nonce, &names),
        Ok(())
    );
    assert_eq!(
        confirm.verify(&other, NODE_PEER_ID, &account, device, &nonce, &names),
        Err(MailboxProofError::InvalidSignature)
    );
}
