// SPDX-License-Identifier: AGPL-3.0-only
//! The typed signatures of the device state (ADR 0028 section 2.5.5): each one is made with the
//! key of the state, whose public half the signed statement names or under which it verifies. The
//! key itself never leaves the crate.

use std::sync::Arc;

use pigeon_core::account::Account;
use pigeon_core::frame::FrameError;
use pigeon_core::recovery::recovery_bundle;
use pigeon_core::registration::{
    FirstRecords, PublicationRoom, network_ids, test_support::draw_and_sign,
};
use pigeon_crypto::creation::CreationWitness;
use pigeon_crypto::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::identity_records::device_list::{DeviceStatus, VerifiedDeviceList};
use pigeon_crypto::identity_records::linking_bundle::{
    target::VerifiedLinkingTarget,
    temporary::{TemporaryIdentity, sign_linking_bundle},
};
use pigeon_crypto::intro_confirm_proof::IntroConfirmProof;
use pigeon_crypto::intro_notify_proof::IntroNotifySubscribe;
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_crypto::mothers::provisioning_a;
use pigeon_crypto::network_access_proof::{AccessConnection, NetworkAccessProofError};
use pigeon_crypto::prekeys::generate_static_prekeys_with_registration_id;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::binding::BindingError;
use pigeon_crypto::session::linking::error::ProvisioningError;
use pigeon_crypto::session::linking::initiator::ProvisioningSession;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::directory::{DEVICE_BUNDLE_DOMAIN, DeviceBundle, PREKEY_BATCH_DOMAIN};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_v1::{IntroBlobName, IntroBlobNames};
use pigeon_store::device_state::DeviceState;

use super::support::{device, new_database, real_keys};
use crate::shared::FixedClock;

const NODE: &[u8] = b"node peer id";

/// A state of a fresh profile and the public half of its key.
fn state() -> (tempfile::TempDir, DeviceState, DeviceAuthPublicKey) {
    let (root_key, database_key, _) = real_keys();
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    let state = DeviceState::load_or_create(&database, &root_key).unwrap();
    let public = state.public_key().unwrap();
    (directory, state, public)
}

/// The account of the shared seed A as the first device, with the registration id of `state`.
fn account_of(state: &DeviceState) -> Account {
    Account::from_seed_bytes(provisioning_a(), state.registration_id()).unwrap()
}

/// The first records of the account of `state`, signed with its key.
fn first_records_of(state: &DeviceState, account: &Account) -> FirstRecords {
    let identity = account.identity().unwrap().public_key().unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    state
        .first_records(
            account,
            networks,
            &FixedClock,
            CreationWitness::for_tests(&identity),
        )
        .unwrap()
}

/// The verified first list of the account of `state`, which lists its key.
fn own_list_of(state: &DeviceState, account: &Account) -> VerifiedDeviceList {
    let records = first_records_of(state, account);
    VerifiedDeviceList::verify(&records.device_list, account.keys().unwrap(), None).unwrap()
}

/// Whether `bundle` names `public` as the key that signed it and its signature verifies under it.
fn signed_by(bundle: &DeviceBundle, public: &DeviceAuthPublicKey) -> bool {
    let signature = DeviceAuthSignature::from_bytes(&bundle.signature).unwrap();
    bundle.device_auth_public_key == public.serialize()
        && public
            .verify(DEVICE_BUNDLE_DOMAIN, &bundle.signed_fields(), &signature)
            .is_ok()
}

#[test]
fn the_first_records_list_the_key_of_the_state_and_its_bundle_is_signed_by_it() {
    let (_directory, state, public) = state();
    let account = account_of(&state);

    let records = first_records_of(&state, &account);

    let keys = account.keys().unwrap();
    let list = VerifiedDeviceList::verify(&records.device_list, keys, None).unwrap();
    assert_eq!(
        list.devices().status(&public),
        Some(DeviceStatus::Active(account.device_id()))
    );
    assert!(signed_by(&records.device_bundle, &public));
}

#[test]
fn the_signing_device_of_an_account_signs_its_bundle_with_the_key_of_the_state() {
    let (_directory, state, public) = state();
    let account = account_of(&state);

    let device = state.account_signing_device(&account).unwrap();
    let bundle = recovery_bundle(&device, 2, &FixedClock)
        .unwrap()
        .device_bundle;

    assert!(signed_by(&bundle, &public));
    assert_eq!(bundle.device_id, account.device_id().get());
    assert_eq!(bundle.registration_id, state.registration_id().get());
}

#[test]
fn the_signing_device_of_a_seed_signs_its_bundle_with_the_key_and_the_id_of_the_state() {
    let (_directory, state, public) = state();
    let seed = Seed::from_provisioning(provisioning_a()).unwrap();

    let device = state.seed_signing_device(&seed, device(5)).unwrap();
    let bundle = recovery_bundle(&device, 2, &FixedClock)
        .unwrap()
        .device_bundle;

    assert!(signed_by(&bundle, &public));
    assert_eq!(bundle.device_id, 5);
    assert_eq!(bundle.registration_id, state.registration_id().get());
}

#[test]
fn the_sending_device_takes_records_a_receiver_reads_and_refuses_an_empty_one() {
    let (_directory, state, _public) = state();
    let account = account_of(&state);
    let records = first_records_of(&state, &account);
    let own =
        VerifiedDeviceList::verify(&records.device_list, account.keys().unwrap(), None).unwrap();

    assert!(
        state
            .sending_device(&own, &records.identity_doc, &records.device_list)
            .is_ok()
    );
    assert_eq!(
        state.sending_device(&own, &[], &records.device_list).err(),
        Some(FrameError::EmptyRecord)
    );
}

#[test]
fn the_intro_proofs_verify_under_the_key_of_the_state_and_its_statement_only() {
    let (_directory, state, public) = state();
    let account = account_of(&state);
    let account_id = account.account_id().unwrap();
    let nonce = ChallengeNonce::new([9; 32]);
    let other_nonce = ChallengeNonce::new([8; 32]);
    let names = IntroBlobNames::new(vec![IntroBlobName::new([3; 32])]).unwrap();

    let read: IntroReadProof = state
        .intro_read_proof(NODE, &account_id, device(1), &nonce)
        .unwrap();
    assert_eq!(
        read.verify(&public, NODE, &account_id, device(1), &nonce),
        Ok(())
    );
    assert_eq!(
        read.verify(&public, NODE, &account_id, device(1), &other_nonce),
        Err(MailboxProofError::InvalidSignature)
    );

    let confirm: IntroConfirmProof = state
        .intro_confirm_proof(NODE, &account_id, device(1), &nonce, &names)
        .unwrap();
    assert_eq!(
        confirm.verify(&public, NODE, &account_id, device(1), &nonce, &names),
        Ok(())
    );
    assert_eq!(
        confirm.verify(&public, NODE, &account_id, device(2), &nonce, &names),
        Err(MailboxProofError::InvalidSignature)
    );

    let notify: IntroNotifySubscribe = state
        .intro_notify_subscribe(NODE, &account_id, device(1), &nonce)
        .unwrap();
    assert_eq!(notify.verify(&public, NODE, &nonce), Ok(()));
    assert_eq!(
        notify.verify(&public, NODE, &other_nonce),
        Err(MailboxProofError::InvalidSignature)
    );
}

/// The peer id of an Ed25519 key, in the 38 bytes that a statement takes.
fn peer_id(byte: u8) -> [u8; 38] {
    let mut bytes = [byte; 38];
    bytes[..6].copy_from_slice(&[0x00, 0x24, 0x08, 0x01, 0x12, 0x20]);
    bytes
}

#[test]
fn the_account_proof_is_made_with_the_key_of_the_state_for_its_connection_only() {
    let (_directory, state, public) = state();
    let account_id = account_of(&state).account_id().unwrap();
    let nonce = ChallengeNonce::new([9; 32]);
    let (network, other_network) = (
        NetworkId::new(b"n1".to_vec()).unwrap(),
        NetworkId::new(b"n2".to_vec()).unwrap(),
    );
    let (node, client) = (peer_id(1), peer_id(2));
    let connection = AccessConnection {
        network_id: &network,
        node_peer_id: &node,
        client_peer_id: &client,
    };

    let proof = state
        .network_access_proof(&connection, &account_id, device(1), &nonce)
        .unwrap();

    let proven = connection.verify(&proof).unwrap();
    assert_eq!(*proven.key(), public);
    assert_eq!(proven.account_id(), account_id.as_bytes());
    assert_eq!(proven.device_id(), device(1));
    assert_eq!(proof.nonce, nonce);
    for other in [
        AccessConnection {
            network_id: &other_network,
            ..connection
        },
        AccessConnection {
            node_peer_id: &client,
            ..connection
        },
        AccessConnection {
            client_peer_id: &node,
            ..connection
        },
    ] {
        assert_eq!(
            other.verify(&proof).err(),
            Some(NetworkAccessProofError::InvalidSignature)
        );
    }
}

#[test]
fn the_device_bundle_is_signed_by_the_key_of_the_state() {
    let (_directory, state, public) = state();
    let account = account_of(&state);
    let identity = account.identity().unwrap();
    let (prekeys, _) = generate_static_prekeys_with_registration_id(
        &identity,
        device(2),
        state.registration_id(),
        &FixedClock,
    )
    .unwrap();

    let bundle = state
        .device_bundle(account.keys().unwrap(), 4, &prekeys)
        .unwrap();

    assert!(signed_by(&bundle, &public));
    assert_eq!(bundle.version, 4);
}

#[test]
fn the_batch_signer_signs_a_batch_for_the_node_with_the_key_of_the_state() {
    let (_directory, state, public) = state();
    let account = account_of(&state);
    let account_id = account.account_id().unwrap();

    let signer = state.batch_signer(&account_id, device(3));
    let (batch, _) = draw_and_sign(
        &signer,
        NODE,
        1,
        &[],
        PublicationRoom::check(0, 1).unwrap(),
        &|_| false,
    )
    .unwrap();

    let signature = DeviceAuthSignature::from_bytes(&batch.signature).unwrap();
    assert_eq!(batch.device_id, 3);
    assert_eq!(
        public.verify(
            PREKEY_BATCH_DOMAIN,
            &batch.signed_fields(NODE).unwrap(),
            &signature
        ),
        Ok(())
    );
    assert_eq!(
        public.verify(
            PREKEY_BATCH_DOMAIN,
            &batch.signed_fields(b"another node").unwrap(),
            &signature
        ),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn a_provisioning_is_bound_only_when_the_own_list_lists_the_key_of_the_state() {
    let (_other_directory, other, _other_public) = state();
    let (_directory, state, _public) = state();
    let account = account_of(&state);
    let own = own_list_of(&state, &account);
    let listing_another_key = own_list_of(&other, &account);
    let temporary = TemporaryIdentity::generate(&FixedClock).unwrap();
    let bundle = sign_linking_bundle(&temporary, 1_700_000_000_000).unwrap();
    let target = VerifiedLinkingTarget::from_verified_bundle(&bundle).unwrap();
    let start = || {
        ProvisioningSession::start(
            &account.identity().unwrap(),
            account.keys().unwrap(),
            account.device_id(),
            RegistrationId::generate(),
            &target,
            Arc::new(FixedClock),
        )
        .unwrap()
    };

    let mut refused = start();
    assert!(matches!(
        state.bind_provisioning(&mut refused, &listing_another_key),
        Err(ProvisioningError::Binding(BindingError::OwnDeviceNotActive))
    ));
    let mut bound = start();
    assert!(state.bind_provisioning(&mut bound, &own).is_ok());
}
