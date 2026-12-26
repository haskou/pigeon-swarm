// SPDX-License-Identifier: AGPL-3.0-only
//! A revocation needs both signatures of the account (spec section 3.12.6): a
//! `DeviceList` v+1 that revokes a device with a valid `XEdDSA` signature and
//! a wrong ML-DSA-87 signature is refused by a real `pigeon-node` binary and
//! by a contact, so the classical identity key alone cannot revoke a device
//! (spec section 3.13.7: the `AccountId` commits to both keys). The same list
//! signed by both keys is taken by both, which proves the refusal is the
//! signature's (ADR 0021 section 2.6). Real seeds of the shared mothers of
//! `pigeon-crypto`, real signatures, a real `SQLCipher` profile at the test
//! cost.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::ids::{sdk_account, sdk_device};
use pigeon_core::account::Account;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
    },
    mothers,
    registration_id::RegistrationId,
};
use pigeon_proto::directory::ErrorCode as DirectoryErrorCode;
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::RecordKind;
use pigeon_sdk::{
    Profile,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    port::DirectoryConnector,
};

use crate::support::{self, node_process::NodeProcess};
use pigeon_sdk::{ReconcileError, Reconciled, RevocationError, Revoked};

mod counterexamples;
mod kept;
mod queued_copies;
mod scene;

const NETWORK: &[u8] = b"public";
const PASSWORD: &[u8] = b"revocation signatures test password";

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

fn new_key() -> DeviceAuthPublicKey {
    mothers::device_auth_public_key()
}

/// Asserts what the node serves: its `version`, the keys it lists `active` and the keys it lists
/// `revoked`.
fn assert_served(
    served: &VerifiedDeviceList,
    version: u64,
    active: &[&DeviceAuthPublicKey],
    revoked: &[&DeviceAuthPublicKey],
) {
    assert_eq!(served.version(), version, "the version the node serves");
    for key in active {
        assert!(
            matches!(served.devices().status(key), Some(DeviceStatus::Active(_))),
            "the node serves the key as active"
        );
    }
    for key in revoked {
        assert!(
            matches!(served.devices().status(key), Some(DeviceStatus::Revoked(_))),
            "the node serves the key as revoked"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_signed_by_the_classical_key_alone_is_refused_by_a_contact_and_a_real_node() {
    let (_node, address) = NodeProcess::identities();
    // Test account A, whose devices 1 and 2 are listed in version 1.
    let account =
        Account::from_seed_bytes(mothers::provisioning_a(), RegistrationId::generate()).unwrap();
    let account_id = sdk_account(&account);
    let (identity, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
    let doc = RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .identity_doc(1, vec![NetworkId::new(NETWORK.to_vec()).unwrap()], None)
        .unwrap();
    let mut listed = DeviceSet::new();
    listed.add(device(1), new_key()).unwrap();
    let second = new_key();
    listed.add(device(2), second).unwrap();
    let first_list = support::signed_device_list(&account, 1, &listed);
    let mut revoking = listed.clone();
    revoking.revoke(&second).unwrap();
    // Version 2 revokes device 2: the `XEdDSA` signature is the account's, the
    // ML-DSA-87 signature is made by the key of test account B.
    let foreign_pq =
        Account::from_seed_bytes(mothers::provisioning_b(), RegistrationId::generate())
            .unwrap()
            .identity_pq()
            .unwrap();
    let forged = RecordSigner::conflicting_device_list_for_tests(
        &identity,
        account.keys().unwrap(),
        &foreign_pq,
        2,
        &revoking,
    )
    .unwrap();
    let sender = support::TestSender::new();
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), &address)
            .await
            .unwrap(),
    );
    directory
        .publish_record(RecordKind::IdentityDoc, doc.clone(), sender.permit())
        .await
        .unwrap();
    directory
        .publish_record(RecordKind::DeviceList, first_list.clone(), sender.permit())
        .await
        .unwrap();
    let folder = tempfile::tempdir().unwrap();
    let contact = Profile::open_or_create_in(
        &folder.path().join("profile.db"),
        PASSWORD,
        mothers::provisioning_c(),
        &support::test_cost_environment(),
    )
    .unwrap();
    contact
        .accept_contact(&account_id, &doc, &first_list)
        .unwrap();

    let at_the_node = directory
        .publish_record(RecordKind::DeviceList, forged.clone(), sender.permit())
        .await;
    let at_the_contact = contact.accept_contact(&account_id, &doc, &forged);

    assert!(
        matches!(
            at_the_node,
            Err(TransportError::DirectoryRefused {
                code: DirectoryErrorCode::Invalid,
                current: None
            })
        ),
        "the node refused it as invalid, got {at_the_node:?}"
    );
    let served = directory
        .fetch_device_list(*account_id.as_bytes())
        .await
        .unwrap();
    assert!(served.is(&first_list), "the node still serves version 1");
    assert_eq!(
        at_the_contact.err(),
        Some(SdkError::from(RecordError::InvalidSignature)),
        "the contact refused the forged list for its signature"
    );
    let held = contact.contact(&account_id).unwrap().unwrap();
    assert_eq!(held.device_list().version(), 1);
    assert!(
        held.device_list()
            .active_device(sdk_device(device(2)))
            .is_some()
    );

    // The control: the same revocation signed by both keys of the account.
    let genuine = support::signed_device_list(&account, 2, &revoking);
    let version = directory
        .publish_record(RecordKind::DeviceList, genuine.clone(), sender.permit())
        .await
        .unwrap();
    let learned = contact.accept_contact(&account_id, &doc, &genuine).unwrap();
    assert_eq!(version, 2);
    assert!(
        learned
            .device_list()
            .active_device(sdk_device(device(2)))
            .is_none()
    );
}

/// The error of `result`, asserting that it is one (a failed test is an assertion,
/// not a panic of `unwrap`).
fn error_of<T: std::fmt::Debug, E: std::fmt::Debug>(result: Result<T, E>, what: &str) -> E {
    assert!(result.is_err(), "{what}: expected an error, got {result:?}");
    result.err().unwrap()
}

/// The version and the `published` flag of a revocation, when it succeeded.
fn revoked_as(result: &Result<Revoked, RevocationError>) -> Option<(u64, bool)> {
    result
        .as_ref()
        .ok()
        .map(|revoked| (revoked.version, revoked.published))
}

/// The version and the `published` flag of a reconcile, when it succeeded.
fn reconciled_as(result: &Result<Reconciled, ReconcileError>) -> Option<(u64, bool)> {
    result
        .as_ref()
        .ok()
        .map(|reconciled| (reconciled.version, reconciled.published))
}
