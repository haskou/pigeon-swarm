// SPDX-License-Identifier: AGPL-3.0-only
//! A device leaves its account on its own say-so (ADR 0027 sections 2.3 and
//! 2.4; card PS-804): the own-key revocation behind the gate for an active and
//! a standby device, the removed device that signs and sends nothing, and the
//! deletion of the profile.

use std::{future::Future, sync::Arc};

use pigeon_core::{account::Account, contact::ContactCard, inbox::Inbox};
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey,
    registration_id::RegistrationId,
    seed::Seed,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{identity_records::NetworkId, mailbox::MailboxId};

use super::OwnExitError;
use crate::{
    error::{SdkError, TransportError},
    mailbox_vault::{MailboxVault, SharedVault},
    messenger::Messenger,
    port::{NodeConnector, OutboundNode, OwnMailboxNode},
    profile::{
        AuthorizationError, UserAuthorization,
        own_observation::tests::{Scene, device, new_key},
    },
    revocation::RevocationError,
};

const OTHER_SEED: &[u8; 64] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

fn authorization(scene: &Scene) -> UserAuthorization {
    UserAuthorization::for_test(&scene.profile.stored_account().unwrap())
}

fn key_larger_than(key: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = new_key();
        if candidate.serialize() > key.serialize() {
            return candidate;
        }
    }
}

/// A scene whose own id is held by a larger key in the list the caller holds:
/// the own key is standby.
fn standby() -> (Scene, DeviceSet) {
    let scene = Scene::new();
    scene.baseline();
    let mut listed = DeviceSet::new();
    listed
        .add(scene.own_id(), key_larger_than(&scene.own_key()))
        .unwrap();
    (scene, listed)
}

fn revoked_own_key_in(scene: &Scene, bytes: &[u8]) -> bool {
    let list = VerifiedDeviceList::verify(bytes, &scene.keys(), None).unwrap();
    matches!(
        list.devices().status(&scene.own_key()),
        Some(DeviceStatus::Revoked(_))
    )
}

#[test]
fn a_standby_device_signs_the_revocation_of_its_own_key() {
    let (scene, listed) = standby();

    let signed = scene
        .profile
        .sign_own_key_revocation(authorization(&scene), &listed, 1)
        .unwrap();

    assert!(revoked_own_key_in(&scene, &signed.bytes));
    assert_eq!(signed.version, 2);
}

#[test]
fn an_active_device_signs_the_revocation_of_its_own_key_above_the_kept_version() {
    let scene = Scene::new();
    scene.baseline();

    let signed = scene
        .profile
        .sign_own_key_revocation(authorization(&scene), &DeviceSet::new(), 0)
        .unwrap();

    assert!(revoked_own_key_in(&scene, &signed.bytes));
    assert_eq!(signed.version, 2, "the kept list is version 1");
}

#[test]
fn a_removed_device_signs_no_revocation() {
    let scene = Scene::new();
    scene.baseline();
    let mut listed = scene.first_devices();
    listed.revoke(&scene.own_key()).unwrap();

    let refused = scene
        .profile
        .sign_own_key_revocation(authorization(&scene), &listed, 1)
        .err();

    assert!(matches!(
        refused,
        Some(OwnExitError::Refused(SdkError::OwnDeviceRemoved))
    ));
}

#[test]
fn the_confirmation_of_another_account_signs_no_own_key_revocation() {
    let (scene, listed) = standby();
    let stranger = Account::for_device(
        Seed::from_provisioning(OTHER_SEED).unwrap(),
        scene.own_id(),
        RegistrationId::generate(),
    );

    let refused = scene
        .profile
        .sign_own_key_revocation(UserAuthorization::for_test(&stranger), &listed, 1)
        .err();

    assert!(matches!(
        refused,
        Some(OwnExitError::Revocation(RevocationError::Authorization(
            AuthorizationError::ForAnotherDevice
        )))
    ));
}

#[test]
fn deleting_this_device_profile_removes_the_database_and_the_key_file() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    let key_file = path.with_extension("db.rootkey");
    assert!(path.exists() && key_file.exists());
    let Scene {
        profile, directory, ..
    } = scene;

    profile.delete_this_device_profile(authorization).unwrap();

    assert!(!path.exists(), "the database is gone");
    assert!(!key_file.exists(), "the key file is gone");
    drop(directory);
}

/// Card PS-865 finding E6: the deletion takes the locator of every kind too
/// (here the stray locators of a T0 and a T1 kind a crashed kind change left),
/// and leaves only the lock sidecar, which is never removed.
#[test]
fn deleting_this_device_profile_leaves_no_locator_and_only_the_lock_sidecar() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    for kind in ["01", "10"] {
        std::fs::write(
            path.with_extension(format!("db.locator-{kind}")),
            b"left by a crash",
        )
        .unwrap();
    }
    let Scene {
        profile, directory, ..
    } = scene;

    profile.delete_this_device_profile(authorization).unwrap();

    let mut left: Vec<String> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["profile.db.lock"]);
}

#[test]
fn deleting_with_the_confirmation_of_another_account_removes_nothing() {
    let scene = Scene::new();
    scene.baseline();
    let stranger = Account::for_device(
        Seed::from_provisioning(OTHER_SEED).unwrap(),
        scene.own_id(),
        RegistrationId::generate(),
    );
    let path = scene.path.clone();
    let Scene {
        profile, directory, ..
    } = scene;

    let refused = profile
        .delete_this_device_profile(UserAuthorization::for_test(&stranger))
        .err();

    assert!(matches!(refused, Some(OwnExitError::Revocation(_))));
    assert!(path.exists(), "the profile stays");
    drop(directory);
}

#[test]
fn a_device_that_was_removed_refuses_to_send_and_an_active_one_does_not() {
    let scene = Scene::new();
    scene.baseline();
    assert_eq!(scene.profile.refuse_when_removed(), Ok(()));
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();

    assert_eq!(
        scene.profile.refuse_when_removed(),
        Err(SdkError::OwnDeviceRemoved)
    );
}

/// A connector that opens nothing: a send that reaches it was not refused.
struct NoConnections;

struct NoOwn;

struct NoOutbound;

impl OwnMailboxNode for NoOwn {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

impl OutboundNode for NoOutbound {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &MailboxWriteKey,
        _timestamp_ms: u64,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

impl NodeConnector for NoConnections {
    type Own = NoOwn;
    type Outbound = NoOutbound;

    fn connect_own(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<NoOwn, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn connect_outbound(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<NoOutbound, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

#[tokio::test]
async fn a_messenger_over_the_profile_of_a_removed_device_sends_nothing() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    let clock = Arc::new(SystemClock);
    let account = scene.profile.stored_account().unwrap();
    let other = Account::from_seed_bytes(OTHER_SEED, RegistrationId::generate()).unwrap();
    let (_inbox, bundle) = Inbox::publish(
        &other,
        Arc::clone(&clock) as Arc<dyn pigeon_crypto::clock::Clock>,
    )
    .unwrap();
    let mailbox = scene
        .profile
        .create(&NetworkId::new(b"public".to_vec()).unwrap(), clock.as_ref())
        .unwrap();
    let card = ContactCard::new("/node".to_owned(), mailbox.mailbox_id(), bundle).unwrap();
    let messenger = Messenger::new(
        NoConnections,
        account,
        SharedVault::new(scene.profile),
        clock,
    );

    let sent = messenger.send(&card, b"hello", mailbox.write_key()).await;

    assert_eq!(sent, Err(SdkError::OwnDeviceRemoved));
}

#[tokio::test]
async fn a_messenger_over_the_profile_of_a_removed_device_registers_no_inbox() {
    let scene = Scene::new();
    scene.remove_this_device();
    let clock = Arc::new(SystemClock);
    let account = scene.profile.stored_account().unwrap();
    let messenger = Messenger::new(
        NoConnections,
        account,
        SharedVault::new(scene.profile),
        clock,
    );
    let roles = crate::node_roles::NodeRoles::choose(&["/node".to_owned()]).unwrap();

    let published = messenger
        .publish_inbox(&NetworkId::new(b"public".to_vec()).unwrap(), &roles)
        .await;

    assert!(matches!(published, Err(SdkError::OwnDeviceRemoved)));
}

#[test]
fn a_removed_device_refuses_to_link_and_to_revoke_even_when_the_lists_still_list_it() {
    let scene = Scene::new();
    scene.remove_this_device();
    let account_id = scene.account_id();
    let first =
        VerifiedDeviceList::verify(&scene.list(1, &scene.first_devices()), &scene.keys(), None)
            .unwrap();

    assert_eq!(
        scene
            .profile
            .refuse_linking_unless_active(&account_id, &[&first]),
        Err(SdkError::OwnDeviceRemoved)
    );
    assert_eq!(
        scene
            .profile
            .refuse_revoking_unless_allowed(&account_id, &[&first], &new_key()),
        Err(SdkError::OwnDeviceRemoved)
    );
}

#[test]
fn a_removed_device_signs_no_revocation_of_its_own_key_even_when_the_lists_still_list_it() {
    let scene = Scene::new();
    scene.remove_this_device();

    let refused = scene
        .profile
        .sign_own_key_revocation(authorization(&scene), &scene.first_devices(), 1)
        .err();

    assert!(matches!(
        refused,
        Some(OwnExitError::Refused(SdkError::OwnDeviceRemoved))
    ));
}
