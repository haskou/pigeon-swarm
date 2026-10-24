// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the identity creation and publication use cases, over a directory
//! double that replaces the transport only: seeds, keys and records are real.

use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::registration::FIRST_VERSION;
use pigeon_crypto::{
    creation::GROUP_LEN,
    device_bundle::VerifiedDeviceBundle,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    prekey_batch::VerifiedPrekeyBatch,
};
use pigeon_net::directory::DirectoryRequest;

use super::*;
use pigeon_net::directory::{DirectoryResponse, ErrorCode as DirectoryErrorCode};

use crate::scripted::{MemoryDirectory, ScriptedNode};

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn request(prekeys: usize) -> PublishRequest {
    PublishRequest {
        node_address: "unused: the double needs no address".to_owned(),
        networks: vec![b"public".to_vec()],
        one_time_prekeys: prekeys,
    }
}

const PASSWORD: &str = "identity test password";

/// Serializes the 256 MiB Argon2 matrices across test processes (the same
/// lock file as `pigeon-crypto`'s tests, handbook "Toolchain").
fn exclusive_memory_lock() -> File {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

/// A confirmed identity with its profile in a temporary directory, and the
/// seed text: the test copies the displayed text only to answer the
/// confirmation, which is what a user does with the screen, and to open the
/// profile again.
struct Created {
    directory: tempfile::TempDir,
    seed: String,
    identity: DeviceIdentity,
}

impl Created {
    fn database_path(&self) -> std::path::PathBuf {
        self.directory.path().join("profile.db")
    }
}

fn created_identity() -> Created {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let (answer, seed) = pending
        .expose_for_display(|text| {
            (
                text[group * GROUP_LEN..(group + 1) * GROUP_LEN].to_owned(),
                text.to_owned(),
            )
        })
        .unwrap();
    let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
        panic!("the asked group was refused");
    };
    let directory = tempfile::tempdir().unwrap();
    let _lock = exclusive_memory_lock();
    let identity = confirmed
        .open_profile(&directory.path().join("profile.db"), PASSWORD.as_bytes())
        .unwrap();
    Created {
        directory,
        seed,
        identity,
    }
}

/// The ids of the one-time prekeys in the batch that `requests` carries.
fn published_prekey_ids(requests: &[DirectoryRequest]) -> BTreeSet<u32> {
    requests
        .iter()
        .filter_map(|request| match request {
            DirectoryRequest::PublishPrekeys(batch) => Some(batch),
            _ => None,
        })
        .flat_map(|batch| batch.one_time_prekeys.iter().map(|key| key.id))
        .collect()
}

#[test]
fn the_seed_is_shown_once() {
    let mut pending = begin_identity().unwrap();
    pending.expose_for_display(|_| ()).unwrap();
    let second = pending.expose_for_display(|_| ());
    assert!(matches!(second, Err(SdkError::SeedAlreadyDisplayed(_))));
}

#[test]
fn a_seed_that_was_never_shown_cannot_be_confirmed() {
    let pending = begin_identity().unwrap();
    let result = pending.confirm("abcd");
    assert!(matches!(
        result,
        Err(SdkError::SeedConfirmation(ConfirmError::NotDisplayed))
    ));
}

#[test]
fn a_wrong_group_discards_the_seed() {
    let mut pending = begin_identity().unwrap();
    pending.expose_for_display(|_| ()).unwrap();
    // Four characters that no seed group can be: the seed alphabet has no `!`.
    let result = pending.confirm("!!!!").unwrap();
    assert!(matches!(result, Confirmation::WrongAnswer));
}

#[test]
fn the_asked_group_confirms_the_seed() {
    let created = created_identity();
    let identity = &created.identity;
    assert_eq!(identity.account_id().unwrap().len(), 32);
}

#[test]
fn two_new_identities_are_two_accounts() {
    let (first, second) = (created_identity(), created_identity());
    assert_ne!(
        first.identity.account_id().unwrap(),
        second.identity.account_id().unwrap()
    );
}

#[tokio::test]
async fn the_records_are_published_in_the_order_a_node_accepts_them() {
    let created = created_identity();
    let identity = &created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    identity
        .publish_through(&mut directory, &request(5), &TestClock)
        .await
        .unwrap();

    let kinds: Vec<&str> = directory
        .into_node()
        .requests
        .iter()
        .map(|request| match request {
            DirectoryRequest::PublishRecord {
                kind: RecordKind::IdentityDoc,
                ..
            } => "identity-doc",
            DirectoryRequest::PublishRecord {
                kind: RecordKind::DeviceList,
                ..
            } => "device-list",
            DirectoryRequest::PublishBundle(_) => "bundle",
            DirectoryRequest::PublishPrekeys(_) => "prekeys",
            DirectoryRequest::FetchRecord { .. } => "read-back",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "identity-doc",
            "device-list",
            "bundle",
            "prekeys",
            "read-back",
            "read-back"
        ]
    );
}

#[tokio::test]
async fn what_is_published_verifies_under_the_keys_of_the_new_account() {
    let created = created_identity();
    let identity = &created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    let published = identity
        .publish_through(&mut directory, &request(5), &TestClock)
        .await
        .unwrap();
    assert_eq!(published.one_time_prekeys_stored, 5);
    assert_eq!(published.one_time_prekeys_rejected, 0);

    let node = directory.into_node();
    let [
        DirectoryRequest::PublishRecord { record: doc, .. },
        DirectoryRequest::PublishRecord { record: list, .. },
        DirectoryRequest::PublishBundle(bundle),
        DirectoryRequest::PublishPrekeys(batch),
        ..,
    ] = node.requests.as_slice()
    else {
        panic!("unexpected requests: {:?}", node.requests);
    };
    let account_id = identity.account.account_id().unwrap();
    assert_eq!(*account_id.as_bytes(), published.account_id);

    let doc = VerifiedIdentityDoc::verify(doc, &account_id, None, None).unwrap();
    assert_eq!(doc.version(), FIRST_VERSION);
    let list = VerifiedDeviceList::verify(list, doc.keys(), None).unwrap();
    let device = list
        .active_device(pigeon_crypto::device::DeviceId::new(1).unwrap())
        .unwrap();
    VerifiedDeviceBundle::verify(bundle, doc.keys(), &device).unwrap();
    let signed =
        VerifiedPrekeyBatch::verify_signature(batch, b"memory directory", &device).unwrap();
    assert_eq!(
        signed.check_key_forms().unwrap().one_time_prekeys().len(),
        5
    );
}

#[tokio::test]
async fn a_node_that_does_not_serve_the_records_back_is_an_error() {
    let created = created_identity();
    let identity = &created.identity;
    let mut node = MemoryDirectory::default();
    node.serve_altered_records = true;
    let mut directory = DirectoryClient::new(node);
    let result = identity
        .publish_through(&mut directory, &request(1), &TestClock)
        .await;
    assert!(matches!(result, Err(SdkError::NotServedBack)));
}

#[tokio::test]
async fn more_prekeys_than_one_batch_holds_publish_nothing() {
    let created = created_identity();
    let identity = &created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    let result = identity
        .publish_through(&mut directory, &request(101), &TestClock)
        .await;
    assert!(matches!(result, Err(SdkError::Core(_))));
    assert_eq!(
        directory.into_node().requests,
        Vec::<DirectoryRequest>::new()
    );
}

#[tokio::test]
async fn an_empty_network_id_publishes_nothing() {
    let created = created_identity();
    let identity = &created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    let bad = PublishRequest {
        networks: vec![Vec::new()],
        ..request(1)
    };
    let result = identity
        .publish_through(&mut directory, &bad, &TestClock)
        .await;
    assert!(matches!(result, Err(SdkError::Core(_))));
    assert_eq!(
        directory.into_node().requests,
        Vec::<DirectoryRequest>::new()
    );
}

#[tokio::test]
async fn the_published_device_key_and_registration_id_are_the_ones_the_profile_keeps() {
    let created = created_identity();
    let identity = &created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    identity
        .publish_through(&mut directory, &request(1), &TestClock)
        .await
        .unwrap();

    let node = directory.into_node();
    let [
        DirectoryRequest::PublishRecord { record: doc, .. },
        DirectoryRequest::PublishRecord { record: list, .. },
        DirectoryRequest::PublishBundle(bundle),
        ..,
    ] = node.requests.as_slice()
    else {
        panic!("unexpected requests: {:?}", node.requests);
    };
    let doc = VerifiedIdentityDoc::verify(doc, &identity.account.account_id().unwrap(), None, None)
        .unwrap();
    let list = VerifiedDeviceList::verify(list, doc.keys(), None).unwrap();
    let device = list
        .active_device(pigeon_crypto::device::DeviceId::new(1).unwrap())
        .unwrap();
    let kept = identity.profile.device();
    assert_eq!(*device.key(), kept.auth_key().public_key().unwrap());
    assert_eq!(bundle.registration_id, kept.registration_id().get());
}

#[tokio::test]
async fn the_ids_of_the_published_batch_are_used_ids_of_the_profile_after_a_restart() {
    let created = created_identity();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    created
        .identity
        .publish_through(&mut directory, &request(25), &TestClock)
        .await
        .unwrap();
    let published = published_prekey_ids(&directory.into_node().requests);
    assert_eq!(published.len(), 25);

    // The profile is opened again from disk, the way the next run does.
    let reopened = {
        let _lock = exclusive_memory_lock();
        Profile::open_or_create(
            &created.database_path(),
            PASSWORD.as_bytes(),
            created.seed.as_bytes(),
        )
        .unwrap()
    };
    let used = reopened.used_prekey_ids().unwrap();
    assert_eq!(used.len(), 25);
    assert!(published.iter().all(|id| used.contains(*id)));
}

#[tokio::test]
async fn the_ids_are_used_even_when_the_node_refuses_the_batch() {
    let created = created_identity();
    let refusing = ScriptedNode::answering(vec![
        DirectoryResponse::PublishRecord { version: 1 },
        DirectoryResponse::PublishRecord { version: 1 },
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::error(DirectoryErrorCode::Stale),
    ]);
    let mut directory = DirectoryClient::new(refusing);

    let result = created
        .identity
        .publish_through(&mut directory, &request(10), &TestClock)
        .await;

    assert!(matches!(result, Err(SdkError::Transport(_))));
    let sent = published_prekey_ids(&directory.into_node().requests);
    let used = created.identity.profile.used_prekey_ids().unwrap();
    assert_eq!(sent.len(), 10);
    assert!(sent.iter().all(|id| used.contains(*id)));
}

#[tokio::test]
async fn a_second_publication_keeps_the_ids_of_the_first_as_used() {
    let created = created_identity();
    let mut first = DirectoryClient::new(MemoryDirectory::default());
    created
        .identity
        .publish_through(&mut first, &request(10), &TestClock)
        .await
        .unwrap();
    let mut second = DirectoryClient::new(MemoryDirectory::default());
    created
        .identity
        .publish_through(&mut second, &request(10), &TestClock)
        .await
        .unwrap();

    assert_eq!(published_prekey_ids(&first.into_node().requests).len(), 10);
    assert_eq!(published_prekey_ids(&second.into_node().requests).len(), 10);
    assert_eq!(
        created.identity.profile.used_prekey_ids().unwrap().len(),
        20
    );
}
