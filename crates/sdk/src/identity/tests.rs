// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the identity creation and publication use cases, over a directory
//! double that replaces the transport only: seeds, keys and records are real.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_core::registration::FIRST_VERSION;
use pigeon_crypto::{
    creation::GROUP_LEN,
    device_bundle::VerifiedDeviceBundle,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    prekey_batch::VerifiedPrekeyBatch,
};
use pigeon_net::directory::DirectoryRequest;

use super::*;
use crate::scripted::MemoryDirectory;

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

/// A confirmed identity: the test copies the displayed text only to answer the
/// confirmation, which is what a user does with the screen.
fn confirmed_identity() -> DeviceIdentity {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let answer = pending
        .expose_for_display(|text| text[group * GROUP_LEN..(group + 1) * GROUP_LEN].to_owned())
        .unwrap();
    match pending.confirm(&answer).unwrap() {
        Confirmation::Confirmed(identity) => *identity,
        Confirmation::WrongAnswer => panic!("the asked group was refused"),
    }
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
    let identity = confirmed_identity();
    assert_eq!(identity.account_id().unwrap().len(), 32);
}

#[test]
fn two_new_identities_are_two_accounts() {
    assert_ne!(
        confirmed_identity().account_id().unwrap(),
        confirmed_identity().account_id().unwrap()
    );
}

#[tokio::test]
async fn the_records_are_published_in_the_order_a_node_accepts_them() {
    let identity = confirmed_identity();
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
    let identity = confirmed_identity();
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
    let identity = confirmed_identity();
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
    let identity = confirmed_identity();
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
    let identity = confirmed_identity();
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
