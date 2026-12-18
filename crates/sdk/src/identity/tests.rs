// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the identity creation and publication use cases, over a directory
//! double that replaces the transport only: seeds, keys and records are real.

use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    error::CoreError,
    registration::{FIRST_VERSION, PublicationRoom, network_ids, one_time_prekey_batch},
};
use pigeon_crypto::{
    creation::GROUP_LEN,
    device_bundle::{VerifiedDeviceBundle, sign_device_bundle},
    error::RecordError,
    identity_records::{
        RecordSigner, device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc,
    },
    prekey_batch::VerifiedPrekeyBatch,
    prekey_batch::generate_one_time_prekeys,
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
    registration_id::RegistrationId,
};
use pigeon_proto::directory::{DirectoryRequest, RecordKind};
use pigeon_proto::identity_records::{RecordEncodingError, RecordField};
use pigeon_store::error::{OwnRecordError, PrekeyError, StoreError};

use super::*;
use pigeon_proto::directory::{DirectoryResponse, ErrorCode as DirectoryErrorCode};

use crate::directory::{DirectoryClient, ViaClient};
use crate::error::{ConfirmCause, CoreCause, StoreCause, TransportError};
use crate::port::{DirectoryConnector, DirectoryNode};
use crate::profile::StoredNode;
use crate::profile::test_environment::a_locked_store;
use crate::test_seed::publish_request;
use crate::{
    PublicationStatus,
    profile::{
        FirstRunChoice, KeyStoreClass, ProtectionLevel, StoredRecord, UnlockMode,
        pending_publication::PendingPublication, test_environment::with_key_store,
    },
    scripted::{MemoryDirectory, ScriptedNode},
};
use pigeon_crypto::clock::Clock;
use pigeon_crypto::clock::MaybeSend;

// The witness for the tests of the keep, which stand in for account creation.
// It is declared here and not in `identity.rs` so that the impl blocks of that
// file are the same in the library and in its test unit.
impl AccountCreation {
    /// The witness for the tests of the keep.
    pub(crate) const fn for_tests() -> Self {
        Self(())
    }
}

impl DeviceIdentity {
    /// Drops the creation witness, as a first publication that failed after
    /// its signature leaves the identity.
    fn spend_creation_for_tests(&mut self) {
        self.creation = None;
    }
}

mod creation_witness;
mod observation;
mod publish_order;
mod removed;

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

const PASSWORD: &str = "identity test password";

/// Characters of a group in the displayed text: its seed characters, then its
/// check letter (spec §3.13.3).
const DISPLAYED_GROUP_LEN: usize = GROUP_LEN + 1;

/// The seed characters of group `group` (0-based) of the displayed text.
fn answer_for(displayed: &str, group: usize) -> String {
    let start = group * DISPLAYED_GROUP_LEN;
    displayed[start..start + GROUP_LEN].to_owned()
}

/// The 64 canonical characters of the displayed text: the check letters taken out.
fn canonical_seed(displayed: &str) -> String {
    displayed
        .chars()
        .enumerate()
        .filter(|(index, _)| index % DISPLAYED_GROUP_LEN < GROUP_LEN)
        .map(|(_, character)| character)
        .collect()
}

/// A confirmed identity with its profile in a temporary directory, and the
/// canonical seed text: the test copies the displayed text only to answer the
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

/// A confirmed seed that has no profile yet, and its canonical text.
fn confirmed_identity() -> (Box<ConfirmedIdentity>, String) {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let (answer, seed) = pending
        .expose_for_display(|text| (answer_for(text, group), canonical_seed(text)))
        .unwrap();
    let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
        panic!("the asked group was refused");
    };
    (confirmed, seed)
}

fn created_identity() -> Created {
    let (confirmed, seed) = confirmed_identity();
    let directory = tempfile::tempdir().unwrap();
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
        Err(SdkError::SeedConfirmation(ConfirmCause(
            ConfirmError::NotDisplayed
        )))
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
fn the_asked_group_with_its_check_letter_confirms_the_seed() {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let answer = pending
        .expose_for_display(|text| {
            let start = group * DISPLAYED_GROUP_LEN;
            text[start..start + DISPLAYED_GROUP_LEN].to_owned()
        })
        .unwrap();
    assert!(matches!(
        pending.confirm(&answer).unwrap(),
        Confirmation::Confirmed(_)
    ));
}

#[test]
fn the_displayed_text_is_sixteen_groups_of_four_characters_and_a_check_letter() {
    let mut pending = begin_identity().unwrap();
    let displayed = pending.expose_for_display(str::to_owned).unwrap();
    assert_eq!(displayed.len(), 16 * DISPLAYED_GROUP_LEN);
    assert_eq!(canonical_seed(&displayed).len(), 64);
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
    let mut created = created_identity();
    let identity = &mut created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    identity
        .publish_through(&mut directory, &publish_request(5), &TestClock)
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
    let mut created = created_identity();
    let identity = &mut created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    let published = identity
        .publish_through(&mut directory, &publish_request(5), &TestClock)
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

/// A receipt is its three public values: the pattern has no `..`, so a field
/// added to [`Published`], whatever its name or visibility, does not compile.
#[tokio::test]
async fn a_receipt_is_the_account_and_the_two_counts_and_holds_nothing_else() {
    let mut created = created_identity();
    let identity = &mut created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());

    let Published {
        account_id,
        one_time_prekeys_stored,
        one_time_prekeys_rejected,
    } = identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await
        .unwrap();

    let values: ([u8; 32], u32, u32) = (
        account_id,
        one_time_prekeys_stored,
        one_time_prekeys_rejected,
    );
    assert_eq!(values, (identity.account_id().unwrap(), 3, 0));
}

#[tokio::test]
async fn a_node_that_does_not_serve_the_records_back_is_an_error() {
    let mut created = created_identity();
    let identity = &mut created.identity;
    let mut node = MemoryDirectory::default();
    node.serve_altered_records = true;
    let mut directory = DirectoryClient::new(node);
    let result = identity
        .publish_through(&mut directory, &publish_request(1), &TestClock)
        .await;
    assert!(matches!(result, Err(SdkError::NotServedBack)));
}

#[tokio::test]
async fn more_prekeys_than_one_batch_holds_publish_nothing() {
    let mut created = created_identity();
    let identity = &mut created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    let result = identity
        .publish_through(&mut directory, &publish_request(101), &TestClock)
        .await;
    assert!(matches!(
        result,
        Err(SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::HeldPrekeysOverCap
        ))))
    ));
    assert_eq!(
        directory.into_node().requests,
        Vec::<DirectoryRequest>::new()
    );
}

#[tokio::test]
async fn an_empty_network_id_publishes_nothing() {
    let mut created = created_identity();
    let identity = &mut created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    let bad = PublishRequest {
        networks: vec![Vec::new()],
        ..publish_request(1)
    };
    let result = identity
        .publish_through(&mut directory, &bad, &TestClock)
        .await;
    assert!(matches!(
        result,
        Err(SdkError::Core(CoreCause(CoreError::Record(
            RecordError::Encoding(RecordEncodingError::FieldLength {
                field: RecordField::NetworkId,
                len: 0
            })
        ))))
    ));
    assert_eq!(
        directory.into_node().requests,
        Vec::<DirectoryRequest>::new()
    );
}

#[tokio::test]
async fn the_published_device_key_and_registration_id_are_the_ones_the_profile_keeps() {
    let mut created = created_identity();
    let identity = &mut created.identity;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    identity
        .publish_through(&mut directory, &publish_request(1), &TestClock)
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
    let kept = identity.profile.signer();
    assert_eq!(*device.key(), kept.public_key().unwrap());
    assert_eq!(bundle.registration_id, kept.registration_id().get());
}

#[tokio::test]
async fn the_ids_of_the_published_batch_are_used_ids_of_the_profile_after_a_restart() {
    let mut created = created_identity();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    created
        .identity
        .publish_through(&mut directory, &publish_request(25), &TestClock)
        .await
        .unwrap();
    let published = published_prekey_ids(&directory.into_node().requests);
    assert_eq!(published.len(), 25);

    // The profile is opened again from disk, the way the next run does.
    let reopened = reopened_profile(&created).unwrap();
    let used = reopened.used_prekey_ids().unwrap();
    assert_eq!(used.len(), 25);
    assert!(published.iter().all(|id| used.contains(*id)));
}

#[tokio::test]
async fn the_ids_are_used_even_when_the_node_refuses_the_batch() {
    let mut created = created_identity();
    let refusing = ScriptedNode::answering(vec![
        DirectoryResponse::PublishRecord { version: 1 },
        DirectoryResponse::PublishRecord { version: 1 },
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::error(DirectoryErrorCode::Stale),
    ]);
    let mut directory = DirectoryClient::new(refusing);

    let result = created
        .identity
        .publish_through(&mut directory, &publish_request(10), &TestClock)
        .await;

    assert!(matches!(result, Err(SdkError::Transport(_))));
    let sent = published_prekey_ids(&directory.into_node().requests);
    let used = created.identity.profile.used_prekey_ids().unwrap();
    assert_eq!(sent.len(), 10);
    assert!(sent.iter().all(|id| used.contains(*id)));
}

/// The profile of `created`, opened again from disk the way the next run does.
/// The identity of `created` still holds its profile, so this handle plays
/// another process on the file and skips the single-open lock.
fn reopened_profile(created: &Created) -> Result<Profile, ProfileError> {
    Profile::sharing_the_file(|| {
        Profile::open_or_create(
            &created.database_path(),
            PASSWORD.as_bytes(),
            created.seed.as_bytes(),
        )
    })
}

/// Publishes `prekeys` one-time prekeys at a fresh node and returns the ids of
/// the batch that node received.
async fn publish_once(identity: &mut DeviceIdentity, prekeys: usize) -> BTreeSet<u32> {
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    identity
        .publish_through(&mut directory, &publish_request(prekeys), &TestClock)
        .await
        .unwrap();
    published_prekey_ids(&directory.into_node().requests)
}

/// Real private prekeys for the device `device_id` with `registration_id` of
/// the account of `identity`, with `one_time` one-time prekeys and no id marked
/// used: what a profile would hold if it were handed another device's set.
fn private_prekeys_for(
    identity: &DeviceIdentity,
    device_id: u8,
    registration_id: u32,
    one_time: usize,
) -> PrivatePrekeys {
    let account = &identity.account;
    let (_, mut private) = generate_static_prekeys_with_registration_id(
        &account.identity().unwrap(),
        pigeon_crypto::device::DeviceId::new(device_id).unwrap(),
        RegistrationId::new(registration_id).unwrap(),
        &TestClock,
    )
    .unwrap();
    let (_, secrets) = generate_one_time_prekeys(one_time, &|_| false).unwrap();
    private.add_one_time_prekeys(secrets).unwrap();
    private
}

/// The status an identity shows is the one its profile keeps: a publication
/// signed for a node and kept, and not finished, is shown with that node. An
/// identity that answered the default of a fresh profile fails this.
#[test]
fn the_publication_status_of_an_identity_shows_the_publication_its_profile_kept() {
    const NODE_PEER_ID: &[u8] = b"the peer id of the node";
    const NODE_ADDRESS: &str = "/ip4/127.0.0.1/tcp/4001/p2p/the-peer-id-of-the-node";
    let created = created_identity();
    let identity = &created.identity;
    assert_eq!(
        identity.publication_status().unwrap(),
        PublicationStatus::default(),
        "a fresh profile has nothing in progress"
    );
    let key = identity.profile.device_key_for_test();
    let account = &identity.account;
    let (identity_key, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity_key, &identity_pq).unwrap();
    let (public, mut private) = generate_static_prekeys_with_registration_id(
        &identity_key,
        account.device_id(),
        account.registration_id(),
        &TestClock,
    )
    .unwrap();
    let bundle = sign_device_bundle(key, signer.keys(), FIRST_VERSION, &public).unwrap();
    let batch = one_time_prekey_batch(
        &account.batch_signer(key).unwrap(),
        &mut private,
        NODE_PEER_ID,
        FIRST_VERSION,
        PublicationRoom::check(0, 2).unwrap(),
        &|_| false,
    )
    .unwrap();
    identity
        .profile
        .keep_pending_publication(&PendingPublication::new(
            NODE_PEER_ID.to_vec(),
            NODE_ADDRESS.to_owned(),
            bundle,
            batch,
        ))
        .unwrap();
    identity.profile.keep_private_prekeys(&private).unwrap();

    let status = identity.publication_status().unwrap();

    assert_eq!(status.pending_at.as_deref(), Some(NODE_ADDRESS));
    assert_eq!(status, identity.profile.publication_status().unwrap());
}

#[tokio::test]
async fn the_private_prekeys_that_were_published_are_kept_by_the_profile() {
    let mut created = created_identity();
    let sent = publish_once(&mut created.identity, 25).await;

    let reopened = reopened_profile(&created).unwrap();
    let mut held = reopened.held_one_time_prekey_ids().unwrap();
    held.sort_unstable();
    assert_eq!(held.len(), 25);
    assert_eq!(held, Vec::from_iter(sent));
}

#[tokio::test]
async fn the_held_prekeys_stay_on_disk_when_the_node_refuses_the_batch() {
    let mut created = created_identity();
    let refusing = ScriptedNode::answering(vec![
        DirectoryResponse::PublishRecord { version: 1 },
        DirectoryResponse::PublishRecord { version: 1 },
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::error(DirectoryErrorCode::Stale),
    ]);
    let mut directory = DirectoryClient::new(refusing);
    let result = created
        .identity
        .publish_through(&mut directory, &publish_request(10), &TestClock)
        .await;
    assert!(matches!(result, Err(SdkError::Transport(_))));

    let held = reopened_profile(&created)
        .unwrap()
        .held_one_time_prekey_ids()
        .unwrap();
    assert_eq!(held.len(), 10);
}

#[tokio::test]
async fn a_held_set_that_does_not_open_stops_the_publication_before_anything_is_sent() {
    let mut created = created_identity();
    let registration_id = created.identity.profile.signer().registration_id().get();
    let other = if registration_id == 1 { 2 } else { 1 };
    let kept = private_prekeys_for(&created.identity, 1, other, 3);
    created
        .identity
        .profile
        .keep_private_prekeys(&kept)
        .unwrap();

    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    let result = created
        .identity
        .publish_through(&mut directory, &publish_request(5), &TestClock)
        .await;

    assert!(matches!(
        result,
        Err(SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::PrivatePrekeysDoNotOpen
        ))))
    ));
    assert_eq!(
        directory.into_node().requests,
        Vec::<DirectoryRequest>::new()
    );
}

#[tokio::test]
async fn a_second_publication_is_refused_and_the_first_set_stays_intact() {
    let mut created = created_identity();
    let first_sent = publish_once(&mut created.identity, 10).await;
    let mut second = DirectoryClient::new(MemoryDirectory::default());

    let result = created
        .identity
        .publish_through(&mut second, &publish_request(10), &TestClock)
        .await;

    assert!(matches!(
        result,
        Err(SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::PrivatePrekeysAlreadyHeld
        ))))
    ));
    assert_eq!(second.into_node().requests, Vec::<DirectoryRequest>::new());
    let mut held = created.identity.profile.held_one_time_prekey_ids().unwrap();
    held.sort_unstable();
    assert_eq!(held, Vec::from_iter(first_sent));
    // The refusal came before any id was drawn: no id was burnt.
    assert_eq!(
        created.identity.profile.used_prekey_ids().unwrap().len(),
        10
    );
}

#[tokio::test]
async fn a_publication_above_the_cap_of_held_prekeys_is_refused_with_the_cap_error() {
    let mut created = created_identity();
    publish_once(&mut created.identity, 10).await;
    let mut directory = DirectoryClient::new(MemoryDirectory::default());

    let result = created
        .identity
        .publish_through(&mut directory, &publish_request(91), &TestClock)
        .await;

    assert!(matches!(
        result,
        Err(SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::HeldPrekeysOverCap
        ))))
    ));
    assert_eq!(
        directory.into_node().requests,
        Vec::<DirectoryRequest>::new()
    );
    assert_eq!(
        created.identity.profile.used_prekey_ids().unwrap().len(),
        10
    );
}

#[test]
fn the_held_ids_are_used_ids_even_when_no_used_record_names_them() {
    let created = created_identity();
    let account = &created.identity.account;
    let device_key = created.identity.profile.device_key_for_test();
    let mut records = crate::test_signing::first_records(
        account,
        device_key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    one_time_prekey_batch(
        &account.batch_signer(device_key).unwrap(),
        &mut records.private_prekeys,
        b"test node",
        FIRST_VERSION,
        PublicationRoom::check(0, 12).unwrap(),
        &|_| false,
    )
    .unwrap();
    created
        .identity
        .profile
        .keep_private_prekeys(&records.private_prekeys)
        .unwrap();
    assert!(
        created
            .identity
            .profile
            .used_prekey_ids()
            .unwrap()
            .is_empty()
    );

    let reopened = reopened_profile(&created).unwrap();

    let used = reopened.used_prekey_ids().unwrap();
    let held = records.private_prekeys.one_time_prekey_ids();
    assert_eq!(used.len(), 12);
    assert!(held.iter().all(|id| used.contains(*id)));
}

#[test]
fn a_set_sealed_for_another_registration_id_is_a_store_error_not_a_wrong_password() {
    let created = created_identity();
    let registration_id = created.identity.profile.signer().registration_id().get();
    let other = if registration_id == 1 { 2 } else { 1 };
    let foreign = private_prekeys_for(&created.identity, 1, other, 2);
    created
        .identity
        .profile
        .keep_private_prekeys(&foreign)
        .unwrap();

    let error = reopened_profile(&created).err().unwrap();

    assert!(
        matches!(
            error,
            ProfileError::Store(StoreCause(StoreError::Prekey(
                PrekeyError::PrivatePrekeysDoNotOpen
            )))
        ),
        "got {error:?}"
    );
}

#[test]
fn a_set_sealed_for_another_device_id_is_a_store_error_not_a_wrong_password() {
    let created = created_identity();
    let registration_id = created.identity.profile.signer().registration_id().get();
    let foreign = private_prekeys_for(&created.identity, 2, registration_id, 2);
    created
        .identity
        .profile
        .keep_private_prekeys(&foreign)
        .unwrap();

    let error = reopened_profile(&created).err().unwrap();

    assert!(
        matches!(
            error,
            ProfileError::Store(StoreCause(StoreError::Prekey(
                PrekeyError::PrivatePrekeysDoNotOpen
            )))
        ),
        "got {error:?}"
    );
}

/// The bytes of the first `PublishRecord` of kind `wanted` in `requests`.
fn first_published_record(requests: &[DirectoryRequest], wanted: RecordKind) -> Vec<u8> {
    requests
        .iter()
        .find_map(|request| match request {
            DirectoryRequest::PublishRecord { kind, record } if *kind == wanted => {
                Some(record.clone())
            }
            _ => None,
        })
        .expect("the record was published")
}

#[tokio::test]
async fn the_profile_has_no_published_records_before_a_publication() {
    let created = created_identity();
    assert!(created.identity.published_records().unwrap().is_none());
}

#[tokio::test]
async fn the_published_bytes_are_the_ones_the_profile_returns_after_a_restart() {
    let mut created = created_identity();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    created
        .identity
        .publish_through(&mut directory, &publish_request(5), &TestClock)
        .await
        .unwrap();
    let requests = directory.into_node().requests;
    let account_id = created.identity.account.account_id().unwrap();

    let reopened = reopened_profile(&created).unwrap();
    let records = reopened
        .published_records_crypto(&account_id)
        .unwrap()
        .unwrap();

    assert_eq!(
        records.identity_doc_bytes(),
        first_published_record(&requests, RecordKind::IdentityDoc)
    );
    assert_eq!(
        records.device_list_bytes(),
        first_published_record(&requests, RecordKind::DeviceList)
    );
    assert_eq!(records.identity_doc_crypto().version(), FIRST_VERSION);
    assert_eq!(records.device_list_crypto().version(), FIRST_VERSION);
    let returned = created.identity.published_records().unwrap().unwrap();
    assert_eq!(returned.identity_doc_bytes(), records.identity_doc_bytes());
}

/// A fresh in-memory directory that proves `peer_id` and counts its requests in `requests`.
struct DirectoryAs {
    inner: MemoryDirectory,
    peer_id: Vec<u8>,
    requests: Arc<AtomicUsize>,
}

impl DirectoryNode for DirectoryAs {
    fn node_peer_id(&self) -> Vec<u8> {
        self.peer_id.clone()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.inner.request(request, via)
    }
}

/// A connector whose every node is a fresh in-memory directory that proves the peer id of the
/// address it was connected at, as a connection does.
struct MemoryDirectories;

impl DirectoryConnector for MemoryDirectories {
    type Node = DirectoryAs;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<DirectoryAs, TransportError>> + MaybeSend {
        let peer_id = StoredNode::from_text(address)
            .expect("a node address")
            .peer_id()
            .to_bytes();
        std::future::ready(Ok(DirectoryAs {
            inner: MemoryDirectory::default(),
            peer_id,
            requests: Arc::default(),
        }))
    }
}

/// A connector whose node proves another peer id than the address names, and counts what it is
/// asked in `requests`.
struct ImpostorDirectories {
    requests: Arc<AtomicUsize>,
}

impl DirectoryConnector for ImpostorDirectories {
    type Node = DirectoryAs;

    fn connect_directory(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<DirectoryAs, TransportError>> + MaybeSend {
        std::future::ready(Ok(DirectoryAs {
            inner: MemoryDirectory::default(),
            peer_id: b"another node".to_vec(),
            requests: Arc::clone(&self.requests),
        }))
    }
}

/// A connector that reaches no node.
struct NoDirectories;

impl DirectoryConnector for NoDirectories {
    type Node = DirectoryAs;

    fn connect_directory(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<DirectoryAs, TransportError>> + MaybeSend {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

fn node_at(index: u8) -> String {
    format!(
        "/ip4/10.0.0.{index}/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(index)
    )
}

#[tokio::test]
async fn a_publication_keeps_the_node_that_took_it_and_the_profile_reads_it_after_a_restart() {
    let mut created = created_identity();
    let request = PublishRequest {
        node_address: node_at(1),
        ..publish_request(2)
    };

    created
        .identity
        .publish(&MemoryDirectories, &request, &TestClock)
        .await
        .unwrap();

    let reopened = reopened_profile(&created).unwrap();
    let node = reopened.stored_node().unwrap().unwrap();
    assert_eq!(node.address().to_string(), node_at(1));
    assert_eq!(*node.peer_id(), crate::test_network::fixed_peer_id(1));
}

#[tokio::test]
async fn the_bytes_are_stored_before_the_first_request_leaves() {
    let mut created = created_identity();
    // A node that answers nothing: the first request is the last.
    let mut directory = DirectoryClient::new(ScriptedNode::answering(Vec::new()));
    let result = created
        .identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await;
    assert!(matches!(result, Err(SdkError::Transport(_))));
    let requests = directory.into_node().requests;
    assert_eq!(requests.len(), 1, "only the first request left");

    let stored = reopened_profile(&created)
        .unwrap()
        .published_records_crypto(&created.identity.account.account_id().unwrap())
        .unwrap()
        .expect("stored although nothing was accepted");
    assert_eq!(
        stored.identity_doc_bytes(),
        first_published_record(&requests, RecordKind::IdentityDoc)
    );
}

/// Records signed again at the stored version are other bytes and a fork for
/// every receiver: the publication stops before any request leaves,
/// and the stored bytes stay.
#[tokio::test]
async fn records_signed_again_at_the_stored_version_stop_the_publication_before_a_request() {
    let mut created = created_identity();
    let identity = &mut created.identity;
    let account_id = identity.account.account_id().unwrap();
    let first = crate::test_signing::first_records(
        &identity.account,
        identity.profile.device_key_for_test(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    identity
        .profile
        .keep_published_records(&account_id, &first.identity_doc, &first.device_list)
        .unwrap();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());

    let result = identity
        .publish_through(&mut directory, &publish_request(3), &TestClock)
        .await;

    assert!(matches!(
        result,
        Err(SdkError::Store(StoreCause(StoreError::OwnRecord(
            OwnRecordError::OwnRecordsNotNewer
        ))))
    ));
    assert_eq!(
        directory.into_node().requests,
        Vec::<DirectoryRequest>::new()
    );
    let stored = identity.published_records().unwrap().unwrap();
    assert_eq!(stored.identity_doc_bytes(), first.identity_doc);
    assert_eq!(stored.device_list_bytes(), first.device_list);
}

#[test]
fn a_failed_write_of_the_custody_ledger_keeps_its_own_cause() {
    use crate::profile::ProfileError;

    // A store error stays the store's error, whatever it is.
    let store = StoreError::Prekey(PrekeyError::PrekeyIdsMalformed);
    assert!(matches!(
        custody_failure(ProfileError::Store(StoreCause(store))),
        SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::PrekeyIdsMalformed
        )))
    ));
    // A damaged ledger is itself.
    assert!(matches!(
        custody_failure(ProfileError::StoredRecordMalformed(
            StoredRecord::CustodyLedger
        )),
        SdkError::CustodyLedgerMalformed
    ));
    // Any other cause means the records changed under the call.
    assert!(matches!(
        custody_failure(ProfileError::PublicationChanged),
        SdkError::Store(StoreCause(StoreError::Prekey(
            PrekeyError::PrivatePrekeysChanged
        )))
    ));
}

/// `open_profile_in` takes no choice argument: the first-run choice is the one of
/// its environment, which a locked store turns into an error or into T2.
fn open_profile_in_a_locked_store(
    choice: FirstRunChoice,
) -> (Result<Protection, ProfileError>, bool) {
    let store = a_locked_store();
    let (confirmed, _) = confirmed_identity();
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let opened = with_key_store(&store, || {
        let environment = ProfileEnvironment::for_open().with_first_run_choice(choice);
        confirmed.open_profile_in(&database, PASSWORD.as_bytes(), &environment)
    });
    (
        opened.map(|identity| identity.key_protection()),
        database.exists(),
    )
}

#[test]
fn an_identity_opened_in_an_environment_that_follows_the_selection_is_refused_by_a_locked_store() {
    let (opened, database_exists) = open_profile_in_a_locked_store(FirstRunChoice::FollowSelection);

    let refused = opened.expect_err("the set-up is refused");
    assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
    assert!(!database_exists, "no profile was made");
}

#[test]
fn an_identity_opened_in_an_environment_that_carries_the_choice_is_t2_on_a_locked_store() {
    let (opened, database_exists) =
        open_profile_in_a_locked_store(FirstRunChoice::PasswordOnlyIfStoreCannotAnswer);

    let protection = opened.unwrap();
    assert_eq!(protection.level(), ProtectionLevel::PasswordOnly);
    assert_eq!(protection.mode(), UnlockMode::Password);
    assert!(database_exists);
}
