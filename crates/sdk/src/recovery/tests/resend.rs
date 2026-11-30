// SPDX-License-Identifier: AGPL-3.0-only
//! The bundle step of a recovery over a directory double: what a
//! profile with a publication in progress does with it, in the states a stop
//! leaves. Seeds, keys, records, signatures and profiles are real; only the
//! transport is a double. The same states against a real node are in
//! `tests/it/recovery/resume_publication.rs`.

use pigeon_core::registration::PublicationRoom;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_proto::directory::DeviceBundle;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};
use pigeon_store::error::{PrekeyError, StoreError};

use super::TestClock;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    profile::{
        NodeFaultCause, Profile, ProfileError, StoredRecord, own_observation::tests::Scene,
        pending_publication::RECORD_NAME,
    },
    recovery::{
        RecoveryError,
        publication::{KeysRequest, ToPublish, publish_device_keys, sign_publication, to_publish},
    },
    scripted::ScriptedNode,
};

const ADDRESS: &str = "/ip4/127.0.0.1/tcp/4001/p2p/a-scripted-node";

/// The answers of a node that takes the bundle and a batch of two keys.
fn taking_both() -> ScriptedNode {
    ScriptedNode::answering(vec![
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ])
}

/// The size of the batch every publication of these tests signs.
const BATCH: usize = 2;

/// The proof that [`BATCH`] keys fit under the cap of this profile.
fn room_for(profile: &Profile) -> PublicationRoom {
    profile.check_room_for_publication(BATCH).unwrap()
}

fn request<'a>(
    account: &'a pigeon_core::account::Account,
    keys: &'a AccountKeys,
) -> KeysRequest<'a> {
    KeysRequest {
        account,
        keys,
        node_address: ADDRESS,
        clock: &TestClock,
    }
}

#[tokio::test]
async fn a_record_without_kept_keys_is_replaced_and_the_resume_signs_a_new_bundle() {
    let scene = Scene::new();
    let account = scene.profile.stored_account().unwrap();
    let keys = scene.keys();
    // A stop after the record was written and before the keys were kept: nothing
    // was sent, so the record is stale.
    let (stale, _unkept) = sign_publication(
        &DirectoryClient::new(taking_both()),
        &scene.profile,
        &request(&account, &keys),
        room_for(&scene.profile),
    )
    .unwrap();
    scene.profile.keep_pending_publication(&stale).unwrap();
    assert!(matches!(
        to_publish(&scene.profile, BATCH).unwrap(),
        ToPublish::Fresh(_)
    ));
    let mut directory = DirectoryClient::new(taking_both());

    publish_device_keys(
        &mut directory,
        &scene.profile,
        ToPublish::fresh(&scene.profile, BATCH).unwrap(),
        &request(&account, &keys),
    )
    .await
    .unwrap();

    let sent = directory.into_node().requests;
    let (stale_bundle, _) = stale.into_messages();
    assert_eq!(sent.len(), 2);
    assert_ne!(
        sent[0],
        DirectoryRequest::PublishBundle(Box::new(stale_bundle)),
        "the stale bundle, whose keys nobody kept, was not sent"
    );
    assert_eq!(scene.profile.held_one_time_prekey_ids().unwrap().len(), 2);
}

#[tokio::test]
async fn a_publication_whose_keys_do_not_load_sends_nothing() {
    let scene = Scene::new();
    let account = scene.profile.stored_account().unwrap();
    let keys = scene.keys();
    let (pending, _never_kept) = sign_publication(
        &DirectoryClient::new(taking_both()),
        &scene.profile,
        &request(&account, &keys),
        room_for(&scene.profile),
    )
    .unwrap();
    // The state said "interrupted", but the held set is not there to load.
    let mut directory = DirectoryClient::new(taking_both());

    let outcome = publish_device_keys(
        &mut directory,
        &scene.profile,
        ToPublish::Again(Box::new(pending)),
        &request(&account, &keys),
    )
    .await;

    assert!(matches!(
        outcome,
        Err(RecoveryError::Sdk(SdkError::Store(StoreError::Prekey(
            PrekeyError::PrivatePrekeysChanged
        ))))
    ));
    assert_eq!(directory.into_node().requests.len(), 0);
}

#[tokio::test]
async fn a_damaged_record_resends_nothing_and_stays_as_it_was() {
    for keys_are_kept in [false, true] {
        let scene = Scene::new();
        let account = scene.profile.stored_account().unwrap();
        let keys = scene.keys();
        let (pending, private) = sign_publication(
            &DirectoryClient::new(taking_both()),
            &scene.profile,
            &request(&account, &keys),
            room_for(&scene.profile),
        )
        .unwrap();
        if keys_are_kept {
            scene
                .profile
                .keep_publication::<ProfileError>(&pending, &private)
                .unwrap();
        }
        scene.damage(RECORD_NAME, b"not a publication");

        for _ in 0..2 {
            let outcome = to_publish(&scene.profile, BATCH);

            assert!(
                matches!(
                    outcome,
                    Err(RecoveryError::Profile(ProfileError::StoredRecordMalformed(
                        StoredRecord::PendingPublication
                    )))
                ),
                "keys kept: {keys_are_kept}"
            );
        }
    }
}

#[tokio::test]
async fn a_removed_device_resends_nothing() {
    let scene = Scene::new();
    let account = scene.profile.stored_account().unwrap();
    let keys = scene.keys();
    let mut directory = DirectoryClient::new(taking_both());
    let (pending, private) = sign_publication(
        &directory,
        &scene.profile,
        &request(&account, &keys),
        room_for(&scene.profile),
    )
    .unwrap();
    scene
        .profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();
    assert!(matches!(
        to_publish(&scene.profile, BATCH).unwrap(),
        ToPublish::Again(_)
    ));
    scene.remove_this_device();

    let outcome = publish_device_keys(
        &mut directory,
        &scene.profile,
        to_publish(&scene.profile, BATCH).unwrap(),
        &request(&account, &keys),
    )
    .await;

    assert!(matches!(
        outcome,
        Err(RecoveryError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert!(
        directory.into_node().requests.is_empty(),
        "nothing was sent"
    );
}

// The way out of a `STALE` answer to a resend (ADR 0014 section 2.6
// rule (b)): the bundle is signed again above the floor with a new batch, inside
// the window and once per message.

/// A profile that kept a publication (record, private keys and counter), the
/// account and keys that sign for it, and what it kept.
struct Kept {
    scene: Scene,
    account: pigeon_core::account::Account,
    keys: AccountKeys,
    bundle: DeviceBundle,
    batch_ids: Vec<u32>,
}

fn kept_publication() -> Kept {
    let scene = Scene::new();
    scene.baseline();
    let account = scene.profile.stored_account().unwrap();
    let keys = scene.keys();
    let (pending, private) = sign_publication(
        &DirectoryClient::new(taking_both()),
        &scene.profile,
        &request(&account, &keys),
        room_for(&scene.profile),
    )
    .unwrap();
    scene
        .profile
        .keep_publication::<ProfileError>(&pending, &private)
        .unwrap();
    let (bundle, batch) = pending.into_messages();
    let batch_ids = batch.one_time_prekeys.iter().map(|key| key.id).collect();
    Kept {
        scene,
        account,
        keys,
        bundle,
        batch_ids,
    }
}

impl Kept {
    /// The list a node serves for the account: the one that lists this device.
    fn listing(&self) -> DirectoryResponse {
        DirectoryResponse::FetchRecord {
            // Version 2: the baseline of the scene is version 1, and a second list at
            // that version would be another record at the same version.
            record: self.scene.list(2, &self.scene.first_devices()),
        }
    }

    /// A node that answers as `answers` say.
    fn node(answers: Vec<DirectoryResponse>) -> DirectoryClient<ScriptedNode> {
        DirectoryClient::new(ScriptedNode::answering(answers))
    }

    /// The resume of the kept publication over `directory`.
    async fn resume(
        &self,
        directory: &mut DirectoryClient<ScriptedNode>,
    ) -> Result<crate::identity::Published, RecoveryError> {
        publish_device_keys(
            directory,
            &self.scene.profile,
            to_publish(&self.scene.profile, BATCH).unwrap(),
            &request(&self.account, &self.keys),
        )
        .await
    }

    fn record(&self) -> Option<Vec<u8>> {
        self.scene.profile.stored_publication_record().unwrap()
    }

    fn counter(&self) -> Option<Vec<u8>> {
        self.scene.profile.stored_signed_floor_record().unwrap()
    }
}

fn stale_answering(current: Option<u64>) -> DirectoryResponse {
    DirectoryResponse::Error {
        code: ErrorCode::Stale,
        current,
    }
}

/// The bytes of `publication.signed.v1` for these numbers: the format byte 1 and
/// the two numbers as `u64` in big-endian order, 17 bytes.
fn counter_record(bundle_version: u64, batch_sequence: u64) -> Vec<u8> {
    let mut record = vec![1];
    record.extend(bundle_version.to_be_bytes());
    record.extend(batch_sequence.to_be_bytes());
    record
}

fn bundle_in(request: &DirectoryRequest) -> DeviceBundle {
    let DirectoryRequest::PublishBundle(bundle) = request else {
        panic!("not a bundle: {request:?}");
    };
    (**bundle).clone()
}

fn batch_in(request: &DirectoryRequest) -> pigeon_proto::directory::PrekeyBatch {
    let DirectoryRequest::PublishPrekeys(batch) = request else {
        panic!("not a batch: {request:?}");
    };
    (**batch).clone()
}

fn without_version_and_signature(mut bundle: DeviceBundle) -> DeviceBundle {
    bundle.version = 0;
    bundle.signature = [0; 64];
    bundle
}

#[tokio::test]
async fn a_counter_is_written_when_the_publication_is_kept() {
    let kept = kept_publication();

    assert_eq!(kept.counter(), Some(counter_record(1, 1)));
}

#[tokio::test]
async fn a_stale_bundle_is_signed_again_above_the_floor_with_a_new_batch_and_the_publication_ends()
{
    let kept = kept_publication();
    let mut directory = Kept::node(vec![
        DirectoryResponse::stale(1),
        kept.listing(),
        DirectoryResponse::PublishBundle { version: 2 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ]);

    let published = kept.resume(&mut directory).await.unwrap();

    let sent = directory.into_node().requests;
    assert_eq!(sent.len(), 4, "bundle, list, bundle again, batch");
    assert_eq!(bundle_in(&sent[0]), kept.bundle);
    assert!(matches!(sent[1], DirectoryRequest::FetchRecord { .. }));
    let signed = bundle_in(&sent[2]);
    assert_eq!(signed.version, 2, "the floor of the node plus one");
    assert_eq!(
        without_version_and_signature(signed),
        without_version_and_signature(kept.bundle.clone()),
        "every public field is the kept one"
    );
    let batch = batch_in(&sent[3]);
    assert_eq!(batch.sequence, 2);
    let new_ids: Vec<u32> = batch.one_time_prekeys.iter().map(|key| key.id).collect();
    assert_eq!(new_ids.len(), kept.batch_ids.len());
    assert!(
        new_ids.iter().all(|id| !kept.batch_ids.contains(id)),
        "no one-time key of the kept batch is published again"
    );
    let used = kept.scene.profile.used_prekey_ids().unwrap();
    assert!(
        new_ids.iter().all(|id| used.contains(*id)),
        "every id of the new batch is claimed in the profile (2.6 rule 4)"
    );
    assert_eq!(kept.counter(), Some(counter_record(2, 2)));
    assert_eq!(kept.record(), None, "the publication ended");
    let mut returned = published.private_prekeys.one_time_prekey_ids();
    let mut expected: Vec<u32> = kept.batch_ids.iter().chain(&new_ids).copied().collect();
    returned.sort_unstable();
    expected.sort_unstable();
    assert_eq!(returned, expected, "the private halves of both batches");
}

#[tokio::test]
async fn a_floor_at_the_end_of_the_window_is_signed_above() {
    let kept = kept_publication();
    let mut directory = Kept::node(vec![
        DirectoryResponse::stale(1 + 1_024),
        kept.listing(),
        DirectoryResponse::PublishBundle { version: 1_026 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ]);

    kept.resume(&mut directory).await.unwrap();

    let sent = directory.into_node().requests;
    assert_eq!(bundle_in(&sent[2]).version, 1_026);
    assert_eq!(kept.counter(), Some(counter_record(1_026, 2)));
}

#[tokio::test]
async fn a_floor_beyond_the_window_is_a_node_fault_and_signs_and_writes_nothing() {
    let kept = kept_publication();
    let record = kept.record();
    let counter = kept.counter();
    let mut directory = Kept::node(vec![
        DirectoryResponse::stale(1 + 1_024 + 1),
        kept.listing(),
    ]);

    let outcome = kept.resume(&mut directory).await;

    let Err(RecoveryError::Profile(ProfileError::PublicationNodeFault {
        node_address,
        cause,
    })) = outcome
    else {
        panic!("a floor beyond the window is a node fault");
    };
    assert_eq!(node_address, ADDRESS);
    assert_eq!(cause, NodeFaultCause::BeyondWindow);
    let sent = directory.into_node().requests;
    assert_eq!(
        sent.len(),
        2,
        "the kept bundle and the list, nothing signed"
    );
    assert_eq!(bundle_in(&sent[0]), kept.bundle);
    assert_eq!(kept.record(), record);
    assert_eq!(kept.counter(), counter);
    // The record and the profile stayed: the next resume, at a node that agrees
    // with the floor it holds, sends the same bytes.
    let mut next = Kept::node(vec![
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ]);
    kept.resume(&mut next).await.unwrap();
    let resent = next.into_node().requests;
    assert_eq!(resent.len(), 2, "the kept bundle and the kept batch");
    assert_eq!(bundle_in(&resent[0]), kept.bundle);
    let resent_batch = batch_in(&resent[1]);
    assert_eq!(resent_batch.sequence, 1);
    let resent_ids: Vec<u32> = resent_batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();
    assert_eq!(resent_ids, kept.batch_ids, "the kept batch, key for key");
    assert_eq!(kept.counter(), counter, "nothing was signed again");
}

#[tokio::test]
async fn a_stale_answer_that_reports_no_floor_is_a_node_fault_and_signs_nothing() {
    let kept = kept_publication();
    let record = kept.record();
    let mut directory = Kept::node(vec![stale_answering(None), kept.listing()]);

    let outcome = kept.resume(&mut directory).await;

    let Err(RecoveryError::Profile(ProfileError::PublicationNodeFault {
        node_address,
        cause,
    })) = outcome
    else {
        panic!("a stale answer with no floor is a node fault");
    };
    assert_eq!(node_address, ADDRESS);
    assert_eq!(cause, NodeFaultCause::NoCurrentReported);
    let sent = directory.into_node().requests;
    let bundles: Vec<&DirectoryRequest> = sent
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::PublishBundle(_)))
        .collect();
    assert_eq!(bundles.len(), 1, "only the kept bundle");
    assert_eq!(bundle_in(bundles[0]), kept.bundle);
    assert_eq!(kept.record(), record);
    assert_eq!(kept.counter(), Some(counter_record(1, 1)));
}

#[tokio::test]
async fn a_second_stale_answer_is_a_node_fault_after_one_signature_and_one_raise() {
    let kept = kept_publication();
    let mut directory = Kept::node(vec![
        DirectoryResponse::stale(1),
        kept.listing(),
        DirectoryResponse::stale(2),
    ]);

    let outcome = kept.resume(&mut directory).await;

    let Err(RecoveryError::Profile(ProfileError::PublicationNodeFault {
        node_address,
        cause,
    })) = outcome
    else {
        panic!("the second stale answer is a node fault");
    };
    assert_eq!(node_address, ADDRESS);
    assert_eq!(cause, NodeFaultCause::StaleAfterResign);
    let sent = directory.into_node().requests;
    let bundles: Vec<&DirectoryRequest> = sent
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::PublishBundle(_)))
        .collect();
    assert_eq!(bundles.len(), 2, "the kept bundle and one signed again");
    assert_eq!(bundle_in(bundles[0]), kept.bundle);
    assert_eq!(bundle_in(bundles[1]).version, 2, "one above the floor");
    assert_eq!(kept.counter(), Some(counter_record(2, 2)), "raised once");
    assert!(
        !sent
            .iter()
            .any(|request| matches!(request, DirectoryRequest::PublishPrekeys(_))),
        "no batch reached a node that refused the bundle"
    );
}

#[tokio::test]
async fn a_lost_answer_to_the_bundle_signed_again_resends_those_bytes_and_signs_nothing_more() {
    let kept = kept_publication();
    let mut first = Kept::node(vec![DirectoryResponse::stale(1), kept.listing()]);
    // The answer to the bundle signed again is lost (the script ends).
    let lost = kept.resume(&mut first).await;
    assert!(matches!(lost, Err(RecoveryError::Sdk(_))));
    let signed_again = bundle_in(&first.into_node().requests[2]);
    let mut second = Kept::node(vec![
        DirectoryResponse::PublishBundle { version: 2 },
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ]);

    kept.resume(&mut second).await.unwrap();

    let sent = second.into_node().requests;
    assert_eq!(
        sent.len(),
        2,
        "the bundle and the batch, no list, no signing"
    );
    assert_eq!(bundle_in(&sent[0]), signed_again);
    assert_eq!(kept.counter(), Some(counter_record(2, 2)));
}

#[tokio::test]
async fn a_stale_batch_after_a_bundle_signed_again_is_a_node_fault_without_a_third_signature() {
    let kept = kept_publication();
    let mut directory = Kept::node(vec![
        DirectoryResponse::stale(1),
        kept.listing(),
        DirectoryResponse::PublishBundle { version: 2 },
        DirectoryResponse::stale(2),
    ]);

    let outcome = kept.resume(&mut directory).await;

    assert!(matches!(
        outcome,
        Err(RecoveryError::Profile(
            ProfileError::PublicationNodeFault { .. }
        ))
    ));
    let sent = directory.into_node().requests;
    assert_eq!(
        sent.len(),
        4,
        "bundle, list, bundle again, batch: the batch that came with the new bundle was the one re-sign"
    );
    assert_eq!(kept.counter(), Some(counter_record(2, 2)), "raised once");
}

#[tokio::test]
async fn a_stale_batch_is_signed_again_with_new_keys_and_the_bundle_is_kept() {
    let kept = kept_publication();
    let mut directory = Kept::node(vec![
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::stale(1),
        kept.listing(),
        DirectoryResponse::PublishPrekeys {
            stored: 2,
            rejected: 0,
        },
    ]);

    kept.resume(&mut directory).await.unwrap();

    let sent = directory.into_node().requests;
    assert_eq!(sent.len(), 4);
    assert_eq!(bundle_in(&sent[0]), kept.bundle);
    let batch = batch_in(&sent[3]);
    assert_eq!(batch.sequence, 2);
    assert!(
        batch
            .one_time_prekeys
            .iter()
            .all(|key| !kept.batch_ids.contains(&key.id))
    );
    assert_eq!(
        kept.counter(),
        Some(counter_record(1, 2)),
        "only the batch rose"
    );
}

#[tokio::test]
async fn a_second_stale_answer_to_the_batch_is_a_node_fault_after_one_new_batch() {
    let kept = kept_publication();
    let mut directory = Kept::node(vec![
        DirectoryResponse::PublishBundle { version: 1 },
        DirectoryResponse::stale(1),
        kept.listing(),
        DirectoryResponse::stale(2),
    ]);

    let outcome = kept.resume(&mut directory).await;

    assert!(matches!(
        outcome,
        Err(RecoveryError::Profile(
            ProfileError::PublicationNodeFault { .. }
        ))
    ));
    let sent = directory.into_node().requests;
    let batches: Vec<&DirectoryRequest> = sent
        .iter()
        .filter(|request| matches!(request, DirectoryRequest::PublishPrekeys(_)))
        .collect();
    assert_eq!(batches.len(), 2, "the kept batch, then one signed again");
    let first_batch = batch_in(batches[0]);
    assert_eq!(first_batch.sequence, 1);
    let first_ids: Vec<u32> = first_batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();
    assert_eq!(first_ids, kept.batch_ids, "the kept batch went first");
    assert_eq!(batch_in(batches[1]).sequence, 2);
    assert_eq!(
        sent.iter()
            .filter(|request| matches!(request, DirectoryRequest::PublishBundle(_)))
            .count(),
        1,
        "the bundle is kept, never signed again"
    );
    assert_eq!(kept.counter(), Some(counter_record(1, 2)), "raised once");
}

#[tokio::test]
async fn a_profile_made_again_on_the_path_holds_no_signed_floor_record() {
    // The signed floor is per profile, not per key (ADR 0014 section 2.6 rule
    // (a)): the exit of a stuck publication removes the whole profile, and the
    // profile a recovery makes on the same path starts with no record, so the
    // fresh key signs its first bundle at version 1.
    let scene = Scene::new();
    let account = scene.profile.stored_account().unwrap();
    let keys = scene.keys();
    publish_device_keys(
        &mut DirectoryClient::new(taking_both()),
        &scene.profile,
        ToPublish::fresh(&scene.profile, BATCH).unwrap(),
        &request(&account, &keys),
    )
    .await
    .unwrap();
    // A publication that went through deletes its record; the floor is the one
    // that stays and carries the signed numbers.
    assert!(
        scene
            .profile
            .stored_signed_floor_record()
            .unwrap()
            .is_some(),
        "the profile holds the floor it signed"
    );
    let Scene {
        directory,
        path,
        profile,
        ..
    } = scene;

    crate::recovery::discard::discard_new_profile(profile);
    let again = crate::profile::Profile::open_or_create(
        &path,
        b"a password for the profile made again",
        pigeon_crypto::mothers::provisioning_a(),
    )
    .unwrap();

    assert_eq!(again.stored_signed_floor_record().unwrap(), None);
    drop(directory);
}
