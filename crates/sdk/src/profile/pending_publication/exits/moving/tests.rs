// SPDX-License-Identifier: AGPL-3.0-only
//! The move of a kept publication to another node (exit O1): the refusal inside
//! the 24 hours, the order of the checks, the one transaction and what it
//! writes. A real profile, real signed messages, and a node played by a script
//! that serves the account's real list; the flows against real nodes are in
//! `tests/it/recovery/publication_move.rs` of `pigeon-libp2p-client`.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_core::registration::{
    resign::SignedFloor,
    retired::{KEEP_SECONDS, NOT_YET_PUBLISHED, RetiredList},
};
use pigeon_crypto::{
    error::DirectoryError, identity_records::device_list::VerifiedDeviceList,
    prekey_batch::VerifiedPrekeyBatch,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::DirectoryResponse;
use zeroize::Zeroizing;

use super::super::{
    Exit, PendingPublication, Reached, StoredFloor, kept_for_this_node, replacement::HeldSet, write,
};
use crate::profile::pending_publication::tests::{held_now, ids_of};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    new_device_draft::PublishKeysError,
    port::DirectoryNode,
    profile::{
        ProfileError, StoredRecord,
        devices::own_observation::tests::{Scene, new_key},
        pending_publication::{
            RECORD_NAME,
            custody::StoredLedger,
            first_refusal::{FIRST_REFUSAL_RECORD_NAME, record_first_refusal},
            retired::{RETIRED_RECORD_NAME, StoredRetired, WipedDevice, wipe_due},
            signed_floor::SIGNED_FLOOR_RECORD_NAME,
            tests::{publication, publication_at},
        },
    },
    scripted::ScriptedNode,
};

/// The Unix time of the first refusal in these tests (2026).
const REFUSED_AT: u64 = 1_790_000_000;
/// 24 hours.
const DAY: u64 = 86_400;
/// The address the other node is reached at.
const OTHER_ADDRESS: &str = "/ip4/127.0.0.1/tcp/4002/p2p/the-other-node";

/// A node named `peer_id` that serves `list` when the list is fetched.
fn node_serving(peer_id: &[u8], list: Vec<u8>) -> DirectoryClient<ScriptedNode> {
    DirectoryClient::new(
        ScriptedNode::answering(vec![DirectoryResponse::FetchRecord { record: list }])
            .named(peer_id),
    )
}

/// The list at version 2 that lists this device, as the other node serves it.
fn listing(scene: &Scene) -> Vec<u8> {
    scene.list(2, &scene.first_devices())
}

/// A scene whose profile kept a publication for the kept node of the fixture
/// (its record, its two private one-time keys and the counter).
struct Kept {
    scene: Scene,
    kept: PendingPublication,
}

impl Kept {
    fn new() -> Self {
        let scene = Scene::new();
        scene.baseline();
        Self::kept_in(scene)
    }

    fn kept_in(scene: Scene) -> Self {
        let (kept, private) = publication(&scene.profile);
        scene
            .profile
            .keep_publication::<ProfileError>(&kept, &private)
            .unwrap();
        Self { scene, kept }
    }

    /// The decision at `now` over `directory`.
    async fn call<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        now: u64,
    ) -> Result<PendingPublication, PublishKeysError> {
        self.call_on(directory, &ManualClock::at_unix_secs(now))
            .await
    }

    /// The decision on `clock` over `directory`.
    async fn call_on<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        clock: &ManualClock,
    ) -> Result<PendingPublication, PublishKeysError> {
        kept_for_this_node::<_, PublishKeysError>(
            directory,
            &self.scene.profile,
            &self.scene.keys(),
            self.kept.clone(),
            Reached {
                node_address: OTHER_ADDRESS,
                clock,
            },
        )
        .await
    }

    fn stored(&self, name: &str) -> Option<Vec<u8>> {
        self.scene
            .profile
            .database
            .get(name)
            .unwrap()
            .map(|bytes| bytes.to_vec())
    }

    fn sealed(&self) -> Vec<u8> {
        held_now(&self.scene.profile).sealed.to_vec()
    }

    /// Every record the move writes, and the sealed set, as stored now.
    fn snapshot(&self) -> Vec<Option<Vec<u8>>> {
        vec![
            self.stored(RECORD_NAME),
            self.stored(SIGNED_FLOOR_RECORD_NAME),
            self.stored(RETIRED_RECORD_NAME),
            self.stored(FIRST_REFUSAL_RECORD_NAME),
            Some(self.sealed()),
        ]
    }

    fn retired(&self) -> RetiredList {
        StoredRetired::read(&self.scene.profile.database)
            .unwrap()
            .list
    }

    fn kept_ids(&self) -> Vec<u32> {
        ids_of(&self.kept)
    }
}

fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
}

#[tokio::test]
async fn a_refusal_inside_24_h_makes_no_request_and_writes_only_the_first_refusal() {
    let kept = Kept::new();
    let before = kept.snapshot();
    let mut other = node_serving(b"the other node", listing(&kept.scene));

    let outcome = kept.call(&mut other, REFUSED_AT).await;

    let Err(PublishKeysError::PendingForAnotherNode {
        node_address,
        node_peer_id,
        may_move_after,
    }) = outcome
    else {
        panic!("expected the refusal, found {outcome:?}");
    };
    assert_eq!(node_address, kept.kept.node_address());
    assert_eq!(node_peer_id, kept.kept.node_peer_id());
    assert_eq!(may_move_after, REFUSED_AT + DAY);
    assert!(other.into_node().requests.is_empty(), "no request");
    let after = kept.snapshot();
    assert_eq!(
        after[..3],
        before[..3],
        "record, counter and list unchanged"
    );
    assert_eq!(after[4], before[4], "the sealed set unchanged");
    assert_eq!(
        after[3].as_deref(),
        Some(&[&[1][..], &REFUSED_AT.to_be_bytes()].concat()[..]),
        "the first refusal is stored"
    );
}

#[tokio::test]
async fn a_publication_for_the_node_reached_is_sent_as_it_is_and_nothing_is_written() {
    let kept = Kept::new();
    let before = kept.snapshot();
    let mut same =
        DirectoryClient::new(ScriptedNode::answering(Vec::new()).named(kept.kept.node_peer_id()));

    let sent = kept.call(&mut same, REFUSED_AT + 10 * DAY).await.unwrap();

    assert_eq!(sent, kept.kept);
    assert_eq!(kept.snapshot(), before);
}

#[tokio::test]
async fn a_clock_at_1970_is_refused_and_writes_nothing() {
    let kept = Kept::new();
    let before = kept.snapshot();
    let mut other = node_serving(b"the other node", listing(&kept.scene));

    let outcome = kept.call(&mut other, 0).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::ClockUnusable))
    ));
    assert_eq!(kept.snapshot(), before);
}

/// Kills: a clock before 1970 that reads as a time (or as 0) at the move.
#[tokio::test]
async fn a_clock_before_1970_is_refused_and_writes_nothing() {
    let kept = Kept::new();
    let before = kept.snapshot();
    let mut other = node_serving(b"the other node", listing(&kept.scene));
    let clock = ManualClock::at(UNIX_EPOCH - Duration::from_secs(1));

    let outcome = kept.call_on(&mut other, &clock).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::ClockUnusable))
    ));
    assert_eq!(kept.snapshot(), before);
}

#[tokio::test]
async fn a_damaged_first_refusal_refuses_the_call_typed_and_signs_nothing() {
    let kept = Kept::new();
    kept.scene.damage(FIRST_REFUSAL_RECORD_NAME, &[1, 0, 0]);
    let before = kept.snapshot();
    let mut other = node_serving(b"the other node", listing(&kept.scene));

    let outcome = kept.call(&mut other, REFUSED_AT + DAY).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Profile(
            ProfileError::StoredRecordMalformed(StoredRecord::FirstRefusal)
        ))
    ));
    assert_eq!(kept.snapshot(), before);
    assert!(other.into_node().requests.is_empty(), "no request");
}

#[tokio::test]
async fn a_damaged_retired_list_refuses_the_move_typed_and_writes_nothing() {
    let kept = Kept::new();
    record_first_refusal(&kept.scene.profile, REFUSED_AT).unwrap();
    kept.scene.damage(RETIRED_RECORD_NAME, &[1, 0, 0]);
    let before = kept.snapshot();
    let mut other = node_serving(b"the other node", listing(&kept.scene));

    let outcome = kept.call(&mut other, REFUSED_AT + DAY).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Profile(
            ProfileError::StoredRecordMalformed(StoredRecord::RetiredPrekeys)
        ))
    ));
    assert_eq!(kept.snapshot(), before);
}

#[tokio::test]
async fn a_kept_publication_with_no_counter_is_not_moved() {
    let kept = Kept::new();
    record_first_refusal(&kept.scene.profile, REFUSED_AT).unwrap();
    kept.scene
        .profile
        .database
        .delete(SIGNED_FLOOR_RECORD_NAME)
        .unwrap();
    let before = kept.snapshot();
    let mut other = node_serving(b"the other node", listing(&kept.scene));

    let outcome = kept.call(&mut other, REFUSED_AT + DAY).await;

    assert!(
        matches!(
            outcome,
            Err(PublishKeysError::Profile(ProfileError::RecordMissing))
        ),
        "{outcome:?}"
    );
    assert_eq!(kept.snapshot(), before, "nothing signed or written");
    assert_eq!(kept.stored(SIGNED_FLOOR_RECORD_NAME), None);
}

#[tokio::test]
async fn the_move_raises_the_counter_retires_the_kept_ids_at_stamp_0_and_clears_the_first_refusal()
{
    let kept = Kept::new();
    record_first_refusal(&kept.scene.profile, REFUSED_AT).unwrap();
    let list = listing(&kept.scene);
    let mut other = node_serving(b"the other node", list.clone());

    let moved = kept.call(&mut other, REFUSED_AT + DAY).await.unwrap();

    assert_eq!(moved.node_peer_id(), b"the other node");
    assert_eq!(moved.node_address(), OTHER_ADDRESS);
    assert_eq!(moved.bundle, kept.kept.bundle, "the bundle bytes are kept");
    assert_eq!(moved.batch.sequence, kept.kept.batch.sequence + 1);
    assert_eq!(kept.stored(RECORD_NAME), Some(moved.encode().unwrap()));
    let counter = kept.stored(SIGNED_FLOOR_RECORD_NAME).unwrap();
    assert_eq!(
        SignedFloor::decode(&counter).unwrap(),
        SignedFloor {
            bundle_version: kept.kept.bundle.version,
            batch_sequence: kept.kept.batch.sequence + 1,
        },
        "the counter is raised in the move"
    );
    let retired = kept.retired();
    assert_eq!(
        retired
            .entries()
            .iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>(),
        kept.kept_ids(),
        "the kept batch is retired"
    );
    assert!(
        retired
            .entries()
            .iter()
            .all(|entry| entry.stamp == NOT_YET_PUBLISHED),
        "stamped at the finish, not at the move"
    );
    assert_eq!(
        kept.stored(FIRST_REFUSAL_RECORD_NAME),
        None,
        "the timer ended"
    );
    // The batch is bound to the other node and to no other.
    let device = VerifiedDeviceList::verify(&list, &kept.scene.keys(), None)
        .unwrap()
        .active_device(kept.scene.own_id())
        .unwrap();
    assert!(
        VerifiedPrekeyBatch::verify_signature(&moved.batch, b"the other node", &device).is_ok()
    );
    assert!(
        matches!(
            VerifiedPrekeyBatch::verify_signature(&moved.batch, kept.kept.node_peer_id(), &device),
            Err(DirectoryError::InvalidSignature)
        ),
        "a batch signed for the new node does not verify for the old one"
    );
    let new_ids = ids_of(&moved);
    assert!(new_ids.iter().all(|id| !kept.kept_ids().contains(id)));
    let held = kept.scene.profile.held_one_time_prekey_ids().unwrap();
    assert!(
        new_ids
            .iter()
            .chain(&kept.kept_ids())
            .all(|id| held.contains(id))
    );
    // The ledger holds the keys of the new batch for the new node, and no key
    // of the retired batch: those are the retired list's now.
    let ledger = StoredLedger::read(&kept.scene.profile.database, &held)
        .unwrap()
        .ledger;
    assert_eq!(sorted(ledger.all_ids()), new_ids);
    assert_eq!(ledger.nodes()[0].peer_id, b"the other node");
}

#[tokio::test]
async fn a_removed_device_signs_nothing_at_the_move() {
    let scene = Scene::new();
    scene.remove_this_device();
    let kept = Kept::kept_in(scene);
    record_first_refusal(&kept.scene.profile, REFUSED_AT).unwrap();
    let before = kept.snapshot();
    let mut other = node_serving(b"the other node", listing(&kept.scene));

    let outcome = kept.call(&mut other, REFUSED_AT + DAY).await;

    assert!(
        matches!(
            outcome,
            Err(PublishKeysError::Sdk(SdkError::OwnDeviceRemoved))
        ),
        "{outcome:?}"
    );
    assert_eq!(kept.snapshot(), before, "nothing signed or written");
    assert!(other.into_node().requests.is_empty(), "no request");
}

#[tokio::test]
async fn a_list_at_the_new_node_that_revokes_the_key_refuses_before_any_signature() {
    let kept = Kept::new();
    record_first_refusal(&kept.scene.profile, REFUSED_AT).unwrap();
    let before = kept.snapshot();
    let mut devices = kept.scene.first_devices();
    devices
        .add(
            crate::profile::devices::own_observation::tests::device(2),
            new_key(),
        )
        .unwrap();
    devices.revoke(&kept.scene.own_key()).unwrap();
    let revoking = kept.scene.list(2, &devices);
    let mut other = node_serving(b"the other node", revoking);

    let outcome = kept.call(&mut other, REFUSED_AT + DAY).await;

    assert!(
        matches!(outcome, Err(PublishKeysError::DeviceNotListed)),
        "{outcome:?}"
    );
    assert_eq!(
        kept.snapshot(),
        before,
        "nothing signed; the first refusal kept"
    );
}

#[tokio::test]
async fn a_kept_id_no_longer_held_is_not_put_on_the_retired_list() {
    let kept = Kept::new();
    record_first_refusal(&kept.scene.profile, REFUSED_AT).unwrap();
    // A sender spent one kept key: its private half left the set.
    let spent = kept.kept_ids()[0];
    let held = held_now(&kept.scene.profile);
    let mut prekeys = held.prekeys;
    assert!(prekeys.remove_one_time_prekey(spent));
    kept.scene
        .profile
        .vault
        .replace_prekeys(
            &kept.scene.profile.database,
            kept.scene.profile.signer().registration_id(),
            kept.scene.profile.device_id().to_crypto(),
            &held.sealed,
            &prekeys,
        )
        .unwrap();
    let mut other = node_serving(b"the other node", listing(&kept.scene));

    kept.call(&mut other, REFUSED_AT + DAY).await.unwrap();

    let retired: Vec<u32> = kept
        .retired()
        .entries()
        .iter()
        .map(|entry| entry.id)
        .collect();
    assert_eq!(
        retired,
        vec![kept.kept_ids()[1]],
        "only the kept id still held"
    );
}

#[tokio::test]
async fn a_chain_a_b_b2_stamps_every_id_at_the_last_finish() {
    let kept = Kept::new();
    let a_ids = kept.kept_ids();
    let mut b = node_serving(b"node b", listing(&kept.scene));
    let mut b2 = node_serving(b"node b2", listing(&kept.scene));
    assert!(
        matches!(
            kept.call(&mut b, REFUSED_AT).await,
            Err(PublishKeysError::PendingForAnotherNode { .. })
        ),
        "first refusal at b"
    );
    let at_b = kept.call(&mut b, REFUSED_AT + DAY).await.unwrap();
    let b_ids = ids_of(&at_b);
    // The batch at b is never taken; b2 refuses the publication kept for b, and
    // 24 hours later takes it over.
    let kept = Kept {
        scene: kept.scene,
        kept: at_b,
    };
    assert!(
        matches!(
            kept.call(&mut b2, REFUSED_AT + DAY).await,
            Err(PublishKeysError::PendingForAnotherNode { .. })
        ),
        "first refusal at b2"
    );
    let at_b2 = kept.call(&mut b2, REFUSED_AT + 2 * DAY).await.unwrap();

    let waiting = kept.retired();
    assert_eq!(
        waiting
            .entries()
            .iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>(),
        sorted(a_ids.iter().chain(&b_ids).copied().collect()),
        "the ids of a and b are retired"
    );
    assert!(
        waiting
            .entries()
            .iter()
            .all(|entry| entry.stamp == NOT_YET_PUBLISHED),
        "none is stamped before the last finish: {waiting:?}"
    );

    let finished_at = REFUSED_AT + 2 * DAY + 5;
    kept.scene.profile.finish_publication(finished_at).unwrap();

    let stamped = kept.retired();
    assert!(
        stamped
            .entries()
            .iter()
            .all(|entry| entry.stamp == finished_at),
        "every id is stamped at the last finish: {stamped:?}"
    );
    let profile = &kept.scene.profile;
    wipe_due(
        &profile.database,
        &WipedDevice {
            vault: &profile.vault,
            registration_id: profile.signer().registration_id(),
            device_id: profile.device_id().to_crypto(),
        },
        &ManualClock::at_unix_secs(finished_at + KEEP_SECONDS),
    )
    .unwrap();
    assert_eq!(
        sorted(profile.held_one_time_prekey_ids().unwrap()),
        ids_of(&at_b2),
        "the keys of a and b are wiped, those of b2 stay"
    );
    assert_eq!(kept.stored(RETIRED_RECORD_NAME), None);
}

#[test]
fn a_lost_cas_in_the_move_leaves_pending_counter_retired_first_refusal_and_sealed_set_byte_equal() {
    let kept = Kept::new();
    record_first_refusal(&kept.scene.profile, REFUSED_AT).unwrap();
    let profile = &kept.scene.profile;
    let stored = StoredFloor::read(profile).unwrap();
    let retired = StoredRetired::read(&profile.database).unwrap();
    let (moved, _private) = publication_at(profile, 1, 2);
    let before = kept.snapshot();
    // The sealed set the write expects is not the stored one: the last check of
    // the transaction loses, and nothing of it may stay.
    let held = HeldSet {
        prekeys: profile.load_held_private_prekeys().unwrap(),
        sealed: Zeroizing::new(b"not the stored set".to_vec()),
    };

    let outcome = write(
        profile,
        &kept.kept,
        &moved,
        &stored,
        &retired,
        &held,
        Exit::Move,
    );

    assert!(matches!(outcome, Err(ProfileError::PublicationChanged)));
    assert_eq!(kept.snapshot(), before, "the sealed set lost");

    // Now the retired list loses: it was read as absent and another write put
    // one there. The record, the counter and the sealed set, written before it
    // in the transaction, must not stay either.
    let read_before = StoredRetired::read(&profile.database).unwrap();
    profile
        .database
        .put(
            RETIRED_RECORD_NAME,
            &StoredRetired::encoded(
                &RetiredList::default().with_added(&kept.kept_ids(), &kept.kept_ids()),
            )
            .unwrap()
            .unwrap(),
        )
        .unwrap();
    let before = kept.snapshot();
    let held = held_now(&kept.scene.profile);
    let held = HeldSet {
        prekeys: held.prekeys,
        sealed: held.sealed,
    };

    let outcome = write(
        profile,
        &kept.kept,
        &moved,
        &stored,
        &read_before,
        &held,
        Exit::Move,
    );

    assert!(matches!(outcome, Err(ProfileError::PublicationChanged)));
    assert_eq!(kept.snapshot(), before, "the retired list lost");
}
