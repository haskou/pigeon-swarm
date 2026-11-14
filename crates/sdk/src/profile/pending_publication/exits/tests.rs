// SPDX-License-Identifier: AGPL-3.0-only
//! The decision of the way out of a `STALE` answer (card PS-962): the window and
//! the numbers it gives, the reading of an answer, and the one transaction that
//! writes a re-sign. The flows over a node are in `recovery::tests::resend` and
//! `new_device_draft::tests::publish::exits`, and against the real node in
//! `tests/it/recovery/publication_exits.rs`. A real profile and real signed
//! messages.

use pigeon_crypto::{
    identity_records::device_list::DeviceSet, prekey_batch::generate_one_time_prekeys,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};
use pigeon_store::private_prekeys;
use zeroize::Zeroizing;

use super::super::tests::{disk, publication, publication_at};
use super::replacement::HeldSet;
use super::{
    Exit, RESIGN_WINDOW, Reported, Stale, after_resign, after_stale, decide, require_unchanged,
    resign, stale_floor, successor, write,
};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    new_device_draft::PublishKeysError,
    profile::{
        NodeFaultCause, ProfileError,
        own_observation::tests::{Scene, device, new_key},
        pending_publication::{
            PendingPublication, PublicationState, RECORD_NAME,
            first_refusal::{self, record_first_refusal},
            retired::{KEEP_SECONDS, NOT_YET_PUBLISHED, StoredRetired},
            signed_floor::{SIGNED_FLOOR_RECORD_NAME, SignedFloor, StoredFloor},
            wipe_retired_prekeys,
        },
    },
    scripted::ScriptedNode,
};

const fn floor(bundle_version: u64, batch_sequence: u64) -> SignedFloor {
    SignedFloor {
        bundle_version,
        batch_sequence,
    }
}

#[test]
fn the_window_is_one_thousand_and_twenty_four_above_the_highest_number_signed() {
    assert_eq!(RESIGN_WINDOW, 1_024);
}

#[test]
fn a_floor_above_what_was_signed_is_answered_one_above_the_floor() {
    assert_eq!(after_stale(10, Some(15)), Ok(16));
}

#[test]
fn a_floor_at_the_end_of_the_window_is_answered() {
    assert_eq!(
        after_stale(10, Some(10 + RESIGN_WINDOW)),
        Ok(10 + RESIGN_WINDOW + 1)
    );
}

#[test]
fn a_floor_one_above_the_window_is_not_answered() {
    assert_eq!(
        after_stale(10, Some(10 + RESIGN_WINDOW + 1)),
        Err(NodeFaultCause::BeyondWindow)
    );
}

#[test]
fn a_floor_below_what_was_signed_is_answered_one_above_what_was_signed() {
    assert_eq!(after_stale(10, Some(3)), Ok(11));
}

#[test]
fn a_floor_equal_to_what_was_signed_is_answered_one_above_it() {
    assert_eq!(after_stale(10, Some(10)), Ok(11));
}

#[test]
fn an_answer_that_reports_no_floor_is_not_answered() {
    assert_eq!(
        after_stale(10, None),
        Err(NodeFaultCause::NoCurrentReported)
    );
}

#[test]
fn a_window_that_overflows_is_not_answered() {
    assert_eq!(
        after_stale(u64::MAX - 5, Some(u64::MAX)),
        Err(NodeFaultCause::NoSuccessor)
    );
}

#[test]
fn the_largest_number_is_never_signed() {
    assert_eq!(successor(u64::MAX - 2), Some(u64::MAX - 1));
    assert_eq!(successor(u64::MAX - 1), None);
    assert_eq!(successor(u64::MAX), None);
    assert_eq!(
        after_stale(u64::MAX - 1, Some(u64::MAX - 1)),
        Err(NodeFaultCause::NoSuccessor)
    );
}

#[test]
fn only_a_stale_answer_is_read_as_one_and_its_floor_is_passed_on() {
    let refused = |code, current| TransportError::DirectoryRefused { code, current };

    assert_eq!(
        stale_floor(&refused(ErrorCode::Stale, Some(4))),
        Some(Reported(Some(4)))
    );
    assert_eq!(
        stale_floor(&refused(ErrorCode::Stale, None)),
        Some(Reported(None))
    );
    assert_eq!(stale_floor(&refused(ErrorCode::NotFound, None)), None);
    assert_eq!(stale_floor(&TransportError::TimedOut), None);
}

#[test]
fn a_stale_bundle_gives_a_new_bundle_version_and_a_new_batch_sequence() {
    let disk = disk();
    let (kept, _private) = publication(&disk.profile);

    let numbers = decide(floor(5, 2), Stale::Bundle(Some(8)), &kept).unwrap();

    assert_eq!(numbers.bundle_version, Some(9), "max(own, reported) + 1");
    assert_eq!(numbers.batch_sequence, 3, "the batch counter is its own");
}

#[test]
fn a_stale_batch_gives_a_new_batch_sequence_and_keeps_the_bundle() {
    let disk = disk();
    let (kept, _private) = publication(&disk.profile);

    let numbers = decide(floor(5, 2), Stale::Batch(Some(1)), &kept).unwrap();

    assert_eq!(numbers.bundle_version, None);
    assert_eq!(numbers.batch_sequence, 3, "own + 1 when the floor is below");
}

#[test]
fn a_floor_beyond_the_window_is_a_node_fault_that_names_the_node() {
    let disk = disk();
    let (kept, _private) = publication(&disk.profile);

    let outcome = decide(
        floor(5, 5),
        Stale::Bundle(Some(5 + RESIGN_WINDOW + 1)),
        &kept,
    );

    let Err(ProfileError::PublicationNodeFault {
        node_address,
        cause: NodeFaultCause::BeyondWindow,
    }) = outcome
    else {
        panic!("a floor beyond the window is a node fault");
    };
    assert_eq!(node_address, kept.node_address());
}

#[test]
fn a_stale_batch_without_a_floor_is_a_node_fault() {
    let disk = disk();
    let (kept, _private) = publication(&disk.profile);

    assert!(matches!(
        decide(floor(5, 5), Stale::Batch(None), &kept),
        Err(ProfileError::PublicationNodeFault { .. })
    ));
}

#[test]
fn a_bundle_whose_batch_counter_has_no_successor_is_a_node_fault() {
    let disk = disk();
    let (kept, _private) = publication(&disk.profile);

    assert!(matches!(
        decide(floor(5, u64::MAX - 1), Stale::Bundle(Some(5)), &kept),
        Err(ProfileError::PublicationNodeFault { .. })
    ));
}

/// The cause of the node fault `decide` returns for `stale` (a floor of the
/// device of `floor`).
fn cause_of(floor: SignedFloor, stale: Stale) -> NodeFaultCause {
    let disk = disk();
    let (kept, _private) = publication(&disk.profile);
    let Err(ProfileError::PublicationNodeFault { cause, .. }) = decide(floor, stale, &kept) else {
        panic!("no number is signed for this answer");
    };
    cause
}

#[test]
fn each_node_fault_cause_comes_from_its_own_input() {
    let beyond = Stale::Bundle(Some(5 + RESIGN_WINDOW + 1));
    assert_eq!(
        cause_of(floor(5, 5), beyond),
        NodeFaultCause::BeyondWindow,
        "a floor beyond the window"
    );
    assert_eq!(
        cause_of(floor(5, 5), Stale::Bundle(None)),
        NodeFaultCause::NoCurrentReported,
        "no floor reported"
    );
    assert_eq!(
        cause_of(floor(5, u64::MAX - 1), Stale::Bundle(Some(5))),
        NodeFaultCause::NoSuccessor,
        "a batch counter with no successor"
    );
    let disk = disk();
    let (kept, _private) = publication(&disk.profile);
    let stale = TransportError::DirectoryRefused {
        code: ErrorCode::Stale,
        current: Some(7),
    };
    let PublishKeysError::Profile(ProfileError::PublicationNodeFault { cause, .. }) =
        after_resign::<PublishKeysError>(stale, &kept)
    else {
        panic!("a stale answer to the bytes signed again is a node fault");
    };
    assert_eq!(cause, NodeFaultCause::StaleAfterResign);
}

#[test]
fn a_window_that_overflows_is_no_successor_and_never_beyond_the_window() {
    let edge = u64::MAX - 5;

    assert_eq!(
        cause_of(floor(edge, 1), Stale::Bundle(Some(u64::MAX))),
        NodeFaultCause::NoSuccessor
    );
    assert_eq!(
        cause_of(floor(1, edge), Stale::Batch(Some(u64::MAX))),
        NodeFaultCause::NoSuccessor
    );
    assert_eq!(
        cause_of(floor(1, 5), Stale::Batch(Some(5 + RESIGN_WINDOW + 1))),
        NodeFaultCause::BeyondWindow,
        "a batch floor beyond the window has no other number to wait for"
    );
}

#[test]
fn a_floor_beyond_the_window_with_a_batch_counter_that_has_no_successor_is_no_successor() {
    assert_eq!(
        cause_of(
            floor(5, u64::MAX - 1),
            Stale::Bundle(Some(5 + RESIGN_WINDOW + 1))
        ),
        NodeFaultCause::NoSuccessor,
        "the window is not what refused: the other number has no successor"
    );
}

/// A publication kept in the profile (record, private keys and counter), and a
/// second one signed at 9 that stands for the re-sign to write.
fn kept_and_resigned(
    profile: &crate::profile::Profile,
) -> (PendingPublication, PendingPublication) {
    let (kept, private) = publication(profile);
    profile
        .keep_publication::<ProfileError>(&kept, &private)
        .unwrap();
    let (mut resigned, _other_private) = publication(profile);
    // The numbers are what the write raises the counter to; the transaction
    // does not verify a signature.
    resigned.bundle.version = 9;
    resigned.batch.sequence = 9;
    (kept, resigned)
}

fn retired_list(profile: &crate::profile::Profile) -> StoredRetired {
    StoredRetired::read(&profile.database).unwrap()
}

fn held_set(profile: &crate::profile::Profile) -> HeldSet {
    let held = private_prekeys::load_with_seal(
        &profile.database,
        &profile.root_key,
        profile.device().registration_id(),
        profile.device_id(),
    )
    .unwrap()
    .unwrap();
    HeldSet {
        prekeys: held.prekeys,
        sealed: held.sealed,
    }
}

#[test]
fn a_write_replaces_the_record_raises_the_counter_and_replaces_the_held_set_together() {
    let disk = disk();
    let profile = &disk.profile;
    let (kept, resigned) = kept_and_resigned(profile);
    let stored = StoredFloor::read(profile, SignedFloor::of(&kept)).unwrap();
    let mut held = held_set(profile);
    let (_public, extra) =
        pigeon_crypto::prekey_batch::generate_one_time_prekeys(1, &|_| false).unwrap();
    held.prekeys.add_one_time_prekeys(extra);

    write(
        profile,
        &kept,
        &resigned,
        (&stored, &retired_list(profile), &held),
        Exit::Resign,
    )
    .unwrap();

    let record = profile.database.get(RECORD_NAME).unwrap().unwrap();
    assert_eq!(*record, resigned.encode().unwrap());
    let counter = profile
        .database
        .get(SIGNED_FLOOR_RECORD_NAME)
        .unwrap()
        .unwrap();
    assert_eq!(SignedFloor::decode(&counter).unwrap(), floor(9, 9));
    assert_eq!(profile.held_one_time_prekey_ids().unwrap().len(), 3);
}

#[test]
fn a_lost_compare_and_swap_of_the_held_set_rolls_back_the_record_and_the_counter() {
    let disk = disk();
    let profile = &disk.profile;
    let (kept, resigned) = kept_and_resigned(profile);
    let stored = StoredFloor::read(profile, SignedFloor::of(&kept)).unwrap();
    let record_before = profile.database.get(RECORD_NAME).unwrap().unwrap();
    let counter_before = profile
        .database
        .get(SIGNED_FLOOR_RECORD_NAME)
        .unwrap()
        .unwrap();
    let held_before = profile.held_one_time_prekey_ids().unwrap();
    // The last write of the transaction expects sealed bytes that are not the
    // stored ones: the two writes before it must not stay.
    let held = HeldSet {
        prekeys: profile.load_held_private_prekeys().unwrap(),
        sealed: Zeroizing::new(b"not the stored set".to_vec()),
    };

    let outcome = write(
        profile,
        &kept,
        &resigned,
        (&stored, &retired_list(profile), &held),
        Exit::Resign,
    );

    assert!(matches!(outcome, Err(ProfileError::PublicationChanged)));
    assert_eq!(
        *profile.database.get(RECORD_NAME).unwrap().unwrap(),
        *record_before,
        "the record is as it was"
    );
    assert_eq!(
        *profile
            .database
            .get(SIGNED_FLOOR_RECORD_NAME)
            .unwrap()
            .unwrap(),
        *counter_before,
        "the counter is as it was"
    );
    assert_eq!(profile.held_one_time_prekey_ids().unwrap(), held_before);
}

#[test]
fn a_write_over_a_record_that_is_no_longer_the_one_sent_changes_nothing() {
    let disk = disk();
    let profile = &disk.profile;
    let (kept, resigned) = kept_and_resigned(profile);
    let stored = StoredFloor::read(profile, SignedFloor::of(&kept)).unwrap();
    let record_before = profile.database.get(RECORD_NAME).unwrap().unwrap();
    let held = held_set(profile);

    // `resigned` was never stored, so it is not the record the write replaces.
    let outcome = write(
        profile,
        &resigned,
        &resigned,
        (&stored, &retired_list(profile), &held),
        Exit::Resign,
    );

    assert!(matches!(outcome, Err(ProfileError::PublicationChanged)));
    assert_eq!(
        *profile.database.get(RECORD_NAME).unwrap().unwrap(),
        *record_before
    );
}

#[test]
fn the_publication_that_was_sent_is_still_the_one_the_profile_holds() {
    let disk = disk();
    let (kept, resigned) = kept_and_resigned(&disk.profile);

    assert!(require_unchanged(&disk.profile, &kept).is_ok());
    assert!(matches!(
        require_unchanged(&disk.profile, &resigned),
        Err(ProfileError::PublicationChanged)
    ));
}

#[test]
fn a_profile_that_holds_no_publication_is_not_one_that_can_be_signed_again() {
    let disk = disk();
    let (kept, _private) = publication(&disk.profile);

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
    assert!(matches!(
        require_unchanged(&disk.profile, &kept),
        Err(ProfileError::PublicationChanged)
    ));
}

/// Compile-time proof that a type has no `Debug`: with it, the call below has two
/// implementations to choose from and does not compile.
trait NotDebug<Marker> {
    fn proven() {}
}
impl<T: ?Sized> NotDebug<()> for T {}
impl<T: ?Sized + core::fmt::Debug> NotDebug<u8> for T {}

/// The same for `Display`.
trait NotDisplay<Marker> {
    fn proven() {}
}
impl<T: ?Sized> NotDisplay<()> for T {}
impl<T: ?Sized + core::fmt::Display> NotDisplay<u8> for T {}

#[test]
fn the_private_keys_a_re_sign_holds_cannot_be_formatted() {
    <HeldSet as NotDebug<_>>::proven();
    <HeldSet as NotDisplay<_>>::proven();
}

/// A scene whose profile kept a publication (a real one: record, private keys and
/// counter), a node that serves `served` when its list is fetched, and the keys
/// of the account.
struct Resending {
    scene: Scene,
    kept: PendingPublication,
    directory: DirectoryClient<ScriptedNode>,
}

impl Resending {
    fn serving(list_of: impl FnOnce(&Scene) -> Vec<u8>) -> Self {
        Self::serving_after(true, list_of)
    }

    /// As [`Resending::serving`]; `baseline` says whether the scene keeps the
    /// first list of the account first (a test that makes the device removed
    /// does it itself).
    fn serving_after(baseline: bool, list_of: impl FnOnce(&Scene) -> Vec<u8>) -> Self {
        Self::serving_signed_at(baseline, 1, 1, list_of)
    }

    /// As [`Resending::serving_after`], for a publication that was signed at
    /// `bundle_version` and `batch_sequence`.
    fn serving_signed_at(
        baseline: bool,
        bundle_version: u64,
        batch_sequence: u64,
        list_of: impl FnOnce(&Scene) -> Vec<u8>,
    ) -> Self {
        let scene = Scene::new();
        if baseline {
            scene.baseline();
        }
        let (kept, private) = publication_at(&scene.profile, bundle_version, batch_sequence);
        scene
            .profile
            .keep_publication::<ProfileError>(&kept, &private)
            .unwrap();
        let list = list_of(&scene);
        let directory = DirectoryClient::new(ScriptedNode::answering(vec![
            DirectoryResponse::FetchRecord { record: list },
        ]));
        Self {
            scene,
            kept,
            directory,
        }
    }

    async fn resign(&mut self) -> Result<PendingPublication, PublishKeysError> {
        self.resign_after(Stale::Bundle(Some(1))).await
    }

    /// The re-sign for the answer `stale`, whichever message it was to.
    async fn resign_after(&mut self, stale: Stale) -> Result<PendingPublication, PublishKeysError> {
        resign::<_, PublishKeysError>(
            &mut self.directory,
            &self.scene.profile,
            &self.scene.keys(),
            &self.kept,
            stale,
        )
        .await
    }

    fn requests(self) -> Vec<DirectoryRequest> {
        self.directory.into_node().requests
    }

    fn stored(&self, name: &str) -> Vec<u8> {
        self.scene
            .profile
            .database
            .get(name)
            .unwrap()
            .map(|bytes| bytes.to_vec())
            .unwrap_or_default()
    }
}

fn listing_the_device(scene: &Scene) -> Vec<u8> {
    // Version 2: the baseline of the scene is version 1.
    scene.list(2, &scene.first_devices())
}

#[tokio::test]
async fn a_device_that_became_removed_after_the_first_request_signs_nothing() {
    let mut resending = Resending::serving_after(false, listing_the_device);
    resending.scene.remove_this_device();
    let record = resending.stored(RECORD_NAME);
    let counter = resending.stored(SIGNED_FLOOR_RECORD_NAME);

    let outcome = resending.resign().await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert_eq!(resending.stored(RECORD_NAME), record);
    assert_eq!(resending.stored(SIGNED_FLOOR_RECORD_NAME), counter);
    assert!(
        resending.requests().is_empty(),
        "not even the list is fetched"
    );
}

#[tokio::test]
async fn a_list_that_revokes_the_key_is_not_a_list_to_sign_for() {
    let mut resending = Resending::serving(|scene| {
        let mut devices = scene.first_devices();
        devices.add(device(2), new_key()).unwrap();
        devices.revoke(&scene.own_key()).unwrap();
        scene.list(2, &devices)
    });
    let record = resending.stored(RECORD_NAME);
    let counter = resending.stored(SIGNED_FLOOR_RECORD_NAME);

    let outcome = resending.resign().await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert_eq!(resending.stored(RECORD_NAME), record, "nothing was signed");
    assert_eq!(resending.stored(SIGNED_FLOOR_RECORD_NAME), counter);
    assert!(matches!(
        resending.requests().as_slice(),
        [DirectoryRequest::FetchRecord { .. }]
    ));
}

#[tokio::test]
async fn a_batch_that_is_stale_for_a_removed_device_signs_nothing() {
    let mut resending = Resending::serving_after(false, listing_the_device);
    resending.scene.remove_this_device();
    let record = resending.stored(RECORD_NAME);
    let counter = resending.stored(SIGNED_FLOOR_RECORD_NAME);

    let outcome = resending.resign_after(Stale::Batch(Some(1))).await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::Sdk(SdkError::OwnDeviceRemoved))
    ));
    assert_eq!(resending.stored(RECORD_NAME), record);
    assert_eq!(resending.stored(SIGNED_FLOOR_RECORD_NAME), counter);
    assert!(resending.requests().is_empty(), "no list, no batch");
}

#[tokio::test]
async fn a_batch_that_is_stale_under_a_list_that_revokes_the_key_signs_nothing() {
    let mut resending = Resending::serving(|scene| {
        let mut devices = scene.first_devices();
        devices.add(device(2), new_key()).unwrap();
        devices.revoke(&scene.own_key()).unwrap();
        scene.list(2, &devices)
    });
    let record = resending.stored(RECORD_NAME);
    let counter = resending.stored(SIGNED_FLOOR_RECORD_NAME);

    let outcome = resending.resign_after(Stale::Batch(Some(1))).await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert_eq!(resending.stored(RECORD_NAME), record, "no batch was signed");
    assert_eq!(resending.stored(SIGNED_FLOOR_RECORD_NAME), counter);
    assert!(matches!(
        resending.requests().as_slice(),
        [DirectoryRequest::FetchRecord { .. }]
    ));
}

#[tokio::test]
async fn a_batch_that_is_stale_under_a_list_that_gives_the_id_to_another_key_signs_nothing() {
    let mut resending = Resending::serving(|scene| {
        let mut devices = DeviceSet::new();
        devices.add(scene.own_id(), new_key()).unwrap();
        scene.list(2, &devices)
    });
    let record = resending.stored(RECORD_NAME);

    let outcome = resending.resign_after(Stale::Batch(Some(1))).await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert_eq!(resending.stored(RECORD_NAME), record, "no batch was signed");
}

#[tokio::test]
async fn a_kept_bundle_that_does_not_verify_is_not_signed_again() {
    let scene = Scene::new();
    scene.baseline();
    let (mut kept, private) = publication(&scene.profile);
    kept.bundle.signature[0] ^= 1;
    scene
        .profile
        .keep_publication::<ProfileError>(&kept, &private)
        .unwrap();
    let mut directory = DirectoryClient::new(ScriptedNode::answering(vec![
        DirectoryResponse::FetchRecord {
            record: scene.list(2, &scene.first_devices()),
        },
    ]));
    let counter = scene
        .profile
        .database
        .get(SIGNED_FLOOR_RECORD_NAME)
        .unwrap()
        .unwrap();

    let outcome = resign::<_, PublishKeysError>(
        &mut directory,
        &scene.profile,
        &scene.keys(),
        &kept,
        Stale::Bundle(Some(1)),
    )
    .await;

    assert!(matches!(outcome, Err(PublishKeysError::Sdk(_))));
    assert_eq!(
        *scene
            .profile
            .database
            .get(SIGNED_FLOOR_RECORD_NAME)
            .unwrap()
            .unwrap(),
        *counter,
        "the counter was not raised"
    );
}

#[tokio::test]
async fn a_bundle_that_is_signed_again_keeps_every_public_field_but_the_version_and_the_signature()
{
    let mut resending = Resending::serving(listing_the_device);

    let signed = resending.resign().await.unwrap();

    let mut before = resending.kept.bundle.clone();
    let mut after = signed.bundle.clone();
    assert_eq!(after.version, 2, "own + 1 for a floor of 1");
    for bundle in [&mut before, &mut after] {
        bundle.version = 0;
        bundle.signature = [0; 64];
    }
    assert_eq!(after, before);
    assert_eq!(signed.batch.sequence, 2);
    assert_eq!(signed.node_peer_id(), resending.kept.node_peer_id());
    assert_eq!(signed.node_address(), resending.kept.node_address());
}

#[tokio::test]
async fn a_batch_that_is_signed_again_has_new_ids_and_the_private_halves_of_both_stay_held() {
    let mut resending = Resending::serving(listing_the_device);
    let kept_ids: Vec<u32> = resending
        .kept
        .batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();

    let signed = resending.resign().await.unwrap();

    let new_ids: Vec<u32> = signed
        .batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();
    assert_eq!(new_ids.len(), kept_ids.len(), "the kept count");
    assert!(
        new_ids.iter().all(|id| !kept_ids.contains(id)),
        "no id of the kept batch is published again"
    );
    let held = resending.scene.profile.held_one_time_prekey_ids().unwrap();
    for id in kept_ids.iter().chain(&new_ids) {
        assert!(held.contains(id), "the private half of {id} is held");
    }
    // 2.6 rule 4: a later batch must never draw an id this one published.
    let used = resending.scene.profile.used_prekey_ids().unwrap();
    for id in &new_ids {
        assert!(used.contains(*id), "the id {id} is claimed in the profile");
    }
}

#[tokio::test]
async fn a_signed_again_publication_is_the_record_and_the_counter_is_raised_with_it() {
    let mut resending = Resending::serving(listing_the_device);

    let signed = resending.resign().await.unwrap();

    assert_eq!(resending.stored(RECORD_NAME), signed.encode().unwrap());
    let counter = resending.stored(SIGNED_FLOOR_RECORD_NAME);
    assert_eq!(SignedFloor::decode(&counter).unwrap(), floor(2, 2));
}

#[tokio::test]
async fn a_list_that_gives_the_id_to_another_key_is_not_a_list_to_sign_for() {
    let mut resending = Resending::serving(|scene| {
        let mut devices = DeviceSet::new();
        devices.add(scene.own_id(), new_key()).unwrap();
        scene.list(2, &devices)
    });
    let record = resending.stored(RECORD_NAME);

    let outcome = resending.resign().await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert_eq!(resending.stored(RECORD_NAME), record, "nothing was signed");
}

#[tokio::test]
async fn a_profile_without_the_counter_signs_a_bundle_above_the_version_it_kept() {
    // Kept at bundle 5 and batch 1; the node reports a lower bundle floor, so
    // only a bootstrap from the kept bundle gives 6 (from nothing it is 2).
    let mut resending = Resending::serving_signed_at(true, 5, 1, listing_the_device);
    resending
        .scene
        .profile
        .database
        .delete(SIGNED_FLOOR_RECORD_NAME)
        .unwrap();

    let signed = resending
        .resign_after(Stale::Bundle(Some(1)))
        .await
        .unwrap();

    assert_eq!(signed.bundle.version, 6, "above the 5 that was kept");
    assert_eq!(signed.batch.sequence, 2, "above the 1 that was kept");
    assert_eq!(
        SignedFloor::decode(&resending.stored(SIGNED_FLOOR_RECORD_NAME)).unwrap(),
        floor(6, 2)
    );
}

#[tokio::test]
async fn a_profile_without_the_counter_signs_a_batch_above_the_sequence_it_kept() {
    // Kept at bundle 1 and batch 5; the node reports a lower batch floor.
    let mut resending = Resending::serving_signed_at(true, 1, 5, listing_the_device);
    resending
        .scene
        .profile
        .database
        .delete(SIGNED_FLOOR_RECORD_NAME)
        .unwrap();

    let signed = resending.resign_after(Stale::Batch(Some(1))).await.unwrap();

    assert_eq!(signed.batch.sequence, 6, "above the 5 that was kept");
    assert_eq!(signed.bundle, resending.kept.bundle, "the bundle is kept");
    assert_eq!(
        SignedFloor::decode(&resending.stored(SIGNED_FLOOR_RECORD_NAME)).unwrap(),
        floor(1, 6)
    );
}

/// Makes the profile hold `total` private one-time keys, as a device that
/// published batches before does.
fn hold_private_keys(profile: &crate::profile::Profile, total: usize) {
    let held = private_prekeys::load_with_seal(
        &profile.database,
        &profile.root_key,
        profile.device().registration_id(),
        profile.device_id(),
    )
    .unwrap()
    .unwrap();
    let mut prekeys = held.prekeys;
    let taken = prekeys.one_time_prekey_ids();
    let (_public, private) =
        generate_one_time_prekeys(total - taken.len(), &|id| taken.contains(&id)).unwrap();
    prekeys.add_one_time_prekeys(private);
    private_prekeys::replace(
        &profile.database,
        &profile.root_key,
        profile.device().registration_id(),
        profile.device_id(),
        &held.sealed,
        &prekeys,
    )
    .unwrap();
}

#[tokio::test]
async fn a_batch_signed_again_has_no_more_keys_than_the_cap_leaves_room_for() {
    let mut resending = Resending::serving(listing_the_device);
    // The kept batch has two keys; the cap is 100 and 99 are held.
    hold_private_keys(&resending.scene.profile, 99);

    let signed = resending.resign().await.unwrap();

    assert_eq!(
        signed.batch.one_time_prekeys.len(),
        1,
        "the room that is left"
    );
    let held = resending.scene.profile.held_one_time_prekey_ids().unwrap();
    assert_eq!(held.len(), 100);
}

#[tokio::test]
async fn with_no_room_a_batch_of_no_keys_is_signed_and_the_bundle_still_is() {
    let mut resending = Resending::serving(listing_the_device);
    hold_private_keys(&resending.scene.profile, 100);

    let signed = resending.resign().await.unwrap();

    assert_eq!(
        signed.batch.one_time_prekeys.len(),
        0,
        "a batch of no keys is valid"
    );
    assert_eq!(signed.bundle.version, 2);
    let held = resending.scene.profile.held_one_time_prekey_ids().unwrap();
    assert_eq!(held.len(), 100, "nothing was added over the cap");
}

fn ids_of(publication: &PendingPublication) -> Vec<u32> {
    let mut ids: Vec<u32> = publication
        .batch
        .one_time_prekeys
        .iter()
        .map(|key| key.id)
        .collect();
    ids.sort_unstable();
    ids
}

/// A Unix time at which a node took the re-signed publication (2026).
const FINISHED_AT: u64 = 1_790_000_000;

#[tokio::test]
async fn an_o2_resign_retires_the_replaced_batch_at_stamp_0_and_the_finish_stamps_it() {
    let mut resending = Resending::serving(listing_the_device);
    let replaced = ids_of(&resending.kept);

    let signed = resending.resign().await.unwrap();

    let profile = &resending.scene.profile;
    let retired = StoredRetired::read(&profile.database).unwrap().list;
    assert_eq!(
        retired
            .entries()
            .iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>(),
        replaced,
        "the replaced batch is retired"
    );
    assert!(
        retired
            .entries()
            .iter()
            .all(|entry| entry.stamp == NOT_YET_PUBLISHED)
    );

    profile.finish_publication(FINISHED_AT).unwrap();

    let stamped = StoredRetired::read(&profile.database).unwrap().list;
    assert!(
        stamped
            .entries()
            .iter()
            .all(|entry| entry.stamp == FINISHED_AT),
        "stamped at the finish: {stamped:?}"
    );
    wipe_retired_prekeys(
        &profile.database,
        (
            &profile.root_key,
            profile.device().registration_id(),
            profile.device_id(),
        ),
        &pigeon_platform::clock::ManualClock::at_unix_secs(FINISHED_AT + KEEP_SECONDS),
    )
    .unwrap();
    let mut held = profile.held_one_time_prekey_ids().unwrap();
    held.sort_unstable();
    assert_eq!(
        held,
        ids_of(&signed),
        "the replaced keys are wiped 30 days on"
    );
}

#[tokio::test]
async fn an_o2_resign_keeps_the_first_refusal() {
    let mut resending = Resending::serving(listing_the_device);
    record_first_refusal(&resending.scene.profile, FINISHED_AT).unwrap();

    resending.resign().await.unwrap();

    let in_force = first_refusal::read(&resending.scene.profile).unwrap();
    assert_eq!(
        in_force.map(|refusal| refusal.at),
        Some(FINISHED_AT),
        "a kept node that answers STALE cannot restart the 24 hours"
    );
}
