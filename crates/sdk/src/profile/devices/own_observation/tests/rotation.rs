// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation schedule (ADR 0027 section 2.8; ADR 0021 section 2.6, "When the
//! rotation runs"; spec section 4.5.7, "Rules of the pending mark"): written in
//! the transaction of every commit that newly revokes another key, through both
//! triggers, and decided per own mailbox. The tests run on a real profile with
//! real signatures, a wall clock the test moves by hand, and, where the number
//! of draws matters, a scripted draw that counts its calls. The rotation itself
//! is card PS-808; this card writes the schedule and gives it two calls.

use std::{cell::RefCell, collections::VecDeque, num::NonZeroU64, time::Duration};

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    error::{CryptoError, RecordError},
    identity_records::device_list::{
        DeviceSet, VerifiedDeviceList,
        observation::{notice::OwnDeviceNoticeKind, transition::ObservedTransition},
    },
};
use pigeon_proto::identity_records::{DeviceList, RecordSignature, Signed};
use pigeon_store::{
    error::{OwnDeviceError, StoreError},
    own_device_notices,
    rotation_mark::{self, RotationMark},
};

use super::{NOW_SECONDS, Scene, device, new_key};
use crate::test_network::network;
use crate::{
    error::SdkError,
    linking::OfferedListing,
    profile::{
        devices::{
            own_observation::{
                own_store_error,
                rotation_join::{ScheduleInputs, commit_transition},
            },
            rotation_schedule::{DelayDraw, HedgedDelayDraw, RotationDelay},
        },
        test_mailboxes::add_own_mailbox,
    },
};

const MARK_RECORD: &str = "own.rotation_mark.v1";

/// The default bounds of the delay, in whole seconds (spec section 4.5.7, Q12).
fn minimum() -> u64 {
    RotationDelay::default().minimum_seconds()
}

fn maximum() -> u64 {
    RotationDelay::default().maximum_seconds()
}

fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

/// A draw that gives the answers it was told, in order, and records the bound
/// of every call: the double of the draw port, which no product build has.
struct ScriptedDraw {
    answers: RefCell<VecDeque<Result<u64, CryptoError>>>,
    bounds: RefCell<Vec<NonZeroU64>>,
}

impl ScriptedDraw {
    fn answering(answers: impl IntoIterator<Item = Result<u64, CryptoError>>) -> Self {
        Self {
            answers: RefCell::new(answers.into_iter().collect()),
            bounds: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.bounds.borrow().len()
    }
}

impl DelayDraw for ScriptedDraw {
    fn below(&self, bound: NonZeroU64) -> Result<u64, CryptoError> {
        self.bounds.borrow_mut().push(bound);
        self.answers
            .borrow_mut()
            .pop_front()
            .expect("the scripted draw was asked more often than it has answers")
    }
}

/// The observation of a received list as `observe_received_own_list` makes it,
/// with the draw of the schedule given: the transition, its notices and the
/// schedule in one transaction.
fn receive_with_draw(scene: &Scene, bytes: &[u8], draw: &dyn DelayDraw) -> Result<(), SdkError> {
    let profile = &scene.profile;
    let account_id = scene.account_id();
    profile.transact(|transaction| {
        let observed = own_device_notices::load_observed_set_in(transaction, &account_id)
            .map_err(own_store_error)?;
        let anchor = own_device_notices::load_own_anchor_in(transaction, &account_id)
            .map_err(own_store_error)?
            .expect("a scene with a baseline");
        let transition =
            ObservedTransition::observe_received(bytes, &scene.keys(), &observed, &anchor)
                .expect("a list that observes");
        let schedule = ScheduleInputs {
            database: &profile.database,
            clock: profile.wall_clock.as_ref(),
            delay: profile.rotation_delay(),
        };
        commit_transition(transaction, &transition, &schedule, draw).map(drop)
    })
}

fn mark(scene: &Scene) -> Option<Vec<Vec<u8>>> {
    scene.rotation_mark_keys()
}

fn stored(scene: &Scene) -> RotationMark {
    rotation_mark::load(&scene.profile.database)
        .unwrap()
        .expect("a stored schedule")
}

/// What a round holds: when it was written, its deadline, whether it started,
/// and its keys.
fn round_of(
    scene: &Scene,
    name: &[u8],
    index: usize,
) -> (u64, u64, bool, Vec<DeviceAuthPublicKey>) {
    let held = stored(scene);
    let round = &held.mailbox(&network(name)).unwrap().rounds()[index];
    (
        round.written_at(),
        round.deadline(),
        round.is_sealed(),
        round.keys().copied().collect(),
    )
}

fn round_count(scene: &Scene, name: &[u8]) -> usize {
    stored(scene)
        .mailbox(&network(name))
        .map_or(0, |mailbox| mailbox.rounds().len())
}

/// A scene with its baseline and `count` siblings listed at version 2.
fn scene_with_siblings(count: u8) -> (Scene, DeviceSet, Vec<DeviceAuthPublicKey>) {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    let keys: Vec<DeviceAuthPublicKey> = (0..count).map(|_| new_key()).collect();
    for (offset, key) in keys.iter().enumerate() {
        devices
            .add(device(u8::try_from(offset).unwrap() + 2), *key)
            .unwrap();
    }
    scene.receive(&scene.list(2, &devices)).unwrap();
    (scene, devices, keys)
}

/// Revokes `key` in `devices` and has the scene receive the list at `version`.
fn receive_revoking(
    scene: &Scene,
    devices: &mut DeviceSet,
    version: u64,
    key: &DeviceAuthPublicKey,
) {
    devices.revoke(key).unwrap();
    scene.receive(&scene.list(version, devices)).unwrap();
}

fn observed_of(
    scene: &Scene,
) -> pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet {
    scene
        .profile
        .observed_device_set(&scene.account_id())
        .unwrap()
}

#[test]
fn a_revocation_learned_by_the_observation_step_starts_the_rotation_in_the_same_transaction() {
    let scene = Scene::new();
    scene.baseline();
    let other = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), other).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    assert_eq!(mark(&scene), None, "an addition starts no rotation");
    devices.revoke(&other).unwrap();

    scene.receive(&scene.list(3, &devices)).unwrap();

    assert_eq!(mark(&scene), Some(vec![other.serialize().to_vec()]));
    assert!(scene.kinds().contains(&OwnDeviceNoticeKind::SiblingRemoved));
}

#[test]
fn the_deadline_is_stored_with_the_time_it_was_written_and_lies_in_the_range_of_the_setting() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);

    let (written_at, deadline, sealed, held) = round_of(&scene, b"public", 0);

    assert_eq!(written_at, NOW_SECONDS);
    assert!((NOW_SECONDS + minimum()..=NOW_SECONDS + maximum()).contains(&deadline));
    assert!(!sealed);
    assert_eq!(held, keys);
}

#[test]
fn the_observed_set_and_the_mark_are_stored_together_or_not_at_all() {
    let scene = Scene::new();
    scene.baseline();
    let other = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), other).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    let observed_before = observed_of(&scene);
    let pending_before = scene.pending();
    // A stored mark that does not decode makes the join fail inside the commit.
    scene
        .profile
        .database
        .put(MARK_RECORD, b"not a mark")
        .unwrap();
    devices.revoke(&other).unwrap();

    let result = scene.receive(&scene.list(3, &devices));

    assert_eq!(
        result,
        Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState))
    );
    assert_eq!(
        observed_of(&scene),
        observed_before,
        "the revocation was not recorded without its rotation mark"
    );
    assert_eq!(scene.pending(), pending_before);
}

#[test]
fn a_failing_draw_leaves_neither_the_observed_set_nor_the_mark() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    let observed_before = observed_of(&scene);
    let pending_before = scene.pending();
    devices.revoke(&keys[0]).unwrap();
    let draw = ScriptedDraw::answering([Err(CryptoError::Internal)]);

    let result = receive_with_draw(&scene, &scene.list(3, &devices), &draw);

    assert_eq!(result, Err(SdkError::Crypto(CryptoError::Internal)));
    assert_eq!(draw.calls(), 1);
    assert_eq!(
        observed_of(&scene),
        observed_before,
        "the revocation was not recorded without its schedule"
    );
    assert_eq!(scene.pending(), pending_before);
    assert_eq!(mark(&scene), None, "and no value of the range was used");
}

#[test]
fn a_clock_before_1970_rolls_back_a_revoking_observation_and_never_reads_as_zero() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    let observed_before = observed_of(&scene);
    scene.clock.set_back(seconds(NOW_SECONDS + 1));
    devices.revoke(&keys[0]).unwrap();

    let result = scene.receive(&scene.list(3, &devices));

    assert_eq!(result, Err(SdkError::Crypto(CryptoError::ClockBeforeEpoch)));
    assert_eq!(observed_of(&scene), observed_before);
    assert_eq!(mark(&scene), None);
    // A commit that revokes nothing needs no time and is not refused.
    let mut added = scene.first_devices();
    added.add(device(9), new_key()).unwrap();
    scene.receive(&scene.list(4, &added)).unwrap();
}

/// This device offers `offered` (linking step A9) and the next list it signs
/// revokes it (the failure rule): both are kept by this device.
fn offer_then_revoke_by_the_failure_rule(scene: &Scene) -> DeviceAuthPublicKey {
    let offered = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), offered).unwrap();
    scene
        .profile
        .keep_offered_records(
            &scene.account_id(),
            &scene.identity_doc(),
            &scene.offering_list(2, &devices, &offered, &[]),
            &OfferedListing::for_test(offered),
        )
        .unwrap();
    devices.revoke(&offered).unwrap();
    scene
        .keep_joined(&scene.joined_list(3, &devices, &[offered]))
        .unwrap();
    offered
}

#[test]
fn a_revocation_this_device_keeps_starts_the_rotation_in_the_keep_transaction() {
    let scene = Scene::new();
    scene.baseline();

    let offered = offer_then_revoke_by_the_failure_rule(&scene);

    assert_eq!(mark(&scene), Some(vec![offered.serialize().to_vec()]));
    assert!(
        scene.pending().is_empty(),
        "the listing and the failure-rule tombstone of the offered key are this device's own change"
    );
}

#[test]
fn a_replayed_or_own_kept_revocation_starts_no_second_rotation() {
    let scene = Scene::new();
    scene.baseline();
    let offered = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), offered).unwrap();
    scene
        .profile
        .keep_offered_records(
            &scene.account_id(),
            &scene.identity_doc(),
            &scene.offering_list(2, &devices, &offered, &[]),
            &OfferedListing::for_test(offered),
        )
        .unwrap();
    devices.revoke(&offered).unwrap();
    let revoking = scene.joined_list(3, &devices, &[offered]);
    scene.keep_joined(&revoking).unwrap();
    assert!(mark(&scene).is_some());
    // The rotation card clears the mark when it ran; a later replay of the
    // list this device kept must not start another.
    scene.profile.database.delete(MARK_RECORD).unwrap();

    scene.receive(revoking.bytes()).unwrap();

    assert_eq!(
        mark(&scene),
        None,
        "the received copy of a kept list starts nothing"
    );
    assert_eq!(scene.pending(), []);
}

#[test]
fn a_replayed_list_draws_no_mark() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    let revoking = scene.list(3, &devices);
    let before = stored(&scene);
    let draw = ScriptedDraw::answering([]);

    receive_with_draw(&scene, &revoking, &draw).unwrap();

    assert_eq!(draw.calls(), 0);
    assert_eq!(stored(&scene), before);
}

#[test]
fn a_list_older_than_the_kept_one_still_marks_a_new_revocation() {
    let scene = Scene::new();
    scene.baseline();
    let (listed, never_seen) = (new_key(), new_key());
    // The list this device keeps at version 4.
    let mut kept = scene.first_devices();
    kept.add(device(2), listed).unwrap();
    scene.keep_plain(&scene.list(4, &kept)).unwrap();
    // A list at version 3, older than the kept one, carries a tombstone for a
    // key that was never observed: the keys decide, never the versions.
    let mut older = scene.first_devices();
    older.add(device(3), never_seen).unwrap();
    older.revoke(&never_seen).unwrap();

    scene.receive(&scene.list(3, &older)).unwrap();

    assert_eq!(mark(&scene), Some(vec![never_seen.serialize().to_vec()]));
}

#[test]
fn a_revocation_of_a_key_already_marked_joins_the_one_mark_without_a_second_write() {
    let (scene, mut devices, keys) = scene_with_siblings(2);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    receive_revoking(&scene, &mut devices, 4, &keys[1]);

    assert_eq!(mark(&scene).unwrap().len(), 2);
    assert_eq!(round_count(&scene, b"public"), 1);
}

#[test]
fn a_revocation_learned_before_the_deadline_joins_the_round_with_no_new_draw() {
    let (scene, mut devices, keys) = scene_with_siblings(2);
    let draw = ScriptedDraw::answering([Ok(10)]);
    devices.revoke(&keys[0]).unwrap();
    receive_with_draw(&scene, &scene.list(3, &devices), &draw).unwrap();
    let first = round_of(&scene, b"public", 0);
    scene.clock.advance(seconds(minimum() - 1));
    devices.revoke(&keys[1]).unwrap();

    receive_with_draw(&scene, &scene.list(4, &devices), &draw).unwrap();

    assert_eq!(draw.calls(), 1, "one draw for the round, none for the join");
    let joined = round_of(&scene, b"public", 0);
    assert_eq!(round_count(&scene, b"public"), 1);
    assert_eq!((joined.0, joined.1, joined.2), (first.0, first.1, first.2));
    let mut both = keys.clone();
    both.sort_by_key(DeviceAuthPublicKey::serialize);
    assert_eq!(joined.3, both);
}

#[test]
fn a_revocation_learned_after_the_deadline_starts_a_second_round_with_its_own_draw() {
    let (scene, mut devices, keys) = scene_with_siblings(2);
    let draw = ScriptedDraw::answering([Ok(10), Ok(20)]);
    devices.revoke(&keys[0]).unwrap();
    receive_with_draw(&scene, &scene.list(3, &devices), &draw).unwrap();
    let first = round_of(&scene, b"public", 0);
    scene.clock.advance(seconds(maximum() + 1));
    devices.revoke(&keys[1]).unwrap();

    receive_with_draw(&scene, &scene.list(4, &devices), &draw).unwrap();

    assert_eq!(draw.calls(), 2);
    assert_eq!(round_count(&scene, b"public"), 2);
    let (first_written, first_deadline, first_sealed, first_keys) = round_of(&scene, b"public", 0);
    assert_eq!(
        (first_written, first_deadline),
        (first.0, first.1),
        "as it was"
    );
    assert!(
        first_sealed,
        "the first round has started and completes as it is"
    );
    assert_eq!(first_keys, vec![keys[0]]);
    let now = NOW_SECONDS + maximum() + 1;
    assert_eq!(
        round_of(&scene, b"public", 1),
        (now, now + minimum() + 20, false, vec![keys[1]])
    );
}

#[test]
fn a_key_learned_after_the_seal_never_joins_the_sealed_round() {
    let (scene, mut devices, keys) = scene_with_siblings(2);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    scene.clock.advance(seconds(maximum()));
    let due = scene.profile.due_rotation_rounds().unwrap();
    assert_eq!(due.len(), 1, "the rotation of the first round started");
    // The clock is set back below the deadline of the sealed round.
    scene.clock.set_back(seconds(maximum()));

    receive_revoking(&scene, &mut devices, 4, &keys[1]);

    assert_eq!(round_count(&scene, b"public"), 2);
    scene.profile.complete_rotation_round(&due[0]).unwrap();
    let held = stored(&scene);
    let mailbox = held.mailbox(&network(b"public")).unwrap();
    assert!(mailbox.is_rotated_for(&keys[0]));
    assert!(
        !mailbox.is_rotated_for(&keys[1]),
        "its rotation started before it was learned"
    );
}

#[test]
fn a_clock_set_back_below_a_sealed_round_and_a_new_revocation_leave_a_record_that_completes() {
    let (scene, mut devices, keys) = scene_with_siblings(2);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    scene.clock.advance(seconds(maximum()));
    let due = scene.profile.due_rotation_rounds().unwrap();
    assert_eq!(due.len(), 1, "the rotation of the first round started");
    // The clock is corrected to one second before the first round was written.
    scene.clock.set_back(seconds(maximum() + 1));
    let now = NOW_SECONDS - 1;

    receive_revoking(&scene, &mut devices, 4, &keys[1]);

    assert_eq!(round_count(&scene, b"public"), 2);
    let (written_at, deadline, sealed, _) = round_of(&scene, b"public", 0);
    assert_eq!((written_at, sealed), (now, true));
    assert!(deadline <= now + maximum(), "the sealed round is clamped");
    assert_eq!(round_of(&scene, b"public", 1).0, now);
    // The record still loads: the due call hands the sealed round out again
    // and its completion works.
    let again = scene.profile.due_rotation_rounds().unwrap();
    assert_eq!(again, due);
    scene.profile.complete_rotation_round(&due[0]).unwrap();
    let held = stored(&scene);
    let mailbox = held.mailbox(&network(b"public")).unwrap();
    assert!(mailbox.is_rotated_for(&keys[0]) && !mailbox.is_rotated_for(&keys[1]));
    assert_eq!(round_count(&scene, b"public"), 1);
}

#[test]
fn completing_the_first_round_leaves_the_second_pending() {
    let (scene, mut devices, keys) = scene_with_siblings(2);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    scene.clock.advance(seconds(maximum()));
    let due = scene.profile.due_rotation_rounds().unwrap();
    receive_revoking(&scene, &mut devices, 4, &keys[1]);
    assert_eq!(round_count(&scene, b"public"), 2);

    scene.profile.complete_rotation_round(&due[0]).unwrap();

    assert_eq!(round_count(&scene, b"public"), 1);
    assert_eq!(round_of(&scene, b"public", 0).3, vec![keys[1]]);
    let held = stored(&scene);
    assert!(
        !held
            .mailbox(&network(b"public"))
            .unwrap()
            .is_rotated_for(&keys[1])
    );
    assert_eq!(
        scene.profile.complete_rotation_round(&due[0]),
        Err(SdkError::Store(StoreError::OwnDevice(
            OwnDeviceError::RotationRoundUnknown
        ))),
        "a round is completed once"
    );
}

#[test]
fn a_clock_set_back_cannot_hold_the_rotation_off() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    let hundred_days = 100 * 24 * 3_600;
    scene.clock.set_back(seconds(hundred_days));
    let now = NOW_SECONDS - hundred_days;

    assert_eq!(scene.profile.due_rotation_rounds().unwrap().len(), 0);
    let (written_at, deadline, sealed, _) = round_of(&scene, b"public", 0);
    assert_eq!(
        (written_at, deadline, sealed),
        (now, now + maximum(), false)
    );
    scene.clock.advance(seconds(maximum()));
    let due = scene.profile.due_rotation_rounds().unwrap();
    assert_eq!(due.len(), 1, "due once the maximum has passed");
    assert_eq!(due[0].network(), &network(b"public"));
}

#[test]
fn a_clamped_deadline_survives_a_restart() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    scene.clock.set_back(seconds(10 * 24 * 3_600));
    scene.profile.due_rotation_rounds().unwrap();
    let before = round_of(&scene, b"public", 0);

    let scene = scene.restart();

    assert_eq!(round_of(&scene, b"public", 0), before);
}

#[test]
fn the_clamp_uses_the_maximum_of_the_setting() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    let narrow = RotationDelay::new(minimum(), 2 * minimum()).unwrap();
    scene.profile.set_rotation_delay(narrow);
    scene.clock.set_back(seconds(10 * 24 * 3_600));
    let now = NOW_SECONDS - 10 * 24 * 3_600;

    scene.profile.due_rotation_rounds().unwrap();

    assert_eq!(
        round_of(&scene, b"public", 0).1,
        now + narrow.maximum_seconds()
    );
}

#[test]
fn a_changed_setting_applies_to_new_draws_only_and_never_moves_a_stored_deadline() {
    let (scene, mut devices, keys) = scene_with_siblings(2);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    let first = round_of(&scene, b"public", 0);
    let narrow = RotationDelay::new(minimum(), 2 * minimum()).unwrap();

    scene.profile.set_rotation_delay(narrow);

    assert_eq!(
        round_of(&scene, b"public", 0),
        first,
        "the stored deadline stays"
    );
    scene.clock.advance(seconds(maximum() + 1));
    receive_revoking(&scene, &mut devices, 4, &keys[1]);
    let now = NOW_SECONDS + maximum() + 1;
    let (written_at, deadline, _, _) = round_of(&scene, b"public", 1);
    assert_eq!(written_at, now);
    assert!((now + narrow.minimum_seconds()..=now + narrow.maximum_seconds()).contains(&deadline));
}

#[test]
fn a_profile_opens_with_the_default_setting_and_a_refused_pair_leaves_it() {
    let scene = Scene::new();
    assert_eq!(scene.profile.rotation_delay(), RotationDelay::default());
    let narrow = RotationDelay::new(2 * minimum(), 4 * minimum()).unwrap();
    scene.profile.set_rotation_delay(narrow);
    assert_eq!(scene.profile.rotation_delay(), narrow);
    // A pair the validation refuses never reaches the profile: there is no
    // value to hand over, so the setting stays.
    assert!(RotationDelay::new(minimum() - 1, maximum()).is_err());
    assert_eq!(scene.profile.rotation_delay(), narrow);
    let scene = scene.restart();
    assert_eq!(
        scene.profile.rotation_delay(),
        RotationDelay::default(),
        "the default at every open"
    );
}

#[test]
fn one_draw_per_mailbox_over_the_range_of_the_setting_so_the_networks_are_not_simultaneous() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    add_own_mailbox(&scene.profile, b"private");
    devices.revoke(&keys[0]).unwrap();
    let draw = ScriptedDraw::answering([Ok(100), Ok(5_000)]);

    receive_with_draw(&scene, &scene.list(3, &devices), &draw).unwrap();

    let span = maximum() - minimum() + 1;
    assert_eq!(
        *draw.bounds.borrow(),
        vec![NonZeroU64::new(span).unwrap(); 2],
        "the draw is inclusive of both bounds"
    );
    // Networks in ascending byte order: `private` draws first.
    assert_eq!(
        round_of(&scene, b"private", 0).1,
        NOW_SECONDS + minimum() + 100
    );
    assert_eq!(
        round_of(&scene, b"public", 0).1,
        NOW_SECONDS + minimum() + 5_000
    );
}

#[test]
fn the_hedged_draw_gives_every_mailbox_a_deadline_in_the_range_of_the_setting() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    for name in [&b"a"[..], b"b", b"c", b"d"] {
        add_own_mailbox(&scene.profile, name);
    }
    receive_revoking(&scene, &mut devices, 3, &keys[0]);

    for name in [&b"a"[..], b"b", b"c", b"d", b"public"] {
        let (written_at, deadline, _, _) = round_of(&scene, name, 0);
        assert_eq!(written_at, NOW_SECONDS);
        assert!((NOW_SECONDS + minimum()..=NOW_SECONDS + maximum()).contains(&deadline));
    }
}

#[test]
fn a_device_whose_own_key_is_revoked_draws_no_mark_for_keys_revoked_with_it() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    devices.revoke(&scene.own_key()).unwrap();
    devices.revoke(&keys[0]).unwrap();
    let draw = ScriptedDraw::answering([]);

    receive_with_draw(&scene, &scene.list(3, &devices), &draw).unwrap();

    assert!(
        scene
            .kinds()
            .contains(&OwnDeviceNoticeKind::ThisDeviceRemoved)
    );
    assert_eq!(draw.calls(), 0);
    assert_eq!(
        mark(&scene),
        None,
        "a removed device is not a remaining device"
    );
}

#[test]
fn a_revocation_of_the_own_key_draws_no_mark() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();

    scene.receive(&scene.list(2, &devices)).unwrap();

    assert!(
        scene
            .kinds()
            .contains(&OwnDeviceNoticeKind::ThisDeviceRemoved)
    );
    assert_eq!(
        mark(&scene),
        None,
        "a removed device is not a remaining device"
    );
}

#[test]
fn a_device_removed_after_its_round_was_written_is_given_no_due_round() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    let mut removing = scene.first_devices();
    removing.add(device(5), new_key()).unwrap();
    removing.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(4, &removing)).unwrap();
    scene.clock.advance(seconds(maximum()));

    assert_eq!(scene.profile.due_rotation_rounds(), Ok(Vec::new()));
}

#[test]
fn the_rounds_that_are_due_come_back_until_they_complete_and_survive_a_restart() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);
    assert_eq!(scene.profile.due_rotation_rounds().unwrap().len(), 0);
    scene.clock.advance(seconds(maximum()));
    let due = scene.profile.due_rotation_rounds().unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].keys().copied().collect::<Vec<_>>(), keys);

    let scene = scene.restart();

    assert_eq!(scene.profile.due_rotation_rounds().unwrap(), due);
    scene.profile.complete_rotation_round(&due[0]).unwrap();
    assert_eq!(scene.profile.due_rotation_rounds().unwrap().len(), 0);
}

#[test]
fn a_device_with_more_own_mailboxes_than_networks_an_identity_lists_rolls_the_observation_back() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    for index in 0..pigeon_proto::identity_records::MAX_NETWORKS {
        add_own_mailbox(&scene.profile, format!("network-{index:03}").as_bytes());
    }
    let observed_before = observed_of(&scene);
    devices.revoke(&keys[0]).unwrap();

    let result = scene.receive(&scene.list(3, &devices));

    assert_eq!(
        result,
        Err(SdkError::Store(StoreError::OwnDevice(
            OwnDeviceError::RotationMarkFull
        ))),
        "fail closed: the notice waits"
    );
    assert_eq!(observed_of(&scene), observed_before);
    assert_eq!(mark(&scene), None);
}

/// The list with one bit of its ML-DSA-87 signature flipped.
fn with_a_bad_post_quantum_signature(bytes: &[u8]) -> Vec<u8> {
    let signed = Signed::<DeviceList>::decode(bytes).unwrap();
    let mut post_quantum = Box::new(*signed.signature.post_quantum());
    post_quantum[0] ^= 1;
    Signed {
        fields: signed.fields,
        signature: RecordSignature::new(*signed.signature.classical(), post_quantum),
    }
    .encode()
    .unwrap()
}

#[test]
fn a_list_that_revokes_a_key_and_fails_the_post_quantum_signature_writes_no_mark() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    devices.revoke(&keys[0]).unwrap();
    let revoking = scene.list(3, &devices);
    let observed_before = observed_of(&scene);

    scene
        .receive(&with_a_bad_post_quantum_signature(&revoking))
        .unwrap();

    assert_eq!(mark(&scene), None);
    assert_eq!(observed_of(&scene), observed_before);
    // Control: the same list with both signatures writes the mark.
    scene.receive(&revoking).unwrap();
    assert_eq!(mark(&scene), Some(vec![keys[0].serialize().to_vec()]));
}

#[test]
fn the_mark_holds_device_authentication_keys_of_33_bytes() {
    let (scene, mut devices, keys) = scene_with_siblings(1);
    receive_revoking(&scene, &mut devices, 3, &keys[0]);

    assert_eq!(mark(&scene).unwrap()[0].len(), 33);
}

#[test]
fn a_revocation_the_activation_list_carries_starts_the_rotation_in_the_baseline_transaction() {
    let scene = Scene::new();
    let (existing, sibling) = (new_key(), new_key());
    let mut provisioned = DeviceSet::new();
    provisioned.add(device(1), existing).unwrap();
    provisioned.add(device(3), sibling).unwrap();
    let mut activated = provisioned.clone();
    activated.add(device(2), scene.own_key()).unwrap();
    activated.revoke(&sibling).unwrap();
    let verified = |version, devices: &DeviceSet| {
        VerifiedDeviceList::verify(&scene.list(version, devices), &scene.keys(), None).unwrap()
    };

    crate::profile::devices::own_observation::write_activation_baseline(
        &scene.profile.database,
        (&verified(2, &provisioned), &verified(3, &activated)),
        &scene.own_key(),
        (&scene.profile.root_key, scene.profile.wall_clock.as_ref()),
    )
    .unwrap();

    assert_eq!(mark(&scene), Some(vec![sibling.serialize().to_vec()]));
    let (written_at, deadline, _, _) = round_of(&scene, b"public", 0);
    assert_eq!(written_at, NOW_SECONDS);
    assert!((NOW_SECONDS + minimum()..=NOW_SECONDS + maximum()).contains(&deadline));
}

/// Calls the recovery baseline with `devices` at `version` as the kept list, in
/// one transaction of the scene's profile.
fn write_recovery_baseline(
    scene: &Scene,
    version: u64,
    devices: &DeviceSet,
) -> Option<ObservedTransition> {
    let kept =
        VerifiedDeviceList::verify(&scene.list(version, devices), &scene.keys(), None).unwrap();
    let account_id = scene.account_id();
    scene
        .profile
        .transact(|transaction| {
            scene
                .profile
                .write_recovery_baseline(transaction, &account_id, &kept)
        })
        .unwrap()
}

#[test]
fn a_recovery_writes_its_anchor_and_observed_set_from_the_kept_list_and_joins_no_rotation() {
    let scene = Scene::new();
    let devices = scene.first_devices();

    let transition = write_recovery_baseline(&scene, 1, &devices);

    assert!(transition.is_some(), "the baseline was written");
    let account_id = scene.account_id();
    let anchor = own_device_notices::load_own_anchor(&scene.profile.database, &account_id)
        .unwrap()
        .expect("the recovery wrote an anchor");
    assert_eq!(anchor.own_key(), &scene.own_key());
    assert!(observed_of(&scene).status(&scene.own_key()).is_some());
    assert_eq!(mark(&scene), None, "a baseline revokes nothing new");
}

#[test]
fn a_recovery_with_an_anchor_already_held_writes_nothing_and_returns_none() {
    let scene = Scene::new();
    scene.baseline();
    let before = (observed_of(&scene), mark(&scene));

    let transition = write_recovery_baseline(&scene, 2, &scene.first_devices());

    assert!(transition.is_none());
    assert_eq!((observed_of(&scene), mark(&scene)), before);
}

#[test]
fn the_hedged_draw_of_the_product_is_not_a_constant() {
    let scene = Scene::new();
    let draw = HedgedDelayDraw::new(&scene.profile.root_key, scene.profile.wall_clock.as_ref());
    // A bound of 2^40 values: the chance that 16 draws are all equal, or all
    // at most 1, is below 2^-600.
    let bound = NonZeroU64::new(1 << 40).unwrap();
    let values: Vec<u64> = (0..16).map(|_| draw.below(bound).unwrap()).collect();
    assert!(values.iter().all(|value| *value < bound.get()));
    assert!(values.iter().any(|value| *value > 1));
    assert!(values.iter().any(|value| *value != values[0]));
}

/// The time of the notice the commit raised for the one device the list added.
fn the_one_notice_time(scene: &Scene) -> u64 {
    let pending = scene.pending();
    assert_eq!(pending.len(), 1, "one notice was raised");
    pending[0].raised_at_unix_seconds()
}

#[test]
fn a_notice_of_a_received_list_carries_the_time_of_the_profile_clock() {
    let scene = Scene::new();
    scene.baseline();
    scene.clock.advance(seconds(500));
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();

    scene.receive(&scene.list(2, &devices)).unwrap();

    assert_eq!(the_one_notice_time(&scene), NOW_SECONDS + 500);
}

#[test]
fn a_notice_of_a_kept_list_carries_the_time_of_the_profile_clock() {
    let scene = Scene::new();
    scene.baseline();
    scene.clock.advance(seconds(700));
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();

    scene.keep_plain(&scene.list(2, &devices)).unwrap();

    assert_eq!(the_one_notice_time(&scene), NOW_SECONDS + 700);
}

#[test]
fn a_notice_of_the_activation_baseline_carries_the_clock_it_was_given() {
    let scene = Scene::new();
    let (existing, sneaked) = (new_key(), new_key());
    let mut provisioned = DeviceSet::new();
    provisioned.add(device(1), existing).unwrap();
    let mut activated = provisioned.clone();
    activated.add(device(2), scene.own_key()).unwrap();
    activated.add(device(3), sneaked).unwrap();
    let verified = |version, devices: &DeviceSet| {
        VerifiedDeviceList::verify(&scene.list(version, devices), &scene.keys(), None).unwrap()
    };
    scene.clock.advance(seconds(900));

    crate::profile::devices::own_observation::write_activation_baseline(
        &scene.profile.database,
        (&verified(2, &provisioned), &verified(3, &activated)),
        &scene.own_key(),
        (&scene.profile.root_key, scene.profile.wall_clock.as_ref()),
    )
    .unwrap();

    assert_eq!(the_one_notice_time(&scene), NOW_SECONDS + 900);
}

#[test]
fn a_notice_reads_zero_on_a_clock_before_1970_and_the_commit_is_not_refused() {
    let scene = Scene::new();
    scene.baseline();
    scene.clock.set_back(seconds(NOW_SECONDS + 1));
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();

    scene.receive(&scene.list(2, &devices)).unwrap();

    assert_eq!(the_one_notice_time(&scene), 0);
}
