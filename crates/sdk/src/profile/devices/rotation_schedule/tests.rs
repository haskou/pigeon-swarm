// SPDX-License-Identifier: AGPL-3.0-only
//! The delay setting of Q12 (spec section 4.5.7) and the arithmetic of one
//! deadline, on values: which pairs are refused and with which error, and that
//! the draw is inclusive of both bounds. The schedule on a real profile is
//! `own_observation::tests::rotation`; the one transaction of a round's
//! rotation is `mailbox_vault::tests`. The last test here is the link of a
//! round above the stored version, on a real profile: only a write past the
//! profile can make it, so it needs the store transaction of this module. The
//! read of the rotations not finished (`rotations_not_finished`) is tested on a
//! real profile too, at the end: which networks it names, and that it writes
//! nothing.

use std::{
    num::NonZeroU64,
    time::{Duration, UNIX_EPOCH},
};

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    error::{CryptoError, RecordError},
    identity_records::device_list::DeviceSet,
};
use pigeon_platform::clock::FixedClock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::rotation_mark;

use super::{DelayDraw, RotationDelay, RotationDelayError, unix_seconds};
use crate::{
    error::SdkError,
    mailbox_vault::tests::{handed_out_round, mailbox, write_key_of},
    profile::{
        devices::own_observation::tests::{NOW_SECONDS, Scene, device, new_key},
        test_mailboxes::add_own_mailbox,
    },
    test_network::network,
};

const HOUR: u64 = 3_600;
const TWO_DAYS: u64 = 48 * HOUR;

/// A draw that answers one value, or fails.
struct Answer(Result<u64, CryptoError>);

impl DelayDraw for Answer {
    fn below(&self, _bound: NonZeroU64) -> Result<u64, CryptoError> {
        self.0
    }
}

/// A draw that answers its own bound minus one: the last value it may give.
struct Last;

impl DelayDraw for Last {
    fn below(&self, bound: NonZeroU64) -> Result<u64, CryptoError> {
        Ok(bound.get() - 1)
    }
}

#[test]
fn the_default_is_one_hour_to_forty_eight_hours() {
    let delay = RotationDelay::default();
    assert_eq!(
        (delay.minimum_seconds(), delay.maximum_seconds()),
        (HOUR, TWO_DAYS)
    );
    assert_eq!(RotationDelay::new(HOUR, TWO_DAYS), Ok(delay));
}

#[test]
fn a_minimum_below_one_hour_is_refused() {
    for minimum in [0, 1, HOUR - 1] {
        assert_eq!(
            RotationDelay::new(minimum, TWO_DAYS),
            Err(RotationDelayError::BelowFloor),
            "minimum {minimum}"
        );
    }
}

#[test]
fn a_maximum_above_forty_eight_hours_is_refused() {
    for maximum in [TWO_DAYS + 1, u64::MAX] {
        assert_eq!(
            RotationDelay::new(HOUR, maximum),
            Err(RotationDelayError::AboveCeiling),
            "maximum {maximum}"
        );
    }
}

#[test]
fn a_gap_below_one_hour_is_refused() {
    for gap in [1, HOUR - 1] {
        assert_eq!(
            RotationDelay::new(2 * HOUR, 2 * HOUR + gap),
            Err(RotationDelayError::SpanTooNarrow),
            "gap {gap}"
        );
    }
}

#[test]
fn a_minimum_equal_to_the_maximum_or_above_it_is_refused() {
    assert_eq!(
        RotationDelay::new(2 * HOUR, 2 * HOUR),
        Err(RotationDelayError::SpanTooNarrow)
    );
    assert_eq!(
        RotationDelay::new(3 * HOUR, 2 * HOUR),
        Err(RotationDelayError::SpanTooNarrow)
    );
}

#[test]
fn the_first_error_that_applies_is_the_one_returned() {
    assert_eq!(
        RotationDelay::new(0, u64::MAX),
        Err(RotationDelayError::BelowFloor)
    );
    assert_eq!(
        RotationDelay::new(TWO_DAYS + 1, TWO_DAYS + 2),
        Err(RotationDelayError::AboveCeiling)
    );
}

#[test]
fn a_user_may_narrow_the_range_to_its_least_span_and_no_further() {
    let narrowest = RotationDelay::new(HOUR, 2 * HOUR).unwrap();
    assert_eq!(
        (narrowest.minimum_seconds(), narrowest.maximum_seconds()),
        (HOUR, 2 * HOUR)
    );
    let top = RotationDelay::new(TWO_DAYS - HOUR, TWO_DAYS).unwrap();
    assert_eq!(top.maximum_seconds(), TWO_DAYS);
    assert!(RotationDelay::new(HOUR, 2 * HOUR - 1).is_err());
}

#[test]
fn the_draw_is_inclusive_of_both_bounds() {
    let delay = RotationDelay::new(2 * HOUR, 5 * HOUR).unwrap();
    let now = 1_000_000;
    assert_eq!(delay.deadline(now, &Answer(Ok(0))), Ok(now + 2 * HOUR));
    assert_eq!(delay.deadline(now, &Last), Ok(now + 5 * HOUR));
    // The bound the draw is asked for holds every value of the range.
    assert_eq!(delay.draw_bound().get(), 3 * HOUR + 1);
}

#[test]
fn a_draw_that_fails_gives_no_deadline_and_no_value_of_the_range() {
    let delay = RotationDelay::default();
    assert_eq!(
        delay.deadline(1_000, &Answer(Err(CryptoError::Internal))),
        Err(SdkError::Crypto(CryptoError::Internal))
    );
}

#[test]
fn a_deadline_that_does_not_fit_in_whole_seconds_is_refused() {
    let delay = RotationDelay::default();
    assert!(delay.deadline(u64::MAX - 1, &Answer(Ok(0))).is_err());
}

#[test]
fn the_time_is_read_in_whole_seconds_and_a_clock_before_1970_is_refused_never_zero() {
    let at = |instant| FixedClock::at(instant);
    assert_eq!(
        unix_seconds(&at(UNIX_EPOCH + Duration::from_millis(1_800_000_000_999))),
        Ok(1_800_000_000)
    );
    assert_eq!(
        unix_seconds(&at(UNIX_EPOCH)),
        Ok(0),
        "the epoch itself is a time"
    );
    assert_eq!(
        unix_seconds(&at(UNIX_EPOCH - Duration::from_secs(1))),
        Err(CryptoError::ClockBeforeEpoch)
    );
}

#[test]
fn a_round_linked_above_the_stored_version_is_refused_and_rotates_nothing() {
    let (scene, round) = handed_out_round();
    let before = mailbox(&scene);
    let above = before.registration_version() + 1;
    scene
        .profile
        .transact(|transaction| {
            rotation_mark::record_rotation_in(transaction, &round, above).map_err(SdkError::Store)
        })
        .unwrap();
    let linked = scene.profile.due_rotation_rounds().unwrap().remove(0);
    assert_eq!(linked.rotated_version(), Some(above));

    let refused = scene.profile.round_mailbox(&linked, &scene.clock);

    assert_eq!(
        refused.map(|mailbox| mailbox.map(|held| held.registration_version())),
        Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState)),
        "the two records disagree: the stored mailbox is not handed out"
    );
    let after = mailbox(&scene);
    assert_eq!(after.registration_version(), before.registration_version());
    assert_eq!(write_key_of(&after), write_key_of(&before), "no new key");
}

const MARK_RECORD: &str = "own.rotation_mark.v1";

/// A scene with its baseline and its own mailbox in `public`, in which a sibling
/// was listed and then revoked: the observation drew a round that is not due
/// yet. Returns the scene, the device set the last list carried and the
/// revoked key.
fn scene_with_a_pending_round() -> (Scene, DeviceSet, DeviceAuthPublicKey) {
    let scene = Scene::new();
    scene.baseline();
    let sibling = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), sibling).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    devices.revoke(&sibling).unwrap();
    scene.receive(&scene.list(3, &devices)).unwrap();
    (scene, devices, sibling)
}

fn not_finished(scene: &Scene) -> Vec<NetworkId> {
    scene.profile.rotations_not_finished().unwrap()
}

/// The stored record as bytes.
fn mark_bytes(scene: &Scene) -> Vec<u8> {
    scene
        .profile
        .database
        .get(MARK_RECORD)
        .unwrap()
        .expect("a stored schedule")
        .to_vec()
}

#[test]
fn a_profile_that_revoked_nobody_has_no_rotation_that_is_not_finished() {
    let scene = Scene::new();
    scene.baseline();

    assert_eq!(not_finished(&scene), Vec::<NetworkId>::new());
}

#[test]
fn a_revoked_sibling_leaves_a_rotation_not_finished_in_every_own_network_in_byte_order() {
    let scene = Scene::new();
    add_own_mailbox(&scene.profile, b"private");
    scene.baseline();
    let sibling = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), sibling).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    assert_eq!(
        not_finished(&scene),
        Vec::<NetworkId>::new(),
        "a listed sibling starts no rotation"
    );
    devices.revoke(&sibling).unwrap();

    scene.receive(&scene.list(3, &devices)).unwrap();

    assert_eq!(
        not_finished(&scene),
        vec![network(b"private"), network(b"public")]
    );
}

#[test]
fn a_round_that_is_due_and_sealed_is_still_not_finished_until_it_completes() {
    let (scene, _, _) = scene_with_a_pending_round();
    scene.clock.advance(Duration::from_secs(TWO_DAYS));
    let due = scene.profile.due_rotation_rounds().unwrap();
    assert_eq!(due.len(), 1, "the round is sealed now");

    assert_eq!(not_finished(&scene), vec![network(b"public")]);
    scene.profile.complete_rotation_round(&due[0]).unwrap();
    assert_eq!(not_finished(&scene), Vec::<NetworkId>::new());
}

#[test]
fn a_removed_device_has_no_rotation_that_is_not_finished() {
    let (scene, _, _) = scene_with_a_pending_round();
    assert_eq!(
        not_finished(&scene),
        vec![network(b"public")],
        "control: the round is pending before the removal"
    );
    let mut removing = scene.first_devices();
    removing.add(device(5), new_key()).unwrap();
    removing.revoke(&scene.own_key()).unwrap();

    scene.receive(&scene.list(4, &removing)).unwrap();

    assert!(scene.profile.own_device_is_removed().unwrap());
    let stored = rotation_mark::load(&scene.profile.database)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.mailbox(&network(b"public")).unwrap().rounds().len(),
        1,
        "the round is still in the store"
    );
    assert_eq!(not_finished(&scene), Vec::<NetworkId>::new());
}

#[test]
fn the_read_seals_nothing_and_the_next_due_call_still_seals_the_round_itself() {
    let (scene, _, sibling) = scene_with_a_pending_round();
    scene.clock.advance(Duration::from_secs(TWO_DAYS));
    let stored = mark_bytes(&scene);

    let listed = not_finished(&scene);

    assert_eq!(listed, vec![network(b"public")]);
    assert_eq!(mark_bytes(&scene), stored, "no seal: not one byte changed");
    let due = scene.profile.due_rotation_rounds().unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].network(), &network(b"public"));
    assert_eq!(due[0].keys().copied().collect::<Vec<_>>(), vec![sibling]);
    assert_ne!(
        mark_bytes(&scene),
        stored,
        "control: the due call is the one that seals"
    );
}

#[test]
fn the_read_stores_no_clamp_of_a_clock_set_back_and_the_next_due_call_still_clamps() {
    let (scene, _, _) = scene_with_a_pending_round();
    let ten_days = 10 * 24 * 3_600;
    scene.clock.set_back(Duration::from_secs(ten_days));
    let stored = mark_bytes(&scene);

    let listed = not_finished(&scene);

    assert_eq!(listed, vec![network(b"public")]);
    assert_eq!(mark_bytes(&scene), stored, "no clamp: not one byte changed");
    assert_eq!(scene.profile.due_rotation_rounds(), Ok(Vec::new()));
    let clamped = rotation_mark::load(&scene.profile.database)
        .unwrap()
        .unwrap();
    let round = &clamped.mailbox(&network(b"public")).unwrap().rounds()[0];
    let now = NOW_SECONDS - ten_days;
    assert_eq!(
        (round.written_at(), round.deadline()),
        (now, now + TWO_DAYS),
        "control: the due call is the one that clamps"
    );
}

#[test]
fn a_stored_schedule_that_does_not_decode_is_an_error_and_is_left_as_it_is() {
    let (scene, _, _) = scene_with_a_pending_round();
    scene
        .profile
        .database
        .put(MARK_RECORD, b"not a mark")
        .unwrap();

    assert_eq!(
        scene.profile.rotations_not_finished(),
        Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState))
    );
    assert_eq!(mark_bytes(&scene), b"not a mark");
}
