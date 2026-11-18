// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the rounds of one mailbox (ADR 0021 section 2.6, "When the
//! rotation runs"; spec section 4.5.7, "Rules of the pending mark"), on a
//! scripted time and a scripted draw: the draw is a closure that counts its
//! calls and answers what the test says.

use std::cell::Cell;

use super::{MailboxSchedule, RotationMark, key, mark_of, network, round, schedule, set_of};
use crate::error::{OwnDeviceError, StoreError};

/// The most the setting lets a rotation wait: 48 hours, in whole seconds.
const MAXIMUM: u64 = 172_800;

/// Joins `keys` at `now` with a draw that answers `deadline` and counts its calls.
fn join(
    schedule: &mut MailboxSchedule,
    keys: &[pigeon_crypto::device_auth::DeviceAuthPublicKey],
    now: u64,
    deadline: u64,
) -> usize {
    let draws = Cell::new(0);
    schedule
        .join(keys.to_vec(), (now, MAXIMUM), || {
            draws.set(draws.get() + 1);
            Ok::<_, StoreError>(deadline)
        })
        .unwrap();
    draws.get()
}

#[test]
fn a_revocation_learned_before_the_deadline_joins_the_round_with_no_new_draw() {
    let (first, second) = (key(), key());
    let mut mailbox = schedule(&[], vec![round(1_000, 5_000, false, &[first])]);
    assert_eq!(join(&mut mailbox, &[second], 4_999, 9_000), 0);
    assert_eq!(mailbox.rounds.len(), 1);
    let only = &mailbox.rounds[0];
    assert_eq!(
        (only.written_at, only.deadline, only.sealed),
        (1_000, 5_000, false)
    );
    assert_eq!(only.keys, set_of(&[first, second]));
}

#[test]
fn a_revocation_learned_after_the_deadline_starts_a_second_round_with_its_own_draw() {
    let (first, second) = (key(), key());
    for now in [5_000, 6_000] {
        let mut mailbox = schedule(&[], vec![round(1_000, 5_000, false, &[first])]);
        assert_eq!(
            join(&mut mailbox, &[second], now, now + 7_000),
            1,
            "now {now}"
        );
        assert_eq!(mailbox.rounds.len(), 2);
        assert!(mailbox.rounds[0].sealed, "the first round has started");
        assert_eq!(
            mailbox.rounds[0].keys,
            set_of(&[first]),
            "and completes as it is"
        );
        let second_round = &mailbox.rounds[1];
        assert_eq!(
            (
                second_round.written_at,
                second_round.deadline,
                second_round.sealed
            ),
            (now, now + 7_000, false)
        );
        assert_eq!(second_round.keys, set_of(&[second]));
    }
}

#[test]
fn a_mailbox_with_no_round_starts_its_first_with_a_draw() {
    let mut mailbox = MailboxSchedule::default();
    let new_key = key();
    assert_eq!(join(&mut mailbox, &[new_key], 100, 4_000), 1);
    assert_eq!(mailbox.rounds, vec![round(100, 4_000, false, &[new_key])]);
}

#[test]
fn a_key_learned_after_the_seal_never_joins_the_sealed_round() {
    let (first, late) = (key(), key());
    let mut mailbox = schedule(&[], vec![round(1_000, 5_000, false, &[first])]);
    assert_eq!(
        mailbox.seal_due(5_000).len(),
        1,
        "the rotation of the round started"
    );
    // The clock is set back below the deadline of the sealed round.
    assert_eq!(join(&mut mailbox, &[late], 2_000, 9_000), 1);
    assert_eq!(mailbox.rounds.len(), 2);
    assert_eq!(mailbox.rounds[0].keys, set_of(&[first]));
    assert_eq!(mailbox.rounds[1].keys, set_of(&[late]));
    mailbox.complete(&set_of(&[first])).unwrap();
    assert!(mailbox.is_rotated_for(&first));
    assert!(
        !mailbox.is_rotated_for(&late),
        "its rotation started before it was learned"
    );
}

#[test]
fn a_join_after_a_clock_set_back_below_a_sealed_round_clamps_it_and_stays_canonical() {
    let (first, late) = (key(), key());
    let mut mailbox = schedule(
        &[],
        vec![round(1_000_000, 1_000_000 + MAXIMUM, false, &[first])],
    );
    assert_eq!(mailbox.seal_due(1_000_000 + MAXIMUM).len(), 1);
    // The clock is corrected back to 500: far below the written_at of round 1.
    assert_eq!(join(&mut mailbox, &[late], 500, 900), 1);
    assert_eq!(mailbox.rounds.len(), 2);
    assert_eq!(
        (mailbox.rounds[0].written_at, mailbox.rounds[0].deadline),
        (500, 500 + MAXIMUM),
        "the sealed round is clamped by the join"
    );
    assert!(mailbox.rounds[0].sealed);
    assert_eq!(mailbox.rounds[1].written_at, 500);
    let mark = mark_of(vec![(network(b"public"), mailbox)]);
    assert_eq!(
        RotationMark::decode(&mark.encode()).as_ref(),
        Ok(&mark),
        "the record it would write decodes"
    );
}

#[test]
fn a_join_after_a_clock_set_back_clamps_an_open_round_and_joins_it() {
    let (first, second) = (key(), key());
    let mut mailbox = schedule(
        &[],
        vec![round(1_000_000, 1_000_000 + MAXIMUM, false, &[first])],
    );
    assert_eq!(join(&mut mailbox, &[second], 500, 900), 0);
    assert_eq!(mailbox.rounds.len(), 1);
    assert_eq!(
        (mailbox.rounds[0].written_at, mailbox.rounds[0].deadline),
        (500, 500 + MAXIMUM)
    );
    assert_eq!(mailbox.rounds[0].keys, set_of(&[first, second]));
}

#[test]
fn a_clock_set_back_cannot_hold_the_rotation_off() {
    let key_a = key();
    let mut mailbox = schedule(&[], vec![round(1_000_000, 1_150_000, false, &[key_a])]);
    assert!(mailbox.clamp(100, MAXIMUM));
    assert_eq!(mailbox.rounds[0].written_at, 100);
    assert_eq!(mailbox.rounds[0].deadline, 100 + MAXIMUM);
    assert_eq!(
        mailbox.seal_due(100 + MAXIMUM).len(),
        1,
        "due once the maximum has passed"
    );
}

#[test]
fn a_clamp_never_moves_a_deadline_later() {
    let key_a = key();
    let mut mailbox = schedule(&[], vec![round(1_000, 4_000, false, &[key_a])]);
    assert!(mailbox.clamp(500, MAXIMUM));
    assert_eq!(
        mailbox.rounds[0].deadline, 4_000,
        "the earlier deadline stays"
    );
    assert_eq!(mailbox.rounds[0].written_at, 500);
}

#[test]
fn a_round_written_at_or_before_now_is_not_clamped() {
    let key_a = key();
    let original = vec![round(1_000, 900_000, false, &[key_a])];
    for now in [1_000, 1_001] {
        let mut mailbox = schedule(&[], original.clone());
        assert!(!mailbox.clamp(now, MAXIMUM), "now {now}");
        assert_eq!(mailbox.rounds, original);
    }
}

#[test]
fn a_round_is_sealed_when_its_deadline_is_reached_and_not_before() {
    let key_a = key();
    let mut mailbox = schedule(&[], vec![round(1_000, 5_000, false, &[key_a])]);
    assert_eq!(mailbox.seal_due(4_999).len(), 0);
    assert!(!mailbox.rounds[0].sealed);
    assert_eq!(mailbox.seal_due(5_000), vec![set_of(&[key_a])]);
    assert!(mailbox.rounds[0].sealed);
}

#[test]
fn a_sealed_round_is_returned_again_until_it_completes() {
    let key_a = key();
    let mut mailbox = schedule(&[], vec![round(1_000, 5_000, true, &[key_a])]);
    // Even with the clock set back below the deadline: the rotation has started.
    assert_eq!(mailbox.seal_due(10), vec![set_of(&[key_a])]);
    assert_eq!(mailbox.seal_due(6_000), vec![set_of(&[key_a])]);
}

#[test]
fn completing_the_first_round_leaves_the_second_pending() {
    let (first, second, earlier) = (key(), key(), key());
    let mut mailbox = schedule(
        &[earlier],
        vec![round(1, 2, true, &[first]), round(3, 9, false, &[second])],
    );
    mailbox.complete(&set_of(&[first])).unwrap();
    assert!(mailbox.is_rotated_for(&first) && mailbox.is_rotated_for(&earlier));
    assert!(!mailbox.is_rotated_for(&second));
    assert_eq!(mailbox.rounds, vec![round(3, 9, false, &[second])]);
}

#[test]
fn a_round_that_is_unsealed_unknown_or_already_complete_cannot_be_completed() {
    let (pending, other) = (key(), key());
    let mut mailbox = schedule(&[], vec![round(1, 2, false, &[pending])]);
    let refused = Err(StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown));
    assert_eq!(mailbox.complete(&set_of(&[pending])), refused, "unsealed");
    assert_eq!(mailbox.complete(&set_of(&[other])), refused, "unknown");
    assert_eq!(
        mailbox.complete(&set_of(&[pending, other])),
        refused,
        "not exactly its keys"
    );
    mailbox.seal_due(2);
    mailbox.complete(&set_of(&[pending])).unwrap();
    assert_eq!(mailbox.complete(&set_of(&[pending])), refused, "twice");
}

#[test]
fn a_mailbox_knows_a_key_as_rotated_for_and_in_any_round() {
    let (rotated, sealed, open, stranger) = (key(), key(), key(), key());
    let mailbox = schedule(
        &[rotated],
        vec![round(1, 2, true, &[sealed]), round(3, 9, false, &[open])],
    );
    assert!([rotated, sealed, open].iter().all(|key| mailbox.knows(key)));
    assert!(!mailbox.knows(&stranger));
}

#[test]
fn a_failing_draw_changes_nothing() {
    let (first, second) = (key(), key());
    let before = schedule(&[], vec![round(1_000, 5_000, false, &[first])]);
    let mut mailbox = before.clone();
    let refused = StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged);
    let outcome = mailbox.join(vec![second], (6_000, MAXIMUM), || Err(refused));
    assert_eq!(outcome, Err(refused));
    assert_eq!(
        mailbox, before,
        "the due round is not sealed by a join that failed"
    );
}

#[test]
fn a_deadline_that_is_not_later_than_now_is_refused() {
    let new_key = key();
    for deadline in [99, 100] {
        let mut mailbox = MailboxSchedule::default();
        let outcome = mailbox.join(vec![new_key], (100, MAXIMUM), || {
            Ok::<_, StoreError>(deadline)
        });
        assert_eq!(
            outcome,
            Err(StoreError::OwnDevice(
                OwnDeviceError::RotationDeadlineInvalid
            )),
            "deadline {deadline}"
        );
        assert_eq!(mailbox, MailboxSchedule::default());
    }
}
