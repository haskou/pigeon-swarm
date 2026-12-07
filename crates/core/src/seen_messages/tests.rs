// SPDX-License-Identifier: AGPL-3.0-only

use std::time::Duration;

use pigeon_proto::intro::MAX_INTRO_EXPIRY_DAYS;

use super::*;
use crate::outbox::settings::{LONGEST_AGE, LONGEST_RESEAL_WAIT, OutboxSettings};

fn holding(account: u8, count: usize) -> Holding<u8> {
    Holding { account, count }
}

fn candidate(form: SeenForm, first_seen: u64, name: u8) -> Candidate<u8> {
    Candidate {
        form,
        first_seen,
        name,
    }
}

#[test]
fn the_total_cap_is_two_to_the_sixteenth_and_covers_a_full_history() {
    // The history keeps at most 64 MiB per profile; its smallest row (a one-byte text) is 1 035
    // bytes with its name and tag, so a full history shows 64 839 messages.
    const HISTORY_PROFILE_BYTES: usize = 64 * 1024 * 1024;
    const SMALLEST_ROW_BYTES: usize = 1_035;
    assert_eq!(TOTAL_CAP, 1 << 16);
    assert_eq!(HISTORY_PROFILE_BYTES / SMALLEST_ROW_BYTES, 64_839);
    const { assert!(TOTAL_CAP >= HISTORY_PROFILE_BYTES / SMALLEST_ROW_BYTES) };
}

#[test]
fn the_sender_cap_is_the_default_awaiting_per_account_and_a_sixteenth_of_the_total() {
    assert_eq!(PER_SENDER_CAP, TOTAL_CAP / 16);
    let awaiting = OutboxSettings::default().awaiting_per_account();
    assert_eq!(PER_SENDER_CAP, usize::try_from(awaiting).unwrap());
}

#[test]
fn the_sender_cap_covers_the_ids_of_the_widest_reseal_wait() {
    // 585 ids a day for the widest wait of 7 days is 4 095 ids, which the cap holds.
    let days = LONGEST_RESEAL_WAIT.as_secs() / 86_400;
    assert_eq!(days, 7);
    assert!(585 * usize::try_from(days).unwrap() <= PER_SENDER_CAP);
}

#[test]
fn the_expiry_covers_a_reseal_wait_a_queued_copy_and_an_intro_blob() {
    let intro = Duration::from_hours(u64::from(MAX_INTRO_EXPIRY_DAYS) * 24);
    let longest_copy_trail = LONGEST_RESEAL_WAIT + LONGEST_AGE + intro;
    assert_eq!(LONGEST_RESEAL_WAIT, Duration::from_hours(7 * 24));
    assert_eq!(LONGEST_AGE, Duration::from_hours(30 * 24));
    assert_eq!(intro, Duration::from_hours(30 * 24));
    assert_eq!(longest_copy_trail, Duration::from_hours(67 * 24));
    assert!(EXPIRY >= longest_copy_trail);
    assert_eq!(EXPIRY, Duration::from_hours(90 * 24));
}

#[test]
fn the_sweep_runs_daily_in_chunks_of_one_hundred() {
    assert_eq!(SWEEP_PERIOD, Duration::from_hours(24));
    assert_eq!(SWEEP_CHUNK, 100);
}

#[test]
fn an_entry_expires_at_exactly_ninety_days_and_not_a_second_before() {
    let first_seen = 1_000_000;
    let lifetime = EXPIRY.as_secs();
    assert!(!is_expired(first_seen, first_seen + lifetime - 1));
    assert!(is_expired(first_seen, first_seen + lifetime));
    assert!(is_expired(first_seen, first_seen + lifetime + 1));
}

#[test]
fn an_entry_first_seen_in_the_future_is_kept() {
    assert!(!is_expired(2_000, 1_000));
    assert!(!is_expired(u64::MAX, 1_000));
    assert!(!is_expired(u64::MAX, u64::MAX));
}

#[test]
fn a_shown_entry_of_an_accepted_correspondent_is_acknowledged_again() {
    assert_eq!(
        duplicate_action(SeenForm::Shown, true),
        DuplicateAction::ReAcknowledge
    );
}

#[test]
fn an_owed_entry_or_a_stranger_gets_nothing() {
    assert_eq!(
        duplicate_action(SeenForm::Owed, true),
        DuplicateAction::Drop
    );
    assert_eq!(
        duplicate_action(SeenForm::Shown, false),
        DuplicateAction::Drop
    );
    assert_eq!(
        duplicate_action(SeenForm::Owed, false),
        DuplicateAction::Drop
    );
}

#[test]
fn the_account_that_holds_the_most_gives_an_entry_up() {
    let holdings = [holding(1, 5), holding(2, 9), holding(3, 7)];
    assert_eq!(fair_share_victim(&holdings), Some(2));
}

#[test]
fn of_accounts_that_hold_the_most_the_lowest_account_gives_up_whatever_their_order() {
    let holdings = [holding(7, 4), holding(3, 4), holding(5, 4), holding(1, 3)];
    assert_eq!(fair_share_victim(&holdings), Some(3));
    let reversed = [holding(1, 3), holding(5, 4), holding(3, 4), holding(7, 4)];
    assert_eq!(fair_share_victim(&reversed), Some(3));
}

#[test]
fn an_account_that_holds_fewer_never_gives_up_for_one_that_holds_more() {
    for fewest in 0..3_u8 {
        let mut holdings = [holding(0, 6), holding(1, 6), holding(2, 6)];
        holdings[usize::from(fewest)].count = 2;
        assert_ne!(fair_share_victim(&holdings), Some(fewest));
    }
}

#[test]
fn an_empty_set_has_no_victim() {
    assert_eq!(fair_share_victim::<u8>(&[]), None);
}

#[test]
fn the_oldest_shown_entry_goes_before_any_owed_one() {
    let entries = [
        candidate(SeenForm::Owed, 1, 1),
        candidate(SeenForm::Shown, 20, 2),
        candidate(SeenForm::Shown, 10, 3),
    ];
    assert_eq!(eviction_pick(&entries), Some(2));
}

#[test]
fn of_two_shown_entries_first_seen_together_the_lower_name_goes() {
    let entries = [
        candidate(SeenForm::Shown, 10, 9),
        candidate(SeenForm::Shown, 10, 4),
        candidate(SeenForm::Shown, 11, 1),
    ];
    assert_eq!(eviction_pick(&entries), Some(1));
}

#[test]
fn with_no_shown_entry_the_oldest_owed_one_goes() {
    let entries = [
        candidate(SeenForm::Owed, 30, 1),
        candidate(SeenForm::Owed, 20, 7),
        candidate(SeenForm::Owed, 20, 5),
    ];
    assert_eq!(eviction_pick(&entries), Some(2));
}

#[test]
fn an_account_with_no_entry_gives_none_up() {
    assert_eq!(eviction_pick::<u8>(&[]), None);
}
