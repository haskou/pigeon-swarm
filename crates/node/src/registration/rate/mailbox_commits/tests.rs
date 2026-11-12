// SPDX-License-Identifier: AGPL-3.0-only
//! The commit bucket of one mailbox (holder SL-PRE-PS1105, case C14): the burst
//! of sixteen, exact integer refill at one commit a minute, no entry that is
//! evicted, and a clock that steps back. Time is a base `Instant` plus a
//! `Duration`, so no test sleeps. The numbers are written as literals, never as
//! the constants they pin. The mark of refused versions (finding of the review of
//! PS-1105, case C22 of the adapters) has its own tests at the end.

use std::time::Duration;

use super::*;

const MINUTE: Duration = Duration::from_mins(1);
/// A version for the tests that are about tokens and not about the mark.
const ANY_VERSION: u64 = 7;
/// One nanosecond less than [`MINUTE`], spelled in nanoseconds so that no
/// `Duration` is subtracted.
const JUST_UNDER_A_MINUTE: Duration = Duration::from_nanos(60_000_000_000 - 1);

fn mailbox(n: u8) -> MailboxId {
    MailboxId::new([n; 32])
}

/// A base far enough from the start of the clock that a test can step back.
fn base() -> Instant {
    Instant::now() + Duration::from_hours(1)
}

/// Charges `id` `times` times at `now`, each after the bucket said yes.
fn spend(buckets: &mut MailboxCommitBuckets, id: &MailboxId, times: u32, now: Instant) {
    for _ in 0..times {
        assert!(buckets.has_token(id, ANY_VERSION, now));
        buckets.charge(id, now);
    }
}

#[test]
fn a_full_bucket_gives_sixteen_commits_then_refuses() {
    let (mut buckets, id, now) = (MailboxCommitBuckets::new(), mailbox(1), base());
    spend(&mut buckets, &id, 16, now);
    assert!(!buckets.has_token(&id, ANY_VERSION, now));
}

#[test]
fn a_mailbox_without_an_entry_has_a_full_bucket() {
    let (mut buckets, now) = (MailboxCommitBuckets::new(), base());
    assert!(buckets.has_token(&mailbox(1), ANY_VERSION, now));
    assert_eq!(buckets.tracked_mailboxes(), 0);
}

#[test]
fn has_token_spends_nothing() {
    let (mut buckets, id, now) = (MailboxCommitBuckets::new(), mailbox(1), base());
    for _ in 0..1_000 {
        assert!(buckets.has_token(&id, ANY_VERSION, now));
    }
    assert_eq!(buckets.tracked_mailboxes(), 0, "a check makes no entry");
    spend(&mut buckets, &id, 15, now);
    for _ in 0..1_000 {
        assert!(
            buckets.has_token(&id, ANY_VERSION, now),
            "one token is still there"
        );
    }
    spend(&mut buckets, &id, 1, now);
    assert!(!buckets.has_token(&id, ANY_VERSION, now));
}

#[test]
fn refill_is_exact_integer_one_commit_a_minute() {
    let (mut buckets, id, start) = (MailboxCommitBuckets::new(), mailbox(1), base());
    spend(&mut buckets, &id, 16, start);

    assert!(
        !buckets.has_token(&id, ANY_VERSION, start + JUST_UNDER_A_MINUTE),
        "59.999999999 s: no token yet"
    );
    assert!(
        buckets.has_token(&id, ANY_VERSION, start + MINUTE),
        "60 s: one token"
    );
    buckets.charge(&id, start + MINUTE);
    assert!(
        !buckets.has_token(&id, ANY_VERSION, start + MINUTE),
        "one token, one commit"
    );
    assert!(!buckets.has_token(&id, ANY_VERSION, start + MINUTE + JUST_UNDER_A_MINUTE));
    assert!(buckets.has_token(&id, ANY_VERSION, start + MINUTE + MINUTE));
}

#[test]
fn a_bucket_refills_to_sixteen_and_no_further() {
    let (mut buckets, id, start) = (MailboxCommitBuckets::new(), mailbox(1), base());
    spend(&mut buckets, &id, 16, start);
    // A day later the bucket is full, not overfull: sixteen commits, then none.
    let later = start + Duration::from_hours(24);
    spend(&mut buckets, &id, 16, later);
    assert!(!buckets.has_token(&id, ANY_VERSION, later));
}

#[test]
fn buckets_of_two_mailboxes_are_independent() {
    let (mut buckets, now) = (MailboxCommitBuckets::new(), base());
    let (drained, other) = (mailbox(1), mailbox(2));
    spend(&mut buckets, &drained, 16, now);
    assert!(!buckets.has_token(&drained, ANY_VERSION, now));
    assert!(buckets.has_token(&other, ANY_VERSION, now));
}

#[test]
fn a_bucket_that_is_full_again_is_dropped() {
    let (mut buckets, now) = (MailboxCommitBuckets::new(), base());
    for n in 1..=3 {
        spend(&mut buckets, &mailbox(n), 1, now);
    }
    assert_eq!(buckets.tracked_mailboxes(), 3);
    // One token is missing: the bucket is full again a minute later.
    let _ = buckets.has_token(&mailbox(9), ANY_VERSION, now + JUST_UNDER_A_MINUTE);
    assert_eq!(buckets.tracked_mailboxes(), 3, "not yet full again");
    let _ = buckets.has_token(&mailbox(9), ANY_VERSION, now + MINUTE);
    assert_eq!(buckets.tracked_mailboxes(), 0, "full again, so no entry");
}

#[test]
fn an_entry_that_is_not_full_again_is_never_evicted() {
    let (mut buckets, start) = (MailboxCommitBuckets::new(), base());
    let drained = mailbox(0);
    spend(&mut buckets, &drained, 16, start);
    // No cap and no eviction: thousands of other mailboxes do not push it out.
    for n in 1..=255 {
        for byte in 0..20 {
            let mut bytes = [n; 32];
            bytes[31] = byte;
            spend(&mut buckets, &MailboxId::new(bytes), 1, start);
        }
    }
    assert_eq!(buckets.tracked_mailboxes(), 255 * 20 + 1);
    assert!(
        !buckets.has_token(&drained, ANY_VERSION, start + JUST_UNDER_A_MINUTE),
        "the drained bucket was not reset by the others"
    );
}

#[test]
fn a_clock_step_back_refills_nothing() {
    let (mut buckets, id, now) = (MailboxCommitBuckets::new(), mailbox(1), base());
    spend(&mut buckets, &id, 16, now);
    let earlier = now.checked_sub(Duration::from_mins(10)).unwrap();
    assert!(
        !buckets.has_token(&id, ANY_VERSION, earlier),
        "an earlier instant gives nothing"
    );
    // A charge at an earlier instant neither refills nor rewinds the clock of
    // the bucket: the next token still comes a minute after `now`.
    buckets.charge(&id, earlier);
    assert!(!buckets.has_token(&id, ANY_VERSION, now + JUST_UNDER_A_MINUTE));
    assert!(buckets.has_token(&id, ANY_VERSION, now + MINUTE));
}

/// Drains the bucket of `id` and returns the instant the last token went.
fn drained(buckets: &mut MailboxCommitBuckets, id: &MailboxId) -> Instant {
    let now = base();
    spend(buckets, id, 16, now);
    now
}

#[test]
fn a_version_below_the_mark_is_refused_even_when_a_token_is_there() {
    let (mut buckets, id) = (MailboxCommitBuckets::new(), mailbox(1));
    let start = drained(&mut buckets, &id);
    assert!(!buckets.has_token(&id, 20, start));
    buckets.mark_refused(&id, 20);
    assert!(buckets.has_token(&id, 20, start + MINUTE), "at the mark");
    assert!(buckets.has_token(&id, 21, start + MINUTE), "above the mark");
    assert!(
        !buckets.has_token(&id, 19, start + MINUTE),
        "below the mark"
    );
    assert!(!buckets.has_token(&id, 3, start + MINUTE + MINUTE));
}

#[test]
fn a_refusal_below_the_mark_charges_nothing_and_a_version_at_the_mark_commits() {
    let (mut buckets, id) = (MailboxCommitBuckets::new(), mailbox(1));
    let start = drained(&mut buckets, &id);
    buckets.mark_refused(&id, 20);
    let later = start + MINUTE;
    for _ in 0..1_000 {
        assert!(!buckets.has_token(&id, 19, later), "the token is not spent");
    }
    assert!(buckets.has_token(&id, 20, later));
    buckets.charge(&id, later);
    assert!(!buckets.has_token(&id, 21, later), "that token was spent");
}

#[test]
fn the_mark_is_the_highest_refused_version_and_never_goes_down() {
    let (mut buckets, id) = (MailboxCommitBuckets::new(), mailbox(1));
    let start = drained(&mut buckets, &id);
    buckets.mark_refused(&id, 30);
    buckets.mark_refused(&id, 25);
    buckets.mark_refused(&id, 0);
    assert!(!buckets.has_token(&id, 29, start + MINUTE));
    assert!(buckets.has_token(&id, 30, start + MINUTE));
}

#[test]
fn a_charge_clears_the_mark() {
    let (mut buckets, id) = (MailboxCommitBuckets::new(), mailbox(1));
    let start = drained(&mut buckets, &id);
    buckets.mark_refused(&id, 30);
    buckets.charge(&id, start + MINUTE);
    // The next token, a minute on, takes a version below the old mark.
    assert!(buckets.has_token(&id, 10, start + MINUTE + MINUTE));
}

#[test]
fn the_mark_goes_with_its_entry_when_the_bucket_is_full_again() {
    let (mut buckets, id) = (MailboxCommitBuckets::new(), mailbox(1));
    let start = drained(&mut buckets, &id);
    buckets.mark_refused(&id, 30);
    let full_again = start + Duration::from_mins(16);
    assert!(buckets.has_token(&id, 1, full_again));
    assert_eq!(buckets.tracked_mailboxes(), 0);
}

#[test]
fn a_mailbox_without_an_entry_takes_no_mark() {
    let (mut buckets, id, now) = (MailboxCommitBuckets::new(), mailbox(1), base());
    buckets.mark_refused(&id, 30);
    assert_eq!(buckets.tracked_mailboxes(), 0);
    assert!(buckets.has_token(&id, 1, now));
}

#[test]
fn the_mark_of_one_mailbox_does_not_touch_another() {
    let (mut buckets, id) = (MailboxCommitBuckets::new(), mailbox(1));
    let start = drained(&mut buckets, &id);
    buckets.mark_refused(&id, 30);
    assert!(buckets.has_token(&mailbox(2), 1, start + MINUTE));
}

#[test]
fn debug_shows_the_entry_count_and_no_mailbox_id() {
    let (mut buckets, now) = (MailboxCommitBuckets::new(), base());
    let (first, second) = (mailbox(0xAB), mailbox(0xCD));
    buckets.charge(&first, now);
    buckets.charge(&second, now);
    assert_eq!(buckets.tracked_mailboxes(), 2);

    let shown = format!("{buckets:?}");
    assert_eq!(shown, "MailboxCommitBuckets { entries: 2, .. }");
    // Neither the way `MailboxId` renders itself nor the bytes behind it.
    for id in [&first, &second] {
        assert!(!shown.contains(&format!("{id:?}")));
    }
    assert!(!shown.contains("abababab") && !shown.contains("cdcdcdcd"));
}
