// SPDX-License-Identifier: AGPL-3.0-only
//! The table of the rule that the inbox comes first: which reads are a proof, which verdicts need
//! one, and which queued copies need one before they are sent and at their age limit.

use super::*;
use crate::outbox::state::DropReason;

/// When a node took the copy of these tests, in unix seconds.
const SENT_AT: u64 = 1_800_000_000;

/// The end of the wait of 72 hours: the copy is due from here on.
const DUE_AT: u64 = SENT_AT + 72 * 3600;

/// The longest delay of the default settings: 16 minutes.
const LONGEST_DELAY: u64 = 16 * 60;

const EMPTY: MailboxRead = MailboxRead {
    full: false,
    all_handled: true,
};

/// Whether a copy that `verdict` would move at `now` waits, with these reads.
fn waits(
    verdict: ResealVerdict,
    now: u64,
    looked: Option<MailboxRead>,
    others: &[Option<u64>],
) -> bool {
    waits_for_inbox(
        &OutboxSettings::default(),
        verdict,
        AckWait {
            sent_at: SENT_AT,
            due_at: DUE_AT,
        },
        now,
        &OwnMailboxes {
            looked,
            others: others.to_vec(),
        },
    )
}

#[test]
fn a_read_proves_the_inbox_only_when_it_is_not_full_and_every_blob_is_handled() {
    for (full, all_handled, empty) in [
        (false, true, true),
        (true, true, false),
        (false, false, false),
        (true, false, false),
    ] {
        let read = MailboxRead { full, all_handled };

        assert_eq!(read.is_to_empty(), empty, "{read:?}");
        assert_eq!(
            waits(ResealVerdict::Expire, DUE_AT, Some(read), &[]),
            !empty,
            "{read:?}"
        );
    }
    assert!(
        waits(ResealVerdict::Expire, DUE_AT, None, &[]),
        "a mailbox that did not answer proves nothing"
    );
}

#[test]
fn only_a_verdict_that_rests_on_a_missing_acknowledgement_waits_for_the_inbox() {
    for (verdict, held) in [
        (ResealVerdict::Expire, true),
        (ResealVerdict::GiveUp, true),
        (ResealVerdict::Reseal, true),
        (ResealVerdict::NotDue, false),
        (ResealVerdict::WaitForGate, false),
        (ResealVerdict::Drop(DropReason::HistoryGone), false),
    ] {
        assert_eq!(waits(verdict, DUE_AT, None, &[]), held, "{verdict:?}");
        assert!(!waits(verdict, DUE_AT, Some(EMPTY), &[]), "{verdict:?}");
    }
}

#[test]
fn a_read_before_due_after_now_or_older_than_the_longest_delay_is_no_proof() {
    let now = DUE_AT + LONGEST_DELAY + 100;
    for (what, now, began, proof) in [
        ("one second before due", DUE_AT, DUE_AT - 1, false),
        ("at due", DUE_AT, DUE_AT, true),
        ("one second after due", DUE_AT + 1, DUE_AT + 1, true),
        ("one second before now", now, now - 1, true),
        ("one second after now", now, now + 1, false),
        ("at the longest delay", now, now - LONGEST_DELAY, true),
        (
            "one below the longest delay",
            now,
            now - LONGEST_DELAY + 1,
            true,
        ),
        (
            "one over the longest delay",
            now,
            now - LONGEST_DELAY - 1,
            false,
        ),
    ] {
        assert_eq!(
            waits(ResealVerdict::Reseal, now, Some(EMPTY), &[Some(began)]),
            !proof,
            "{what}"
        );
    }
}

#[test]
fn the_read_must_begin_at_the_stored_due_time_whatever_the_setting_says() {
    let late = AckWait {
        sent_at: SENT_AT,
        due_at: DUE_AT + 60,
    };
    for (began, proof) in [(DUE_AT, false), (DUE_AT + 59, false), (DUE_AT + 60, true)] {
        assert_eq!(
            waits_for_inbox(
                &OutboxSettings::default(),
                ResealVerdict::GiveUp,
                late,
                DUE_AT + 60,
                &OwnMailboxes {
                    looked: Some(EMPTY),
                    others: vec![Some(began)],
                },
            ),
            !proof,
            "{began}"
        );
    }
}

#[test]
fn every_other_mailbox_needs_its_own_empty_read() {
    let read = Some(DUE_AT);
    assert!(!waits(
        ResealVerdict::Reseal,
        DUE_AT,
        Some(EMPTY),
        &[read, read]
    ));
    assert!(waits(
        ResealVerdict::Reseal,
        DUE_AT,
        Some(EMPTY),
        &[read, None]
    ));
    assert!(waits(
        ResealVerdict::Reseal,
        DUE_AT,
        Some(EMPTY),
        &[None, read]
    ));
    assert!(
        waits(ResealVerdict::Reseal, DUE_AT, None, &[read, read]),
        "the reads of the others do not stand for the drained mailbox"
    );
}

/// The end of the age limit of seven days of a text sent at `SENT_AT`.
const AGE_END: u64 = SENT_AT + 7 * 24 * 3600;

/// What the age limit does at `now` to a queued copy of `kind`, with these reads.
fn age(kind: CopyKind, now: u64, looked: Option<MailboxRead>, others: &[Option<u64>]) -> QueuedAge {
    queued_age(
        &OutboxSettings::default(),
        kind,
        SENT_AT,
        now,
        &OwnMailboxes {
            looked,
            others: others.to_vec(),
        },
    )
}

#[test]
fn only_a_copy_of_the_re_sealed_round_waits_for_the_inbox_before_and_at_its_age_limit() {
    for (kind, below, at) in [
        (CopyKind::Control, QueuedAge::Within, QueuedAge::Ends),
        (
            CopyKind::Message(Round::First),
            QueuedAge::Within,
            QueuedAge::Ends,
        ),
        (
            CopyKind::Message(Round::Reseal),
            QueuedAge::WaitsForInbox,
            QueuedAge::WaitsForInbox,
        ),
    ] {
        assert_eq!(age(kind, AGE_END - 1, None, &[]), below, "{kind:?}");
        assert_eq!(age(kind, AGE_END - 1, Some(EMPTY), &[]), QueuedAge::Within);
        assert_eq!(age(kind, AGE_END, None, &[]), at, "{kind:?}");
        assert_eq!(age(kind, AGE_END, Some(EMPTY), &[]), QueuedAge::Ends);
    }
}

#[test]
fn at_the_age_limit_every_other_mailbox_needs_an_empty_read_that_began_at_it_or_later() {
    let reseal = CopyKind::Message(Round::Reseal);
    for (others, expected) in [
        ([Some(AGE_END), Some(AGE_END)], QueuedAge::Ends),
        ([Some(AGE_END), Some(AGE_END - 1)], QueuedAge::WaitsForInbox),
        ([None, Some(AGE_END)], QueuedAge::WaitsForInbox),
    ] {
        assert_eq!(age(reseal, AGE_END, Some(EMPTY), &others), expected);
    }
}

#[test]
fn a_copy_that_is_due_early_waits_for_an_empty_read_since_then() {
    let early = AckWait {
        sent_at: SENT_AT,
        due_at: SENT_AT + 3600,
    };
    let now = early.due_at + 60;
    for (began, proof) in [
        (None, false),
        (Some(early.due_at - 1), false),
        (Some(early.due_at), true),
        (Some(now), true),
    ] {
        let mailboxes = OwnMailboxes {
            looked: Some(EMPTY),
            others: vec![Some(now), began],
        };
        let settings = OutboxSettings::default();
        assert_eq!(
            waits_for_inbox(&settings, ResealVerdict::Reseal, early, now, &mailboxes),
            !proof,
            "{began:?}"
        );
    }
}

#[test]
fn below_the_age_limit_every_other_mailbox_needs_a_recent_empty_read_since_the_text_was_written() {
    let reseal = CopyKind::Message(Round::Reseal);
    let later = DUE_AT + LONGEST_DELAY + 100;
    for (what, now, began, expected) in [
        (
            "one second before the text",
            SENT_AT + 60,
            SENT_AT - 1,
            QueuedAge::WaitsForInbox,
        ),
        ("at the text", SENT_AT + 60, SENT_AT, QueuedAge::Within),
        (
            "one second before the first copy could be due",
            DUE_AT,
            DUE_AT - 1,
            QueuedAge::Within,
        ),
        (
            "at the longest delay",
            later,
            later - LONGEST_DELAY,
            QueuedAge::Within,
        ),
        (
            "one over the longest delay",
            later,
            later - LONGEST_DELAY - 1,
            QueuedAge::WaitsForInbox,
        ),
    ] {
        let read = [Some(began)];
        assert_eq!(age(reseal, now, Some(EMPTY), &read), expected, "{what}");
    }
}
