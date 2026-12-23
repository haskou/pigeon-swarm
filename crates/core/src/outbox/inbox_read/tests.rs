// SPDX-License-Identifier: AGPL-3.0-only
//! The table of the rule that the inbox comes first: which reads are a proof, and which verdicts
//! need one.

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
        SENT_AT,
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
