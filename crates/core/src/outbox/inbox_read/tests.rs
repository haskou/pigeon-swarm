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

/// The network that every drain of these tests is of.
const DRAINED: &[u8] = b"drained";

/// Another network with an own mailbox, whose reads are only recorded.
const ELSEWHERE: &[u8] = b"elsewhere";

/// A drain of [`DRAINED`] that `looked` into its mailbox and knows the reads of `recorded`.
fn mailboxes(looked: Option<MailboxRead>, recorded: &[(&[u8], Option<u64>)]) -> OwnMailboxes {
    let recorded = recorded
        .iter()
        .map(|(network, began)| (network.to_vec(), *began));
    OwnMailboxes {
        looked,
        recorded: recorded.collect(),
        ..OwnMailboxes::unread(DRAINED)
    }
}

/// Whether a copy of `network` that `verdict` would move at `now` waits, with these reads.
fn waits(verdict: ResealVerdict, network: &[u8], now: u64, mailboxes: &OwnMailboxes) -> bool {
    let wait = AckWait {
        sent_at: SENT_AT,
        due_at: DUE_AT,
    };
    let settings = OutboxSettings::default();
    waits_for_inbox(&settings, verdict, network, wait, now, mailboxes)
}

/// Whether a copy of [`ELSEWHERE`] that is due waits at `now`, when the last empty read of its
/// mailbox began at `began`.
fn waits_elsewhere(now: u64, began: Option<u64>) -> bool {
    let reads = mailboxes(None, &[(ELSEWHERE, began)]);
    waits(ResealVerdict::GiveUp, ELSEWHERE, now, &reads)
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
            waits(
                ResealVerdict::Expire,
                DRAINED,
                DUE_AT,
                &mailboxes(Some(read), &[])
            ),
            !empty,
            "{read:?}"
        );
    }
    assert!(
        waits(
            ResealVerdict::Expire,
            DRAINED,
            DUE_AT,
            &mailboxes(None, &[])
        ),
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
        let (unread, empty) = (mailboxes(None, &[]), mailboxes(Some(EMPTY), &[]));
        assert_eq!(
            waits(verdict, DRAINED, DUE_AT, &unread),
            held,
            "{verdict:?}"
        );
        assert!(!waits(verdict, DRAINED, DUE_AT, &empty), "{verdict:?}");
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
        assert_eq!(waits_elsewhere(now, Some(began)), !proof, "{what}");
    }
}

#[test]
fn the_read_must_begin_at_the_stored_due_time_whatever_the_setting_says() {
    let late = AckWait {
        sent_at: SENT_AT,
        due_at: DUE_AT + 60,
    };
    let settings = OutboxSettings::default();
    for (began, proof) in [(DUE_AT, false), (DUE_AT + 59, false), (DUE_AT + 60, true)] {
        let reads = mailboxes(None, &[(ELSEWHERE, Some(began))]);
        let verdict = ResealVerdict::GiveUp;
        let waits = waits_for_inbox(&settings, verdict, ELSEWHERE, late, DUE_AT + 60, &reads);
        assert_eq!(waits, !proof, "{began}");
    }
}

#[test]
fn a_copy_of_the_drained_network_asks_the_look_and_no_recorded_read() {
    let read = Some(DUE_AT);
    for (what, looked, recorded, expected) in [
        (
            "another mailbox was never read",
            Some(EMPTY),
            (read, None),
            false,
        ),
        (
            "nothing is recorded as read",
            Some(EMPTY),
            (None, None),
            false,
        ),
        ("the look was not answered", None, (read, read), true),
    ] {
        let reads = mailboxes(looked, &[(DRAINED, recorded.0), (ELSEWHERE, recorded.1)]);
        assert_eq!(
            waits(ResealVerdict::Reseal, DRAINED, DUE_AT, &reads),
            expected,
            "{what}"
        );
    }
}

#[test]
fn a_copy_of_another_network_asks_the_recorded_read_of_its_own_mailbox_and_nothing_else() {
    let (read, early) = (Some(DUE_AT), Some(DUE_AT - 1));
    let third = &b"third"[..];
    for (what, recorded, expected) in [
        (
            "its own alone was read",
            vec![(ELSEWHERE, read), (third, None)],
            false,
        ),
        (
            "its own was read early",
            vec![(ELSEWHERE, early), (third, read)],
            true,
        ),
        (
            "its own was never read",
            vec![(ELSEWHERE, None), (DRAINED, read)],
            true,
        ),
        (
            "its own is not known",
            vec![(DRAINED, read), (third, read)],
            true,
        ),
    ] {
        for looked in [None, Some(EMPTY)] {
            let reads = mailboxes(looked, &recorded);
            assert_eq!(
                waits(ResealVerdict::Expire, ELSEWHERE, DUE_AT, &reads),
                expected,
                "{what}"
            );
        }
    }
}

/// The end of the age limit of seven days of a text sent at `SENT_AT`.
const AGE_END: u64 = SENT_AT + 7 * 24 * 3600;

/// What the age limit does at `now` to a queued copy of `kind` in `network`, with these reads.
fn age(kind: CopyKind, network: &[u8], now: u64, mailboxes: &OwnMailboxes) -> QueuedAge {
    let settings = OutboxSettings::default();
    queued_age(&settings, kind, network, SENT_AT, now, mailboxes)
}

/// What a copy of the re-sealed round in [`ELSEWHERE`] may do at `now`, when the last empty read of
/// its mailbox began at `began`.
fn age_elsewhere(now: u64, began: Option<u64>) -> QueuedAge {
    let reads = mailboxes(None, &[(ELSEWHERE, began)]);
    age(CopyKind::Message(Round::Reseal), ELSEWHERE, now, &reads)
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
        let (unread, empty) = (mailboxes(None, &[]), mailboxes(Some(EMPTY), &[]));
        let age_at = |now, reads| age(kind, DRAINED, now, reads);
        assert_eq!(age_at(AGE_END - 1, &unread), below, "{kind:?}");
        assert_eq!(age_at(AGE_END - 1, &empty), QueuedAge::Within);
        assert_eq!(age_at(AGE_END, &unread), at, "{kind:?}");
        assert_eq!(age_at(AGE_END, &empty), QueuedAge::Ends);
    }
}

#[test]
fn at_the_age_limit_the_mailbox_of_the_copy_needs_an_empty_read_that_began_at_it_or_later() {
    for (began, expected) in [
        (Some(AGE_END), QueuedAge::Ends),
        (Some(AGE_END - 1), QueuedAge::WaitsForInbox),
        (None, QueuedAge::WaitsForInbox),
    ] {
        assert_eq!(age_elsewhere(AGE_END, began), expected, "{began:?}");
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
        let reads = mailboxes(None, &[(ELSEWHERE, began)]);
        let settings = OutboxSettings::default();
        let verdict = ResealVerdict::Reseal;
        assert_eq!(
            waits_for_inbox(&settings, verdict, ELSEWHERE, early, now, &reads),
            !proof,
            "{began:?}"
        );
    }
}

#[test]
fn below_the_age_limit_the_mailbox_of_the_copy_needs_a_recent_read_since_the_text_was_written() {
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
        assert_eq!(age_elsewhere(now, Some(began)), expected, "{what}");
    }
}

#[test]
fn an_unread_drain_proves_nothing_for_any_copy() {
    let nothing = OwnMailboxes::unread(DRAINED);
    assert!(nothing.drains(DRAINED));
    assert!(!nothing.drains(ELSEWHERE));
    for network in [DRAINED, ELSEWHERE] {
        assert!(waits(ResealVerdict::Expire, network, DUE_AT, &nothing));
    }
}
