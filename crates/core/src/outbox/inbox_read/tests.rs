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

/// A copy of the drained network whose acknowledgement may arrive in any mailbox.
const ANYWHERE: AckPlace<'_> = AckPlace {
    network: DRAINED,
    reach: AckReach::EveryNetwork,
};

/// A drain of [`DRAINED`] that `looked` into its mailbox, with these reads of the other ones and
/// a read of its own that is never looked at.
fn mailboxes(looked: Option<MailboxRead>, others: &[Option<u64>]) -> OwnMailboxes {
    let mut recorded: BTreeMap<_, _> = (0_u8..)
        .zip(others)
        .map(|(number, began)| (vec![number], *began))
        .collect();
    recorded.insert(DRAINED.to_vec(), None);
    OwnMailboxes {
        looked,
        recorded,
        ..OwnMailboxes::unread(DRAINED)
    }
}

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
        ANYWHERE,
        AckWait {
            sent_at: SENT_AT,
            due_at: DUE_AT,
        },
        now,
        &mailboxes(looked, others),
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
                ANYWHERE,
                late,
                DUE_AT + 60,
                &mailboxes(Some(EMPTY), &[Some(began)]),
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
        ANYWHERE,
        SENT_AT,
        now,
        &mailboxes(looked, others),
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
        let reads = mailboxes(Some(EMPTY), &[Some(now), began]);
        let settings = OutboxSettings::default();
        let verdict = ResealVerdict::Reseal;
        assert_eq!(
            waits_for_inbox(&settings, verdict, ANYWHERE, early, now, &reads),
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

/// Whether a due copy of `network` with this reach waits, in a drain that `looked` into the
/// mailbox of [`DRAINED`] and knows the reads of `recorded`.
fn waits_in(
    (network, reach): (&[u8], AckReach),
    looked: Option<MailboxRead>,
    recorded: &[(&[u8], Option<u64>)],
) -> bool {
    let recorded = recorded
        .iter()
        .map(|(network, began)| (network.to_vec(), *began));
    waits_for_inbox(
        &OutboxSettings::default(),
        ResealVerdict::Expire,
        AckPlace { network, reach },
        AckWait {
            sent_at: SENT_AT,
            due_at: DUE_AT,
        },
        DUE_AT,
        &OwnMailboxes {
            looked,
            recorded: recorded.collect(),
            ..OwnMailboxes::unread(DRAINED)
        },
    )
}

#[test]
fn a_copy_of_the_drained_network_asks_the_look_and_one_with_an_intro_copy_every_other_mailbox() {
    use AckReach::{EveryNetwork, OwnNetwork};
    let unread = [(DRAINED, Some(DUE_AT)), (&b"other"[..], None)];
    let read = [(DRAINED, None), (&b"other"[..], Some(DUE_AT))];
    for (reach, looked, recorded, waits) in [
        (OwnNetwork, Some(EMPTY), &unread, false),
        (OwnNetwork, None, &unread, true),
        (OwnNetwork, None, &read, true),
        (EveryNetwork, Some(EMPTY), &unread, true),
        (EveryNetwork, Some(EMPTY), &read, false),
        (EveryNetwork, None, &read, true),
    ] {
        let place = (DRAINED, reach);
        assert_eq!(waits_in(place, looked, recorded), waits, "{reach:?}");
    }
}

#[test]
fn a_copy_of_another_network_asks_the_recorded_read_of_its_own_mailbox_and_not_the_look() {
    use AckReach::{EveryNetwork, OwnNetwork};
    let (own, third) = (&b"own"[..], &b"third"[..]);
    let read = Some(DUE_AT);
    let early = Some(DUE_AT - 1);
    for (reach, recorded, waits) in [
        (OwnNetwork, vec![(own, read), (DRAINED, None)], false),
        (OwnNetwork, vec![(own, early), (DRAINED, read)], true),
        (OwnNetwork, vec![(own, None), (DRAINED, read)], true),
        (OwnNetwork, vec![(DRAINED, read)], true),
        (EveryNetwork, vec![(own, read), (DRAINED, read)], false),
        (EveryNetwork, vec![(own, read), (DRAINED, None)], true),
        (EveryNetwork, vec![(own, read), (third, early)], true),
    ] {
        for looked in [None, Some(EMPTY)] {
            let place = (own, reach);
            assert_eq!(waits_in(place, looked, &recorded), waits, "{recorded:?}");
        }
    }
}

#[test]
fn an_unread_drain_proves_nothing_for_any_copy() {
    let nothing = OwnMailboxes::unread(DRAINED);
    assert!(nothing.drains(DRAINED));
    assert!(!nothing.drains(b"own"));
    for network in [DRAINED, b"own"] {
        for reach in [AckReach::OwnNetwork, AckReach::EveryNetwork] {
            assert!(waits_in((network, reach), None, &[]));
        }
    }
}

#[test]
fn one_copy_that_reaches_every_network_widens_the_reach_of_its_message() {
    use AckReach::{EveryNetwork, OwnNetwork};
    for (one, other, both) in [
        (OwnNetwork, OwnNetwork, OwnNetwork),
        (OwnNetwork, EveryNetwork, EveryNetwork),
        (EveryNetwork, OwnNetwork, EveryNetwork),
        (EveryNetwork, EveryNetwork, EveryNetwork),
    ] {
        assert_eq!(one.with(other), both, "{one:?} and {other:?}");
    }
}
