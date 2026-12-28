// SPDX-License-Identifier: AGPL-3.0-only
//! The state of a message from its copies, one test per row of the table, and
//! what the runtime keeps of the messages it follows.

use std::cell::RefCell;

use pigeon_sdk::handle::MAX_HISTORY_PAGE_SIZE;
use pigeon_sdk::{CopyOfRow, DeliveryState, DroppedReason, FailedReason, HandleError, RowDelivery};

use super::{Follow, Seen, answers, copies_of, fold, seen};
use crate::model::shell::strings::chat::{Loudness, delivery_words};
use crate::port::chat::{AccountKey, Delivery, EndedWhy, Rest, RowKey, Told, Trust};
use crate::port::doubles::block_on;
use crate::port::doubles::chat::{key, row};
use crate::test_probes::{english, spanish};

/// A copy of a text that is not sealed yet.
const KEPT: CopyOfRow = CopyOfRow::State(DeliveryState::Pending);

/// A copy that waits, taken by a node, with no answer, lost, and forgotten.
const WAITS: CopyOfRow = CopyOfRow::State(DeliveryState::Queued);
const TAKEN: CopyOfRow = CopyOfRow::State(DeliveryState::Sent);
const UNANSWERED: CopyOfRow = CopyOfRow::State(DeliveryState::Failed(FailedReason::Unanswered));
const LOST: CopyOfRow = CopyOfRow::State(DeliveryState::Failed(FailedReason::Expired));
const GONE: CopyOfRow = CopyOfRow::Gone;

/// A copy that a node took and nobody confirmed, for a contact who accepted once.
const UNACKNOWLEDGED: CopyOfRow =
    CopyOfRow::State(DeliveryState::Failed(FailedReason::Unacknowledged));

/// A copy dropped because its device left the contact.
const REVOKED: CopyOfRow = CopyOfRow::State(DeliveryState::Dropped(DroppedReason::Revoked));
const NOT_ACTIVE: CopyOfRow =
    CopyOfRow::State(DeliveryState::Dropped(DroppedReason::DeviceNotActive));

/// A copy that ended because this device was removed from its account: never
/// sealed, and queued with no word of a node.
const REMOVED_KEPT: CopyOfRow = CopyOfRow::State(DeliveryState::Dropped(
    DroppedReason::OwnDeviceRemovedUnsent,
));
const REMOVED_QUEUED: CopyOfRow = CopyOfRow::State(DeliveryState::Dropped(
    DroppedReason::OwnDeviceRemovedQueued,
));

/// The same when the use of the network of the copy ended on this device.
const ENDED_KEPT: CopyOfRow =
    CopyOfRow::State(DeliveryState::Dropped(DroppedReason::NetworkEndedUnsent));
const ENDED_QUEUED: CopyOfRow =
    CopyOfRow::State(DeliveryState::Dropped(DroppedReason::NetworkEndedQueued));

/// The state of a message with `copies`, one for each device of the contact.
fn of(copies: &[CopyOfRow]) -> Delivery {
    with_keys(copies, Trust::NotVerified)
}

/// The same with this `trust` in the contact.
fn with_keys(copies: &[CopyOfRow], trust: Trust) -> Delivery {
    fold(copies.len(), copies, trust)
}

#[test]
fn an_unknown_row_an_empty_list_and_too_many_copies_claim_nothing() {
    let (devices, copies) = copies_of(&RowDelivery::Unknown);
    assert_eq!(
        fold(devices, &copies, Trust::NotVerified),
        Delivery::NotKnown
    );
    assert_eq!(fold(2, &[], Trust::NotVerified), Delivery::NotKnown);
    assert_eq!(
        fold(1, &[TAKEN, TAKEN], Trust::NotVerified),
        Delivery::NotKnown
    );
    // The control: as many copies as devices.
    assert_eq!(fold(2, &[TAKEN, TAKEN], Trust::NotVerified), Delivery::Sent);
}

#[test]
fn a_copy_that_waits_beside_one_a_node_took_is_partly_waiting() {
    assert_eq!(of(&[WAITS, TAKEN]), Delivery::Partly(Rest::Waiting));
    assert_eq!(of(&[TAKEN, LOST, WAITS]), Delivery::Partly(Rest::Waiting));
}

#[test]
fn an_unanswered_copy_beside_a_waiting_one_is_partly_waiting() {
    assert_eq!(of(&[UNANSWERED, WAITS]), Delivery::Partly(Rest::Waiting));
}

#[test]
fn a_waiting_copy_beside_a_lost_or_a_forgotten_one_is_waiting() {
    for copies in [&[WAITS][..], &[WAITS, LOST], &[WAITS, GONE]] {
        assert_eq!(of(copies), Delivery::Waiting, "{copies:?}");
    }
}

#[test]
fn a_lost_copy_beside_a_forgotten_one_is_partly_lost() {
    assert_eq!(of(&[LOST, GONE]), Delivery::Partly(Rest::Lost));
}

#[test]
fn a_device_with_no_copy_makes_the_message_partly_lost() {
    assert_eq!(
        fold(2, &[TAKEN], Trust::NotVerified),
        Delivery::Partly(Rest::Lost)
    );
    // With every copy there is lost too, nobody confirmed it; the reason of one
    // copy is not the reason of the device that has none.
    assert_eq!(
        fold(2, &[LOST], Trust::NotVerified),
        Delivery::Unconfirmed(None)
    );
    // No node had the one copy, and nothing was made for the other device.
    assert_eq!(
        fold(2, &[REMOVED_KEPT], Trust::NotVerified),
        Delivery::NotDelivered
    );
}

#[test]
fn a_lost_copy_a_node_can_have_had_is_unconfirmed_and_a_reason_shows_only_when_all_share_it() {
    use DeliveryState::{Dropped, Failed};
    for (state, why) in [
        (Failed(FailedReason::Expired), Some(EndedWhy::Expired)),
        (Failed(FailedReason::Unacknowledged), None),
        (Failed(FailedReason::Unreachable), None),
        (
            Dropped(DroppedReason::AccountSealed),
            Some(EndedWhy::AccountSealed),
        ),
        (
            Dropped(DroppedReason::ContactGone),
            Some(EndedWhy::ContactGone),
        ),
        (
            Dropped(DroppedReason::HistoryGone),
            Some(EndedWhy::HistoryGone),
        ),
        (Dropped(DroppedReason::Revoked), None),
        (Dropped(DroppedReason::DeviceNotActive), None),
    ] {
        let copy = CopyOfRow::State(state);
        assert_eq!(of(&[copy]), Delivery::Unconfirmed(why), "{state:?}");
        assert_eq!(of(&[copy, copy]), Delivery::Unconfirmed(why), "{state:?}");
    }
    let other = CopyOfRow::State(Dropped(DroppedReason::ContactGone));
    assert_eq!(of(&[LOST, other]), Delivery::Unconfirmed(None));
    // One with no words of its own beside one that has them, in both orders.
    assert_eq!(of(&[LOST, UNACKNOWLEDGED]), Delivery::Unconfirmed(None));
    assert_eq!(of(&[UNACKNOWLEDGED, LOST]), Delivery::Unconfirmed(None));
}

#[test]
fn every_way_to_not_delivered_is_one_where_no_copy_left() {
    for never in [REMOVED_KEPT, ENDED_KEPT] {
        // Alone, for every device, and beside a device nothing was made for.
        for (devices, copies) in [(1, vec![never]), (2, vec![never, never]), (2, vec![never])] {
            let state = fold(devices, &copies, Trust::NotVerified);
            assert_eq!(state, Delivery::NotDelivered, "{devices} {copies:?}");
        }
        // One copy that any node can have had, or that nobody knows of, ends it.
        for other in [
            WAITS,
            TAKEN,
            UNANSWERED,
            LOST,
            GONE,
            UNACKNOWLEDGED,
            REVOKED,
            NOT_ACTIVE,
            REMOVED_QUEUED,
            ENDED_QUEUED,
        ] {
            for copies in [[never, other], [other, never]] {
                assert_ne!(of(&copies), Delivery::NotDelivered, "{copies:?}");
            }
            assert_ne!(of(&[other]), Delivery::NotDelivered, "{other:?}");
        }
    }
    let both = [REMOVED_KEPT, ENDED_KEPT];
    assert_eq!(of(&both), Delivery::NotDelivered);
}

#[test]
fn only_a_message_no_node_can_have_had_is_called_not_delivered() {
    const NO_CONFIRMATION: [&str; 2] = [
        "No confirmation so far. This person may have it.",
        "Sin confirmación por ahora. Puede que esta persona lo tenga.",
    ];
    const NOT_DELIVERED: [&str; 2] = [
        "This message couldn’t be sent.",
        "No se pudo enviar este mensaje.",
    ];
    for (copies, said, loudness) in [
        // Nobody confirmed it.
        (&[UNACKNOWLEDGED][..], NO_CONFIRMATION, Loudness::Warn),
        // It ended before anything was sent.
        (&[REMOVED_KEPT], NOT_DELIVERED, Loudness::Danger),
        (&[ENDED_KEPT], NOT_DELIVERED, Loudness::Danger),
        (
            &[REMOVED_KEPT, REMOVED_KEPT],
            NOT_DELIVERED,
            Loudness::Danger,
        ),
        // The two together, in both orders: one copy can have arrived.
        (
            &[UNACKNOWLEDGED, REMOVED_KEPT],
            NO_CONFIRMATION,
            Loudness::Warn,
        ),
        (
            &[REMOVED_KEPT, UNACKNOWLEDGED],
            NO_CONFIRMATION,
            Loudness::Warn,
        ),
        // Neither is a copy for a device that left the contact forgotten.
        (&[REVOKED, REMOVED_KEPT], NO_CONFIRMATION, Loudness::Warn),
        (&[NOT_ACTIVE, REMOVED_KEPT], NO_CONFIRMATION, Loudness::Warn),
        // The same words for a contact who never answered, and quiet.
        (&[UNANSWERED], NO_CONFIRMATION, Loudness::Quiet),
    ] {
        let words = delivery_words(of(copies), true, false);
        assert_eq!(words.loudness, loudness, "{copies:?}");
        for (texts, said) in [english(), spanish()].iter().zip(said) {
            assert_eq!(texts.plain(words.line).to_string(), said, "{copies:?}");
        }
    }
}

#[test]
fn an_unanswered_copy_beside_a_sent_one_is_partly_without_answer() {
    assert_eq!(of(&[UNANSWERED, TAKEN]), Delivery::Partly(Rest::NoAnswer));
    assert_eq!(of(&[UNANSWERED, GONE]), Delivery::Partly(Rest::NoAnswer));
}

#[test]
fn a_device_that_never_answered_is_not_shown_as_sent() {
    assert_eq!(of(&[UNANSWERED]), Delivery::NoAnswer);
    assert_eq!(of(&[UNANSWERED, UNANSWERED]), Delivery::NoAnswer);
}

#[test]
fn a_forgotten_copy_is_never_shown_as_sent() {
    assert_eq!(of(&[GONE]), Delivery::NotKnown);
    assert_eq!(of(&[TAKEN, GONE]), Delivery::NotKnown);
}

#[test]
fn sent_needs_a_taken_copy_for_every_device() {
    let confirmed = CopyOfRow::State(DeliveryState::Acknowledged);
    assert_eq!(of(&[TAKEN]), Delivery::Sent);
    assert_eq!(of(&[TAKEN, confirmed]), Delivery::Sent);
    for other in [WAITS, UNANSWERED, LOST, GONE] {
        assert_ne!(of(&[TAKEN, other]), Delivery::Sent, "{other:?}");
    }
    assert_ne!(
        fold(3, &[TAKEN, confirmed], Trust::NotVerified),
        Delivery::Sent
    );
}

#[test]
fn every_combination_of_copy_classes_has_exactly_one_state() {
    const PARTLY_WAITING: Delivery = Delivery::Partly(Rest::Waiting);
    const PARTLY_LOST: Delivery = Delivery::Partly(Rest::Lost);
    const PARTLY_NO_ANSWER: Delivery = Delivery::Partly(Rest::NoAnswer);
    const UNCONFIRMED: Delivery = Delivery::Unconfirmed(Some(EndedWhy::Expired));
    let table: [(&str, Delivery); 32] = [
        ("", Delivery::NotKnown),
        ("W", Delivery::Waiting),
        ("T", Delivery::Sent),
        ("WT", PARTLY_WAITING),
        ("U", Delivery::NoAnswer),
        ("WU", PARTLY_WAITING),
        ("TU", PARTLY_NO_ANSWER),
        ("WTU", PARTLY_WAITING),
        ("F", UNCONFIRMED),
        ("WF", Delivery::Waiting),
        ("TF", PARTLY_LOST),
        ("WTF", PARTLY_WAITING),
        ("UF", PARTLY_LOST),
        ("WUF", PARTLY_WAITING),
        ("TUF", PARTLY_LOST),
        ("WTUF", PARTLY_WAITING),
        ("G", Delivery::NotKnown),
        ("WG", Delivery::Waiting),
        ("TG", Delivery::NotKnown),
        ("WTG", PARTLY_WAITING),
        ("UG", PARTLY_NO_ANSWER),
        ("WUG", PARTLY_WAITING),
        ("TUG", PARTLY_NO_ANSWER),
        ("WTUG", PARTLY_WAITING),
        ("FG", PARTLY_LOST),
        ("WFG", Delivery::Waiting),
        ("TFG", PARTLY_LOST),
        ("WTFG", PARTLY_WAITING),
        ("UFG", PARTLY_LOST),
        ("WUFG", PARTLY_WAITING),
        ("TUFG", PARTLY_LOST),
        ("WTUFG", PARTLY_WAITING),
    ];
    let classes = [
        ('W', WAITS),
        ('T', TAKEN),
        ('U', UNANSWERED),
        ('F', LOST),
        ('G', GONE),
    ];
    for (set, (name, state)) in table.into_iter().enumerate() {
        // The table names each of the 32 sets, once and in counting order.
        let in_set: Vec<(char, CopyOfRow)> = classes
            .into_iter()
            .enumerate()
            .filter(|(bit, _)| set >> bit & 1 == 1)
            .map(|(_, class)| class)
            .collect();
        assert_eq!(
            in_set.iter().map(|(name, _)| name).collect::<String>(),
            name
        );
        let mut copies: Vec<CopyOfRow> = in_set.into_iter().map(|(_, copy)| copy).collect();
        assert_eq!(of(&copies), state, "{name}");
        // The order of the copies says nothing.
        copies.reverse();
        assert_eq!(of(&copies), state, "{name} reversed");
        // With a copy that changed keys hold back: paused alone, or in part when
        // another copy went out or still goes.
        let held = if name.contains(['W', 'T', 'U']) {
            Delivery::Partly(Rest::Paused)
        } else {
            Delivery::Paused
        };
        copies.push(KEPT);
        let trust = Trust::KeysChangedNotVerified;
        assert_eq!(with_keys(&copies, trust), held, "{name} and a held one");
        copies.reverse();
        assert_eq!(with_keys(&copies, trust), held, "{name} and a held one");
    }
}

#[test]
fn a_removed_device_is_left_out_beside_another_copy() {
    for removed in [REVOKED, NOT_ACTIVE] {
        for (other, state) in [
            (TAKEN, Delivery::Sent),
            (WAITS, Delivery::Waiting),
            (UNANSWERED, Delivery::NoAnswer),
            (LOST, Delivery::Unconfirmed(Some(EndedWhy::Expired))),
            (GONE, Delivery::NotKnown),
        ] {
            assert_eq!(of(&[removed, other]), state, "{removed:?} {other:?}");
        }
        // It was made: only a device with no copy at all is missing.
        assert_eq!(
            fold(3, &[removed, TAKEN], Trust::NotVerified),
            Delivery::Partly(Rest::Lost)
        );
    }
}

#[test]
fn two_removed_devices_do_not_leave_each_other_out() {
    for copies in [[REVOKED, REVOKED], [REVOKED, NOT_ACTIVE]] {
        assert_eq!(of(&copies), Delivery::Unconfirmed(None), "{copies:?}");
    }
}

#[test]
fn a_message_one_device_confirmed_is_sent_after_the_contact_removed_another() {
    // Nobody asks whether this device still belongs to its account.
    let confirmed = CopyOfRow::State(DeliveryState::Acknowledged);
    assert_eq!(of(&[confirmed, REVOKED]), Delivery::Sent);
    // The control: a copy that ended with the removal of this device counts.
    assert_eq!(of(&[confirmed, REMOVED_KEPT]), Delivery::Partly(Rest::Lost));
}

#[test]
fn after_the_use_of_a_network_ended_a_message_says_what_is_known_of_each_copy() {
    for (copies, state) in [
        (&[ENDED_KEPT][..], Delivery::NotDelivered),
        (&[ENDED_QUEUED], Delivery::NotKnown),
        (&[TAKEN, ENDED_KEPT], Delivery::Partly(Rest::Lost)),
        (&[TAKEN, ENDED_QUEUED], Delivery::NotKnown),
    ] {
        assert_eq!(of(copies), state, "{copies:?}");
    }
}

#[test]
fn after_this_device_was_removed_a_message_says_what_is_known_of_each_copy() {
    for (copies, state) in [
        (&[REMOVED_KEPT][..], Delivery::NotDelivered),
        (&[REMOVED_QUEUED], Delivery::NotKnown),
        (&[TAKEN, REMOVED_KEPT], Delivery::Partly(Rest::Lost)),
        (&[TAKEN, REMOVED_QUEUED], Delivery::NotKnown),
        (
            &[REMOVED_KEPT, REMOVED_QUEUED],
            Delivery::Partly(Rest::Lost),
        ),
    ] {
        assert_eq!(of(copies), state, "{copies:?}");
    }
}

#[test]
fn changed_keys_pause_the_copies_that_the_library_holds_back() {
    for (copy, trust, state) in [
        (KEPT, Trust::KeysChangedVerified, Delivery::Paused),
        (WAITS, Trust::KeysChangedVerified, Delivery::Paused),
        (KEPT, Trust::KeysChangedNotVerified, Delivery::Paused),
        // A sealed copy goes out: the chat has a warning only.
        (WAITS, Trust::KeysChangedNotVerified, Delivery::Waiting),
        // The controls: the keys are the ones held.
        (KEPT, Trust::Verified, Delivery::Waiting),
        (KEPT, Trust::NotVerified, Delivery::Waiting),
        (WAITS, Trust::Verified, Delivery::Waiting),
        (WAITS, Trust::NotVerified, Delivery::Waiting),
    ] {
        assert_eq!(with_keys(&[copy], trust), state, "{copy:?} {trust:?}");
        // It is read again, so the comparison ends the pause.
        let seen = seen(1, &[copy], trust);
        assert!(matches!(seen, Seen::State { open: true, .. }), "{seen:?}");
    }
    // A copy that goes out beside one that is held: the person has to look.
    assert_eq!(
        with_keys(&[KEPT, WAITS], Trust::KeysChangedNotVerified),
        Delivery::Partly(Rest::Paused)
    );
    // Nothing is held of a message that waits for nothing.
    for copy in [TAKEN, UNANSWERED, LOST, GONE, REVOKED, REMOVED_QUEUED] {
        assert_eq!(
            with_keys(&[copy], Trust::KeysChangedVerified),
            of(&[copy]),
            "{copy:?}"
        );
    }
}

#[test]
fn a_message_is_open_while_one_copy_can_change() {
    let open = |copies: &[CopyOfRow]| match seen(copies.len(), copies, Trust::NotVerified) {
        Seen::State { open, .. } => open,
        Seen::Unread => panic!("it was read"),
    };
    let confirmed = CopyOfRow::State(DeliveryState::Acknowledged);
    let ended = [
        confirmed,
        UNANSWERED,
        LOST,
        REVOKED,
        NOT_ACTIVE,
        REMOVED_KEPT,
        REMOVED_QUEUED,
        GONE,
    ];
    assert!(!open(&ended));
    assert!(!open(&[]));
    for copy in [KEPT, WAITS, TAKEN] {
        // Taken and not confirmed is still open: it can end as lost.
        assert!(open(&[confirmed, copy]), "{copy:?}");
    }
}

/// A read that gave `state`, which can still change when `open`.
const fn read(state: Delivery, open: bool) -> Seen {
    Seen::State { state, open }
}

/// A follower with its count, as the runtime holds them.
#[derive(Default)]
struct Runtime {
    follow: Follow,
    count: u64,
}

impl Runtime {
    /// Takes `seen` of the message at `place` to `with`.
    fn take(&mut self, with: AccountKey, place: u64, seen: Seen) -> (Told, bool) {
        self.follow.take(&mut self.count, with, row(place), seen)
    }

    /// The messages followed.
    fn rows(&self) -> Vec<RowKey> {
        self.follow.all().into_iter().map(|(_, row)| row).collect()
    }
}

#[test]
fn a_settled_row_is_no_longer_followed() {
    let mut runtime = Runtime::default();
    for (place, open) in [(0, true), (1, true), (2, false)] {
        runtime.take(key(1), place, read(Delivery::Sent, open));
    }
    assert_eq!(runtime.rows(), [row(0), row(1)]);
    runtime.take(key(1), 0, read(Delivery::Sent, false));
    assert_eq!(runtime.rows(), [row(1)]);
    // One the library does not know any more is not read again either.
    runtime.take(key(1), 1, seen(0, &[], Trust::NotVerified));
    assert_eq!(runtime.rows(), []);
}

#[test]
fn a_contact_is_followed_while_one_message_to_it_can_still_change() {
    let mut runtime = Runtime::default();
    assert!(!runtime.follow.follows(key(1)));
    for place in [0, 1] {
        runtime.take(key(1), place, read(Delivery::Waiting, true));
    }
    runtime.take(key(1), 0, read(Delivery::Sent, false));
    assert!(runtime.follow.follows(key(1)));
    assert!(!runtime.follow.follows(key(2)));
    runtime.take(key(1), 1, read(Delivery::Sent, false));
    assert!(!runtime.follow.follows(key(1)));
}

#[test]
fn a_state_gets_a_new_number_only_when_it_changed() {
    let mut runtime = Runtime::default();
    let (first, news) = runtime.take(key(1), 0, read(Delivery::Waiting, true));
    assert!(news);
    let again = runtime.take(key(1), 0, read(Delivery::Waiting, true));
    assert_eq!(again, (first, false));
    assert_eq!(runtime.follow.held(row(0)), Some(first));
    let (second, news) = runtime.take(key(1), 0, read(Delivery::Sent, true));
    assert!(news);
    assert!(second.number > first.number, "{second:?} after {first:?}");
    // The last change of a message is told too: it ends the reads.
    let (third, news) = runtime.take(key(1), 0, read(Delivery::Sent, false));
    assert!(news && !third.open);
    assert!(third.number > second.number, "{third:?} after {second:?}");
}

#[test]
fn a_message_that_cannot_be_read_keeps_its_state_and_is_read_again() {
    let mut runtime = Runtime::default();
    let (held, _) = runtime.take(key(1), 0, read(Delivery::Sent, true));
    assert_eq!(runtime.take(key(1), 0, Seen::Unread), (held, false));
    // With no state held nothing is claimed, and no state is replaced.
    let unread = runtime.take(key(1), 1, Seen::Unread);
    assert_eq!(unread, (Told::NOT_READ, false));
    assert_eq!(runtime.rows(), [row(0), row(1)]);
    // The next read counts, also when it finds that nothing is known.
    let (told, news) = runtime.take(key(1), 1, read(Delivery::NotKnown, true));
    assert!(news && told.number > held.number, "{told:?}");
}

#[test]
fn the_rows_are_asked_for_in_calls_the_library_takes_and_a_failed_call_spoils_no_other() {
    let count = MAX_HISTORY_PAGE_SIZE * 2 + 1;
    let rows: Vec<RowKey> = (0..).take(count).map(row).collect();
    let calls = RefCell::new(Vec::new());
    let told = block_on(answers(&rows, |ids| {
        calls.borrow_mut().push(ids.len());
        let failed = calls.borrow().len() == 2;
        async move {
            if failed {
                return Err(HandleError::Busy);
            }
            Ok(ids.iter().map(|_| Ok(RowDelivery::Unknown)).collect())
        }
    }));
    assert_eq!(
        *calls.borrow(),
        [MAX_HISTORY_PAGE_SIZE, MAX_HISTORY_PAGE_SIZE, 1]
    );
    assert_eq!(told.len(), count);
    for (place, (asked, (row, answer))) in rows.iter().zip(told).enumerate() {
        assert_eq!(*asked, row);
        let failed = (MAX_HISTORY_PAGE_SIZE..MAX_HISTORY_PAGE_SIZE * 2).contains(&place);
        assert_eq!(answer.is_none(), failed, "row {place}");
    }
}
