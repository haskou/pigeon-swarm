// SPDX-License-Identifier: AGPL-3.0-only
//! The late rule (ADR 0014 section 2.6.1): from 60 days after its stamp a retired key goes at the
//! first attempt that comes a day or more after the one that found it late, whatever the node
//! does. An attempt is a start of the messenger, an opening of an inbox or a receive round. Each
//! row is one way a node, a sender or a removal could hold the wipe back.

use pigeon_proto::mailbox_v1::ErrorCode;

use super::{
    BlobSource, Bob, BobReceiver, DAY, Duration, GRACE, Key, LATE, MILLISECOND, SECOND,
    SECOND_NETWORK, STAMP, ScriptedOpens, add_own_mailbox, current_pair, late_note, nothing_from,
    plant_seen_row, public, seen_rows, short_of, text_from,
};
use crate::{
    error::{SdkError, TransportError},
    identifiers::NetworkId as SdkNetworkId,
    messenger::Messenger,
    node_roles::NodeRoles,
    profile::prekeys::planted::{plant_damaged_retired_list, plant_late_note},
    test_profile_net::address,
    test_support::mesh::{Mesh, MeshEvent},
};
use std::sync::Arc;

/// The stamp plus 60 days, in Unix milliseconds.
const LATE_AT_MS: u64 = (STAMP + 60 * 24 * 3600) * 1000;
const DAY_MS: u64 = 24 * 3600 * 1000;

/// What the node, a sender or the removal does at every attempt, and what the attempt is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    BothReadsFail,
    BothReadsNeverAnswer,
    TextBeforeEveryRound,
    NetworkNeverOpened,
    RegistrationRefused,
    NodeAway,
    RemovedAtTheInbox,
    RemovedAtTheRound,
}

/// One open of the profile, with what its attempts run on.
enum Open<'bob> {
    Rounds(Box<BobReceiver<'bob>>),
    Inboxes(Box<Messenger<'bob, Mesh<MeshEvent>>>),
    Starts,
}

/// Starts the messenger of `bob` over nodes that refuse every registration.
fn started(bob: &Bob) -> Messenger<'_, Mesh<MeshEvent>> {
    let mesh = Mesh::default();
    mesh.answer_registrations(
        (0..8).map(|_| Err(TransportError::Rejected(ErrorCode::QuotaExceeded))),
    );
    Messenger::new(mesh, &bob.peer.profile, Arc::new(bob.clock.clone())).unwrap()
}

impl Row {
    /// Bob with everything retired at [`STAMP`] and the node of this row.
    async fn scene(self) -> Bob {
        let bob = Bob::new().await;
        bob.retire_everything();
        match self {
            Self::BothReadsFail => {
                bob.node.fail_reads(BlobSource::Mailbox, true);
                bob.node.fail_reads(BlobSource::IntroQueue, true);
            }
            Self::BothReadsNeverAnswer => bob.node.hold_reads(),
            Self::NetworkNeverOpened => add_own_mailbox(&bob.peer.profile, SECOND_NETWORK),
            Self::RemovedAtTheInbox | Self::RemovedAtTheRound => bob.peer.remove_this_device(),
            Self::TextBeforeEveryRound | Self::RegistrationRefused | Self::NodeAway => {}
        }
        bob
    }

    fn open(self, bob: &Bob) -> Open<'_> {
        match self {
            Self::BothReadsFail
            | Self::BothReadsNeverAnswer
            | Self::NetworkNeverOpened
            | Self::RemovedAtTheRound => Open::Rounds(Box::new(bob.receiver())),
            Self::TextBeforeEveryRound => Open::Rounds(Box::new(
                bob.receiver_opening(Box::new(ScriptedOpens::default())),
            )),
            Self::RegistrationRefused | Self::RemovedAtTheInbox => {
                Open::Inboxes(Box::new(started(bob)))
            }
            Self::NodeAway => Open::Starts,
        }
    }

    /// One attempt in `open`, and what it answers.
    async fn attempt(self, bob: &Bob, open: &mut Open<'_>) {
        match open {
            Open::Rounds(receiver) => self.round(bob, receiver).await,
            Open::Inboxes(messenger) => {
                let roles = NodeRoles::choose(&[address(3)]).unwrap();
                let network = SdkNetworkId::from_proto(public());
                let refused = messenger.publish_inbox(&network, &roles).await.err();
                let removed = matches!(refused, Some(SdkError::OwnDeviceRemoved));
                assert_eq!(removed, self == Self::RemovedAtTheInbox, "{refused:?}");
                assert!(refused.is_some(), "{self:?}: no inbox opens");
            }
            Open::Starts => drop(started(bob)),
        }
    }

    async fn round(self, bob: &Bob, receiver: &mut BobReceiver<'_>) {
        match self {
            Self::BothReadsNeverAnswer => {
                let cut = receiver.receive(2 * SECOND, SECOND).await;
                assert!(cut.is_err(), "the node never answers");
            }
            Self::TextBeforeEveryRound => {
                let text = pigeon_platform::clock::Clock::now(&bob.clock);
                bob.node
                    .put(BlobSource::Mailbox, format!("{text:?}").into_bytes());
                assert!(receiver.poll().await.unwrap().is_some(), "a text came");
            }
            Self::RemovedAtTheRound => {
                let refused = receiver.poll().await.err();
                assert!(matches!(refused, Some(SdkError::OwnDeviceRemoved)));
            }
            Self::NetworkNeverOpened => nothing_from(receiver).await,
            Self::BothReadsFail => {
                assert!(receiver.poll().await.is_err(), "both reads fail");
            }
            Self::RegistrationRefused | Self::NodeAway | Self::RemovedAtTheInbox => {
                unreachable!("{self:?} opens no inbox")
            }
        }
    }

    /// The four steps of a late key: no note one millisecond early; the note at 60 days; kept one
    /// second short of a day after it; gone at the full day. A new open begins at the note, for an
    /// open looks once in a day, and with `short_opens` at every later step too.
    async fn walk(self, short_opens: bool) {
        let bob = self.scene().await;
        bob.at(short_of(LATE, MILLISECOND));
        self.attempt(&bob, &mut self.open(&bob)).await;
        assert_eq!(late_note(&bob.peer.profile), None, "{self:?}: not late yet");
        bob.assert_kept("not late yet");

        let mut bob = bob.reopened();
        bob.at(LATE);
        if short_opens {
            for (after, step) in [
                (LATE, "noted"),
                (short_of(LATE + DAY, SECOND), "a second short"),
            ] {
                bob.at(after);
                self.attempt(&bob, &mut self.open(&bob)).await;
                self.assert_noted(&bob, step);
                bob = bob.reopened();
            }
            bob.at(LATE + DAY);
            self.attempt(&bob, &mut self.open(&bob)).await;
        } else {
            let mut open = self.open(&bob);
            for (after, step) in [
                (LATE, "noted"),
                (short_of(LATE + DAY, SECOND), "a second short"),
            ] {
                bob.at(after);
                self.attempt(&bob, &mut open).await;
                self.assert_noted(&bob, step);
            }
            bob.at(LATE + DAY);
            self.attempt(&bob, &mut open).await;
        }

        bob.assert_wiped(&format!("{self:?}: a day after the note"));
        assert_eq!(late_note(&bob.peer.profile), None, "{self:?}: the note too");
    }

    fn assert_noted(self, bob: &Bob, step: &str) {
        assert_eq!(
            late_note(&bob.peer.profile),
            Some(note_at(LATE_AT_MS)),
            "{self:?}: {step}"
        );
        bob.assert_kept(step);
    }
}

/// The note of the time `at` in Unix milliseconds: a format byte and the time, 9 bytes.
fn note_at(at: u64) -> Vec<u8> {
    let mut note = vec![1];
    note.extend_from_slice(&at.to_be_bytes());
    note
}

#[tokio::test]
async fn reads_that_fail_hold_the_wipe_back_for_a_day_at_most() {
    Row::BothReadsFail.walk(false).await;
}

#[tokio::test(start_paused = true)]
async fn reads_that_never_answer_hold_the_wipe_back_for_a_day_at_most() {
    Row::BothReadsNeverAnswer.walk(false).await;
}

#[tokio::test]
async fn a_text_before_every_round_holds_the_wipe_back_for_a_day_at_most() {
    Row::TextBeforeEveryRound.walk(false).await;
}

#[tokio::test]
async fn a_text_in_every_short_open_holds_the_wipe_back_for_a_day_at_most() {
    Row::TextBeforeEveryRound.walk(true).await;
}

#[tokio::test]
async fn a_network_that_is_never_opened_holds_the_wipe_back_for_a_day_at_most() {
    Row::NetworkNeverOpened.walk(false).await;
}

#[tokio::test]
async fn a_node_that_refuses_the_registration_holds_the_wipe_back_for_a_day_at_most() {
    Row::RegistrationRefused.walk(false).await;
}

#[tokio::test]
async fn a_node_that_refuses_every_short_open_holds_the_wipe_back_for_a_day_at_most() {
    Row::RegistrationRefused.walk(true).await;
}

#[tokio::test]
async fn a_node_that_is_away_holds_the_wipe_back_for_a_day_at_most() {
    Row::NodeAway.walk(false).await;
}

#[tokio::test]
async fn a_node_that_is_away_in_every_short_open_holds_the_wipe_back_for_a_day_at_most() {
    Row::NodeAway.walk(true).await;
}

#[tokio::test]
async fn a_removed_device_that_opens_an_inbox_drops_its_late_keys() {
    Row::RemovedAtTheInbox.walk(false).await;
}

#[tokio::test]
async fn a_removed_device_that_polls_drops_its_late_keys() {
    Row::RemovedAtTheRound.walk(false).await;
}

#[tokio::test]
async fn an_open_looks_for_late_keys_once_in_a_day() {
    let bob = Row::BothReadsFail.scene().await;
    let mut receiver = bob.receiver();
    let first = short_of(LATE, Duration::from_hours(1));

    for (after, noted) in [
        (first, false),
        (short_of(first + DAY, SECOND), false),
        (first + DAY, true),
    ] {
        bob.at(after);
        assert!(receiver.poll().await.is_err());
        let note = late_note(&bob.peer.profile);
        assert_eq!(note.is_some(), noted, "{after:?} after the stamp");
    }
}

// Nothing is lost at a node that answers

#[tokio::test]
async fn a_device_that_was_away_opens_what_waits_before_its_key_goes() {
    let mut bob = Bob::new().await;
    bob.first_message_waits("alice", BlobSource::Mailbox).await;
    bob.first_message_waits("carol", BlobSource::Mailbox).await;
    bob.retire(Key::Pair);
    let bob = bob.reopened();
    bob.at(DAY * 200);
    let mut receiver = bob.receiver();

    text_from(&mut receiver).await;
    assert!(bob.holds(Key::Pair), "the first attempt only notes");
    text_from(&mut receiver).await;
    nothing_from(&mut receiver).await;

    assert!(!bob.holds(Key::Pair), "read to the end in that open");
    assert_eq!(late_note(&bob.peer.profile), None);
}

#[tokio::test]
async fn a_note_goes_with_the_key_that_a_good_read_wipes_and_a_later_key_gets_its_own_day() {
    let mut bob = Bob::new().await;
    bob.retire(Key::OneTime);
    let pair_stamp = GRACE + DAY;
    bob.at(pair_stamp);
    bob.retire(Key::Pair);
    bob.at(LATE);
    bob.node.fail_reads(BlobSource::Mailbox, true);
    {
        let mut receiver = bob.receiver();
        nothing_from(&mut receiver).await;
        assert_eq!(late_note(&bob.peer.profile), Some(note_at(LATE_AT_MS)));
        bob.node.fail_reads(BlobSource::Mailbox, false);
        nothing_from(&mut receiver).await;
    }
    assert!(!bob.holds(Key::OneTime), "read to the end");
    assert!(bob.holds(Key::Pair), "its 30 days are not over");
    assert_eq!(late_note(&bob.peer.profile), None, "the note went with it");

    bob.node.fail_reads(BlobSource::Mailbox, true);
    bob = bob.reopened();
    for after in [Duration::ZERO, short_of(DAY, SECOND)] {
        bob.at(pair_stamp + LATE + after);
        nothing_from(&mut bob.receiver()).await;
        assert!(bob.holds(Key::Pair), "a full day of tries: {after:?}");
        bob = bob.reopened();
    }
    bob.at(pair_stamp + LATE + DAY);
    nothing_from(&mut bob.receiver()).await;
    assert!(!bob.holds(Key::Pair), "a day after its own note");
}

#[tokio::test]
async fn a_note_counts_only_for_the_keys_that_were_late_at_its_time() {
    let mut bob = Bob::new().await;
    // Alice's message takes the first one-time prekey; the others are retired at once and the
    // pair a day later.
    bob.first_message_waits("alice", BlobSource::Mailbox).await;
    let used = bob.peer.one_time_ids.remove(0);
    bob.retire(Key::OneTime);
    bob.at(DAY);
    bob.retire(Key::Pair);
    bob.at(LATE);
    bob.node.fail_reads(BlobSource::Mailbox, true);
    bob.node.fail_reads(BlobSource::IntroQueue, true);
    let _ = bob.receiver().poll().await;
    assert_eq!(late_note(&bob.peer.profile), Some(note_at(LATE_AT_MS)));

    bob.node.fail_reads(BlobSource::Mailbox, false);
    bob.node.fail_reads(BlobSource::IntroQueue, false);
    let bob = bob.reopened();
    bob.at(LATE + DAY * 40);
    let mut receiver = bob.receiver();
    text_from(&mut receiver).await;

    assert_eq!(
        late_note(&bob.peer.profile),
        Some(note_at(LATE_AT_MS + 40 * DAY_MS)),
        "the pair has its own note"
    );
    assert!(bob.holds(Key::Pair));
    let left = bob.peer.profile.held_one_time_prekey_ids().unwrap();
    assert_eq!(left, [] as [u32; 0], "the message took {used}");
    nothing_from(&mut receiver).await;
    assert!(!bob.holds(Key::Pair), "read to the end");
}

// A note that is not a time in the past

#[tokio::test]
async fn a_note_in_another_form_or_from_the_future_counts_as_old() {
    let future = note_at(LATE_AT_MS + DAY_MS);
    let mut long = note_at(LATE_AT_MS);
    long.push(0);
    let mut other_format = note_at(LATE_AT_MS);
    other_format[0] = 2;
    for note in [future, long, other_format, Vec::new()] {
        let bob = Row::BothReadsFail.scene().await;
        plant_late_note(&bob.peer.profile, &note);
        bob.at(LATE);

        let _ = bob.receiver().poll().await;

        bob.assert_wiped(&format!("{note:?}"));
        assert_eq!(late_note(&bob.peer.profile), None, "{note:?}");
    }
}

#[tokio::test]
async fn a_note_with_no_late_key_is_deleted_and_nothing_is_wiped() {
    let bob = Row::BothReadsFail.scene().await;
    plant_late_note(&bob.peer.profile, &note_at(LATE_AT_MS - 2 * DAY_MS));
    bob.at(short_of(LATE, MILLISECOND));

    let _ = bob.receiver().poll().await;

    assert_eq!(late_note(&bob.peer.profile), None);
    bob.assert_kept("not late");
}

#[tokio::test]
async fn a_clock_that_gives_no_time_changes_nothing() {
    let bob = Row::BothReadsFail.scene().await;
    let note = note_at(LATE_AT_MS);
    plant_late_note(&bob.peer.profile, &note);
    bob.clock.set_back(Duration::from_secs(STAMP + 1));

    let _ = bob.receiver().poll().await;

    assert_eq!(late_note(&bob.peer.profile), Some(note));
    bob.assert_kept("no time");
}

#[tokio::test]
async fn only_the_seen_base_keys_of_the_late_pair_go() {
    let bob = Row::BothReadsFail.scene().await;
    let profile = &bob.peer.profile;
    let current = plant_seen_row(profile, current_pair(profile), 2);
    plant_late_note(profile, &note_at(LATE_AT_MS));
    bob.at(LATE + DAY);

    let _ = bob.receiver().poll().await;

    assert!(!bob.holds(Key::Pair));
    assert_eq!(seen_rows(profile), [current]);
}

#[tokio::test]
async fn a_damaged_retired_list_does_not_stop_the_late_wipe_of_the_pair() {
    let bob = Bob::new().await;
    bob.retire(Key::Pair);
    plant_damaged_retired_list(&bob.peer.profile);
    bob.node.fail_reads(BlobSource::Mailbox, true);
    let mut receiver = bob.receiver();

    bob.at(LATE);
    nothing_from(&mut receiver).await;
    assert!(bob.holds(Key::Pair), "noted");
    bob.at(LATE + DAY);
    nothing_from(&mut receiver).await;

    assert!(!bob.holds(Key::Pair), "a day after the note");
}

#[tokio::test]
async fn a_node_that_answers_nothing_does_not_wipe_before_the_60_days() {
    let bob = Row::BothReadsFail.scene().await;
    let mut receiver = bob.receiver();
    for days in [30, 31, 45, 59] {
        bob.at(DAY * days);
        assert!(receiver.poll().await.is_err());
        bob.assert_kept("no proof and not late");
    }
}
