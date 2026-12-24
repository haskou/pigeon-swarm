// SPDX-License-Identifier: AGPL-3.0-only
//! A receiver that stays open for weeks keeps its prekeys as a profile that is opened every day
//! does (ADR 0014 section 2.6.1): one prekey step a day, the stamp of a pair whose new bundle was
//! sent, and no stamp for one whose new bundle reached no node. Every pair here is rotated by the
//! step itself, at Bob's [`IntroDirectory`].

use std::collections::VecDeque;

use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_proto::{
    directory::{DirectoryResponse, ErrorCode as DirectoryErrorCode, PrekeyBatch},
    mailbox_v1::ErrorCode,
};

use super::{
    BlobSource, Bob, BobReceiver, DAY, Duration, GRACE, IntroDirectory, Key, MILLISECOND, SECOND,
    TEXT, current_pair, late_note, nothing_from, public, retired_pair, short_of, text_from,
    text_of,
};
use crate::{
    error::{SdkError, TransportError},
    identifiers::NetworkId as SdkNetworkId,
    messenger::Messenger,
    node_roles::NodeRoles,
    test_profile_net::address,
};
use std::sync::Arc;

use super::intro_directory::{Answer, Asked, Net};

/// When Bob's first pair is due for its rotation: it was made at `STAMP`.
pub(super) const ROTATED: Duration = GRACE;
/// The window in which the application reads.
const WINDOW: Duration = Duration::from_secs(2);

/// A read of `receiver` that its window cuts while a node does not answer.
async fn cut(receiver: &mut BobReceiver<'_>) {
    let ended = receiver.receive(WINDOW, SECOND).await.err();
    assert!(
        matches!(ended, Some(SdkError::NothingReceived)),
        "{ended:?}"
    );
}

/// The size of every batch in `asked`, in order.
fn batch_sizes(asked: &[Asked]) -> Vec<usize> {
    let sizes = asked.iter().filter_map(|asked| match asked {
        Asked::Batch(batch) => Some(batch.one_time_prekeys.len()),
        Asked::Bundle(_) | Asked::Record => None,
    });
    sizes.collect()
}

/// Bob whose pair rotated at [`ROTATED`] in an open whose directory did `answer` with the bundle.
async fn rotated(answer: Answer) -> (Bob, IntroDirectory) {
    let bob = Bob::new().await;
    let directory = IntroDirectory::default();
    directory.answer_bundles(answer);
    let first = current_pair(&bob.peer.profile);
    bob.at(ROTATED);
    nothing_from(&mut bob.receiver_at(&directory)).await;
    assert_eq!(retired_pair(&bob.peer.profile), Some(first), "it rotated");
    bob.pair.set(Some(first));
    (bob, directory)
}

// One receiver for weeks

#[tokio::test]
async fn a_receiver_that_runs_for_62_days_rotates_twice_wipes_and_refills_within_a_day() {
    let mut bob = Bob::new().await;
    let message = bob.first_message_of("alice", BlobSource::Mailbox).await;
    let directory = IntroDirectory::default();
    let mut current = VecDeque::from([current_pair(&bob.peer.profile)]);
    let mut receiver = bob.receiver_at(&directory);

    for day in 0..=62 {
        bob.at(DAY * day);
        nothing_from(&mut receiver).await;

        let asked = directory.take_asked();
        let versions: Vec<u64> = asked
            .iter()
            .filter_map(|asked| match asked {
                Asked::Bundle(bundle) => Some(bundle.version),
                Asked::Batch(_) | Asked::Record => None,
            })
            .collect();
        // The kept bundle goes out in every step while a retired pair is held.
        let expected: &[u64] = match day {
            0..30 => &[],
            30..60 => &[2],
            _ => &[3],
        };
        assert_eq!(versions, expected, "day {day}: the bundles");
        // The pool is filled at the start, and the room of the spent key a day later.
        let room = match day {
            0 => 97,
            11 => 1,
            _ => 0,
        };
        assert_eq!(batch_sizes(&asked), [room], "day {day}: one batch");
        if day == 30 || day == 60 {
            current.push_back(current_pair(&bob.peer.profile));
        }
        let retired = (day >= 60)
            .then(|| current[1])
            .or_else(|| (day >= 30).then(|| current[0]));
        assert_eq!(retired_pair(&bob.peer.profile), retired, "day {day}");
        if day == 10 {
            bob.node.put(BlobSource::Mailbox, message.clone());
            text_from(&mut receiver).await;
        }
    }
    assert_ne!(current[1], current[2], "the second rotation made a pair");
}

// A step that the window cuts

#[tokio::test(start_paused = true)]
async fn a_step_that_the_window_cuts_runs_again_a_day_later_and_not_in_the_next_round() {
    let mut bob = Bob::new().await;
    let message = bob.first_message_of("alice", BlobSource::Mailbox).await;
    let directory = IntroDirectory::default();
    directory.answer_batches(Answer::Never);
    let mut receiver = bob.receiver_at(&directory);

    cut(&mut receiver).await;
    assert_eq!(directory.batches(), 1, "the step began");

    bob.node.put(BlobSource::Mailbox, message);
    let read = receiver.receive(WINDOW, SECOND).await.unwrap();
    assert_eq!(text_of(Some(read)), TEXT, "the text is handed out");
    receiver.confirm_delivered().await.unwrap();
    for after in [Duration::ZERO, short_of(DAY, SECOND)] {
        bob.at(after);
        cut(&mut receiver).await;
        assert_eq!(directory.batches(), 1, "{after:?}: not in the same day");
    }

    bob.at(DAY);
    cut(&mut receiver).await;
    assert_eq!(directory.batches(), 2, "a day later");
}

// A pair whose new bundle reached no node

fn no_route() -> TransportError {
    TransportError::connect(std::io::Error::other("no route to the node"))
}

#[tokio::test]
async fn a_pair_whose_new_bundle_reached_no_node_is_held_until_a_step_has_a_connection() {
    let mut bob = Bob::new().await;
    let message = bob.first_message_of("alice", BlobSource::Mailbox).await;
    let directory = IntroDirectory::default();
    directory.answer_bundles(Answer::Fails(no_route()));
    let first = current_pair(&bob.peer.profile);
    bob.pair.set(Some(first));
    bob.at(ROTATED);
    nothing_from(&mut bob.receiver_at(&directory)).await;
    let second = current_pair(&bob.peer.profile);
    let kept = directory.take_asked().remove(0);
    assert!(matches!(&kept, Asked::Bundle(bundle) if bundle.version == 2));

    for days in [30, 60, 200] {
        bob.at(ROTATED + DAY * days);
        // Once with no directory connection and once with one that cannot be opened again.
        nothing_from(&mut bob.receiver_with_no_directory()).await;
        nothing_from(&mut bob.receiver_at(&directory)).await;
        assert!(bob.holds(Key::Pair), "{days} days after the rotation");
        assert!(!bob.pair_has_stamp(), "{days} days: nothing was sent");
        let current = current_pair(&bob.peer.profile);
        assert_eq!(current, second, "{days} days: no second rotation");
        assert_eq!(late_note(&bob.peer.profile), None, "{days} days");
        bob = bob.reopened();
    }
    {
        let mut receiver = bob.receiver_with_no_directory();
        bob.node.put(BlobSource::Mailbox, message);
        text_from(&mut receiver).await;
    }

    let sent_at = ROTATED + DAY * 201;
    bob.at(sent_at);
    directory.answer_bundles(Answer::Takes);
    directory.take_asked();
    nothing_from(&mut bob.receiver_at(&directory)).await;
    assert_eq!(directory.asked()[0], kept, "the bytes of the rotation");
    bob.assert_pair_stamped_at(sent_at, "the confirmation");
    let bob = bob.reopened();
    bob.at(sent_at + GRACE);
    nothing_from(&mut bob.receiver_at(&directory)).await;
    assert!(!bob.holds(Key::Pair), "30 days after the confirmation");
}

// The silent bound

/// Every error a request can end with, and whether the request may have left the device.
fn every_transport_error() -> Vec<(TransportError, bool)> {
    let cause = || std::io::Error::other("a failure of the test");
    vec![
        (TransportError::InvalidAddress, false),
        (TransportError::build(cause()), false),
        (TransportError::connect(cause()), false),
        (TransportError::Proof(MailboxProofError::NodePeerId), false),
        (TransportError::request(cause()), true),
        (TransportError::TimedOut, true),
        (TransportError::Rejected(ErrorCode::Denied), true),
        (TransportError::TimestampRefused { node_time_ms: 1 }, true),
        (TransportError::UnexpectedResponse, true),
        (
            TransportError::DirectoryRefused {
                code: DirectoryErrorCode::QuotaExceeded,
                current: None,
            },
            true,
        ),
    ]
}

#[tokio::test]
async fn at_the_silent_bound_only_a_request_that_may_have_left_stamps_the_pair() {
    for (error, may_have_left) in every_transport_error() {
        let (bob, directory) = rotated(Answer::Fails(TransportError::TimedOut)).await;
        let bound = ROTATED + GRACE;
        let bob = bob.reopened();
        bob.at(bound);
        directory.answer_bundles(Answer::Fails(error.clone()));

        nothing_from(&mut bob.receiver_at(&directory)).await;

        assert!(bob.holds(Key::Pair), "{error:?}: never wiped at once");
        assert_eq!(bob.pair_has_stamp(), may_have_left, "{error:?}");
        if may_have_left {
            bob.assert_pair_stamped_at(bound, &format!("{error:?}"));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_node_that_takes_the_bundle_and_never_answers_does_not_escape_the_silent_bound() {
    let bob = Bob::new().await;
    let directory = IntroDirectory::default();
    directory.answer_bundles(Answer::Never);
    bob.pair.set(Some(current_pair(&bob.peer.profile)));
    let bound = ROTATED + GRACE;
    {
        let mut receiver = bob.receiver_at(&directory);
        bob.at(ROTATED);
        cut(&mut receiver).await;
        assert_eq!(directory.bundle_versions(), [2]);

        // The round after the cut settles it a second before the bound, and its step is cut too.
        bob.at(short_of(bound, SECOND));
        cut(&mut receiver).await;
        assert_eq!(directory.bundle_versions(), [2, 2]);
        assert!(!bob.pair_has_stamp(), "a second before the bound");

        bob.at(bound);
        cut(&mut receiver).await;
        assert_eq!(directory.bundle_versions(), [2, 2], "no step in this round");
        bob.assert_pair_stamped_at(bound, "the round after the cut");
    }

    let bob = bob.reopened();
    bob.at(short_of(bound + GRACE, MILLISECOND));
    cut(&mut bob.receiver_at(&directory)).await;
    assert!(bob.holds(Key::Pair), "a millisecond short of its 30 days");
    let bob = bob.reopened();
    bob.at(bound + GRACE);
    cut(&mut bob.receiver_at(&directory)).await;
    assert!(!bob.holds(Key::Pair), "30 days after the stamp");
}

// What the node learns

/// Bob's messenger over `directory`, whose nodes are two: the own mailbox at the address 1, the
/// intro queue and the directory at the address 2.
pub(super) fn messenger<'bob>(bob: &'bob Bob, directory: &IntroDirectory) -> Messenger<'bob, Net> {
    let net = Net {
        node: bob.node.clone(),
        directory: directory.clone(),
    };
    Messenger::new(net, &bob.peer.profile, Arc::new(bob.clock.clone())).unwrap()
}

/// The inbox of `messenger` in the public network.
pub(super) async fn inbox<'bob>(messenger: &Messenger<'bob, Net>) -> BobReceiver<'bob> {
    let roles = NodeRoles::choose(&[address(1), address(2)]).unwrap();
    let network = SdkNetworkId::from_proto(public());
    messenger.publish_inbox(&network, &roles).await.unwrap()
}

/// What the nodes were asked in one round: the directory, and the reads and confirms of the two
/// queues.
#[derive(Debug, PartialEq, Eq)]
struct Round {
    directory: Vec<Asked>,
    reads: Vec<BlobSource>,
    confirms: usize,
}

async fn round(bob: &Bob, directory: &IntroDirectory, receiver: &mut BobReceiver<'_>) -> Round {
    directory.take_asked();
    let (reads, confirms) = (bob.node.reads().len(), bob.node.confirms().len());
    nothing_from(receiver).await;
    let reads = &bob.node.reads()[reads..];
    Round {
        directory: directory.take_asked(),
        reads: reads.iter().map(|(source, _)| *source).collect(),
        confirms: bob.node.confirms().len() - confirms,
    }
}

/// `round` with the sequence of its batch and the signatures over it left out, which count on.
fn without_sequence(mut round: Round) -> Round {
    for asked in &mut round.directory {
        if let Asked::Batch(batch) = asked {
            batch.sequence = 0;
            batch.signature = [0; 64];
        }
    }
    round
}

#[tokio::test]
async fn a_daily_step_asks_the_same_nodes_the_same_requests_as_the_step_of_an_open() {
    // On day 10 there is only the refill, on day 40 the kept bundle too.
    for day in [10, 40] {
        let bob = Bob::new().await;
        let directory = IntroDirectory::default();
        let (daily, quiet) = {
            let messenger = messenger(&bob, &directory);
            let mut receiver = inbox(&messenger).await;
            for before in 0..day {
                bob.at(DAY * before);
                nothing_from(&mut receiver).await;
            }
            bob.at(DAY * day);
            let dials = directory.dials();
            let daily = round(&bob, &directory, &mut receiver).await;
            let quiet = round(&bob, &directory, &mut receiver).await;
            assert_eq!(directory.dials(), dials, "day {day}: no new connection");
            (daily, quiet)
        };
        assert_eq!(quiet.directory, [], "day {day}: one step a day");
        assert_eq!(daily.reads, quiet.reads, "day {day}: no more reads");
        assert_eq!(daily.confirms, 0, "day {day}");

        let bob = bob.reopened();
        let opened = {
            let messenger = messenger(&bob, &directory);
            let mut receiver = inbox(&messenger).await;
            round(&bob, &directory, &mut receiver).await
        };

        assert_eq!(opened.directory.len(), if day == 40 { 2 } else { 1 });
        assert_eq!(without_sequence(daily), without_sequence(opened));
        for (class, dialled) in directory.dials() {
            let node = address(if class == "own" { 1 } else { 2 });
            assert_eq!(dialled, node, "day {day}: {class}");
        }
    }
}

/// The answers of a node that lies, one a day in turn.
const LIES: [fn(&PrekeyBatch) -> DirectoryResponse; 6] = [
    |_| DirectoryResponse::error(DirectoryErrorCode::QuotaExceeded),
    |_| DirectoryResponse::stale(7),
    |batch| DirectoryResponse::PublishPrekeys {
        stored: 0,
        rejected: u32::try_from(batch.one_time_prekeys.len()).unwrap(),
    },
    |batch| DirectoryResponse::PublishPrekeys {
        stored: u32::try_from(batch.one_time_prekeys.len()).unwrap(),
        rejected: 0,
    },
    |_| DirectoryResponse::PublishPrekeys {
        stored: 1_000,
        rejected: 1_000,
    },
    |_| DirectoryResponse::PublishBundle { version: 1 },
];

#[tokio::test]
async fn a_node_that_lies_every_day_draws_no_more_than_100_ids_in_any_30_days() {
    let bob = Bob::new().await;
    let directory = IntroDirectory::default();
    let used = || bob.peer.profile.used_prekey_ids().unwrap().len();
    let mut receiver = bob.receiver_at(&directory);
    let mut drawn = Vec::new();

    for (day, lie) in (0..90_u32).zip(LIES.iter().cycle()) {
        bob.at(DAY * day);
        directory.answer_batches(Answer::Says(*lie));
        let before = used();
        nothing_from(&mut receiver).await;
        drawn.push(used() - before);
    }

    assert!(directory.batches() >= 90, "a step in every day");
    for (first, days) in drawn.windows(30).enumerate() {
        let sum: usize = days.iter().sum();
        assert!(sum <= 100, "{sum} ids in the 30 days from day {first}");
    }
    let sum: usize = drawn.iter().sum();
    assert!(sum > 97, "ids are drawn again after the first wipe: {sum}");
}
