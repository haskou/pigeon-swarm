// SPDX-License-Identifier: AGPL-3.0-only
//! When a retired prekey of the receiver's profile is wiped (ADR 0014 section 2.6.1): after every
//! own network was read to the end by a round that began at or after the stamp plus 30 days, so a
//! first message that waits opens before its key goes. The late rule, which needs no read, is in
//! `late`, the removed device in `removed`, the keys of a clock that was ahead in `ahead`, and the
//! daily step of a receiver that stays open, with the stamp that starts it all, in `daily`. Bob is
//! a real profile on a clock the test moves, his senders are real accounts, and the nodes are the
//! stand-ins of `doubles` and `intro_directory`.

use std::{cell::Cell, sync::Arc, time::Duration};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::prekeys::StaticPrekeyIds;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::limits::MAX_GET_BLOBS};

use super::{
    doubles::{NamedConnection, Node, OwnConnection, ScriptedOpens, Step, text_of},
    hold::{Contacts, DUE, NEXT_TRY},
    intro_answer::{Peer, peer, peer_in},
    prekeys::CountingRefills,
};
use crate::{
    directory::DirectoryClient,
    identifiers::NetworkId as SdkNetworkId,
    identity::AccountCreation,
    mailbox_vault::MailboxVault as _,
    messenger::{Opens, ProfileOpens, Receiver},
    profile::{
        ReceiveError, Received, Replies,
        environment::ProfileEnvironment,
        prekeys::planted::{
            current_pair, late_note, pair_is_due, plant_retired_keys, plant_retired_pair,
            plant_seen_row, plant_unstamped_pair, retired_pair, seen_rows,
        },
        test_mailboxes::add_own_mailbox,
    },
    scripted::NoDirectoryNode,
    size_class::SizeClass,
    test_network::network,
};

mod ahead;
mod both_sources;
mod daily;
mod intro_directory;
mod late;
mod redial;
mod removed;
mod slow_reads;
mod slow_step;

use intro_directory::IntroDirectory;

/// The Unix second at which Bob's keys are retired.
const STAMP: u64 = 1_800_000_000;
const DAY: Duration = Duration::from_hours(24);
/// How long a retired key is kept: 30 days, as a literal.
const GRACE: Duration = Duration::from_hours(30 * 24);
/// From when a key goes whatever was read: 60 days after the stamp, as a literal.
const LATE: Duration = Duration::from_hours(60 * 24);
const SECOND: Duration = Duration::from_secs(1);
const MILLISECOND: Duration = Duration::from_millis(1);
const TEXT: &[u8] = b"a first message that waits";
const SECOND_NETWORK: &[u8] = b"second";

type BobReceiver<'bob> = Receiver<'bob, OwnConnection, NamedConnection>;

/// Which key of Bob is retired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    /// The signed and Kyber pair.
    Pair,
    /// The one-time prekeys.
    OneTime,
}

fn public() -> NetworkId {
    network(b"public")
}

/// The device whose keys are retired, with a mailbox in the public network and the node that
/// serves its two queues there.
struct Bob {
    peer: Peer,
    clock: ManualClock,
    node: Node,
    /// The pair a test retired. After its wipe the static step may retire the next one.
    pair: Cell<Option<StaticPrekeyIds>>,
}

impl Bob {
    /// Bob at [`STAMP`], with a bundle and three one-time prekeys that his directory serves.
    async fn new() -> Self {
        let clock = ManualClock::at_unix_secs(STAMP);
        let peer = peer_in("bob", 1, &environment(&clock)).await;
        peer.profile
            .keep_created_records(
                &peer.id(),
                &peer.identity_doc,
                &peer.device_list,
                &AccountCreation::for_tests(),
            )
            .unwrap();
        add_own_mailbox(&peer.profile, b"public");
        Self {
            peer,
            clock,
            node: Node::default(),
            pair: Cell::default(),
        }
    }

    /// The application started again: only the file of the profile survives.
    fn reopened(self) -> Self {
        let peer = self.peer.reopened_in(&environment(&self.clock));
        Self { peer, ..self }
    }

    /// Moves the wall clock of the profile to `after` the whole second [`STAMP`].
    fn at(&self, after: Duration) {
        let target = std::time::UNIX_EPOCH + Duration::from_secs(STAMP) + after;
        let now = pigeon_platform::clock::Clock::now(&self.clock);
        match target.duration_since(now) {
            Ok(forward) => self.clock.advance(forward),
            Err(_) => self.clock.set_back(now.duration_since(target).unwrap()),
        }
    }

    /// Bob accepts a new correspondent named `word`, who seals [`TEXT`] for `source` from the
    /// bundle his directory serves; the message waits at his node.
    async fn first_message_waits(&mut self, word: &str, source: BlobSource) {
        let blob = self.first_message_of(word, source).await;
        self.node.put(source, blob);
    }

    async fn first_message_of(&mut self, word: &str, source: BlobSource) -> Vec<u8> {
        let sender = peer(word, 1).await;
        self.peer
            .profile
            .accept_contact_crypto(&sender.id(), &sender.identity_doc, &sender.device_list)
            .unwrap();
        self.peer
            .profile
            .add_correspondent_crypto(&sender.id())
            .unwrap();
        let class = match source {
            BlobSource::Mailbox => SizeClass::MailboxPut,
            BlobSource::IntroQueue => SizeClass::IntroQueue,
        };
        sender.first_message_for(&mut self.peer, TEXT, class).await
    }

    /// Retires `key` now.
    fn retire(&self, key: Key) {
        match key {
            Key::Pair => self.pair.set(Some(plant_retired_pair(&self.peer.profile))),
            Key::OneTime => self.retire_one_time(&self.peer.one_time_ids),
        }
    }

    /// Retires the one-time prekeys `ids`, stamped at the current whole second.
    fn retire_one_time(&self, ids: &[u32]) {
        let now = pigeon_platform::clock::Clock::now(&self.clock)
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        plant_retired_keys(&self.peer.profile, ids, now.as_secs());
    }

    /// Retires the pair and the one-time prekeys now, with a seen base key of the pair.
    fn retire_everything(&self) {
        self.retire(Key::Pair);
        self.retire(Key::OneTime);
        let pair = self.pair.get().expect("the pair was retired");
        plant_seen_row(&self.peer.profile, pair, 1);
    }

    /// Whether the profile still holds the retired `key`.
    fn holds(&self, key: Key) -> bool {
        let profile = &self.peer.profile;
        match key {
            Key::Pair => {
                let held = retired_pair(profile);
                held.is_some() && held == self.pair.get()
            }
            Key::OneTime => !profile.held_one_time_prekey_ids().unwrap().is_empty(),
        }
    }

    /// Whether the retired pair has a stamp: a far time finds it due.
    fn pair_has_stamp(&self) -> bool {
        self.pair_is_due_at(DAY * 100_000)
    }

    /// Asserts that the retired pair was stamped at `after` the whole second [`STAMP`].
    fn assert_pair_stamped_at(&self, after: Duration, why: &str) {
        let end = after + GRACE;
        assert!(self.pair_is_due_at(end), "{why}: due 30 days after it");
        let short = self.pair_is_due_at(short_of(end, MILLISECOND));
        assert!(!short, "{why}: and not a millisecond before");
    }

    fn pair_is_due_at(&self, after: Duration) -> bool {
        let clock = ManualClock::at_unix_secs(STAMP);
        clock.advance(after);
        pair_is_due(&self.peer.profile, &clock)
    }

    /// Asserts that everything [`Bob::retire_everything`] retired is still there.
    fn assert_kept(&self, why: &str) {
        assert!(self.holds(Key::Pair), "{why}: the pair");
        assert!(self.holds(Key::OneTime), "{why}: the one-time keys");
        assert_ne!(seen_rows(&self.peer.profile).len(), 0, "{why}: the row");
    }

    /// Asserts that all of it is gone.
    fn assert_wiped(&self, why: &str) {
        assert!(!self.holds(Key::Pair), "{why}: the pair");
        assert!(!self.holds(Key::OneTime), "{why}: the one-time keys");
        assert_eq!(seen_rows(&self.peer.profile).len(), 0, "{why}: the row");
    }

    /// The receiver of the public network with the production inbox, on a directory connection
    /// that refuses every request.
    fn receiver(&self) -> BobReceiver<'_> {
        self.receiver_opening(Box::new(self.inbox()))
            .with_directory(Box::new(DirectoryClient::new(NoDirectoryNode)))
    }

    /// As [`Bob::receiver`], with `directory` as its directory connection.
    fn receiver_at(&self, directory: &IntroDirectory) -> BobReceiver<'_> {
        self.receiver_opening(Box::new(self.inbox()))
            .with_directory(Box::new(
                DirectoryClient::new(directory.clone()).for_receiver(),
            ))
    }

    /// As [`Bob::receiver`], with no directory connection.
    fn receiver_with_no_directory(&self) -> BobReceiver<'_> {
        self.receiver_opening(Box::new(self.inbox()))
    }

    fn receiver_opening<'bob>(&'bob self, opens: Box<dyn Opens + 'bob>) -> BobReceiver<'bob> {
        self.receiver_in(public(), &self.node, opens)
    }

    /// The receiver of [`SECOND_NETWORK`] over `node`.
    fn second_receiver(&self, node: &Node) -> BobReceiver<'_> {
        self.receiver_in(network(SECOND_NETWORK), node, Box::new(self.inbox()))
    }

    fn inbox(&self) -> ProfileOpens<'_> {
        ProfileOpens::new(self.peer.profile.inbox(Arc::new(self.clock.clone())))
    }

    fn receiver_in<'bob>(
        &'bob self,
        network: NetworkId,
        node: &Node,
        opens: Box<dyn Opens + 'bob>,
    ) -> BobReceiver<'bob> {
        let profile = &self.peer.profile;
        let mailbox = profile
            .load(&SdkNetworkId::from_proto(network))
            .unwrap()
            .expect("the mailbox was made");
        Receiver::from_parts(
            profile,
            Arc::new(profile.device_account().unwrap()),
            OwnConnection(node.clone()),
            NamedConnection(node.clone()),
            opens,
            mailbox,
            profile.linking().clone(),
        )
        .with_clock(Arc::new(self.clock.clone()))
    }
}

/// The time that is `by` earlier than `end`.
fn short_of(end: Duration, by: Duration) -> Duration {
    end.checked_sub(by).unwrap()
}

fn environment(clock: &ManualClock) -> ProfileEnvironment {
    ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock())
}

/// A round that hands out nothing.
async fn nothing_from(receiver: &mut BobReceiver<'_>) {
    assert!(receiver.poll().await.unwrap().is_none(), "nothing to hand");
}

/// A round of `receiver` that hands out [`TEXT`], which its caller has then.
async fn text_from(receiver: &mut BobReceiver<'_>) {
    let outcome = receiver.poll().await.unwrap();
    assert!(outcome.is_some(), "the message that waited opens");
    assert_eq!(text_of(outcome), TEXT);
    receiver.confirm_delivered().await.unwrap();
}

// A read that failed

/// A first message waits for `key`, which is due; the read of its source fails once.
async fn a_failed_read_wipes_no_key_of_a_message(source: BlobSource, key: Key) {
    let mut bob = Bob::new().await;
    bob.first_message_waits("alice", source).await;
    bob.retire(key);
    bob.at(GRACE);
    bob.node.fail_reads(source, true);
    let mut receiver = bob.receiver();

    nothing_from(&mut receiver).await;
    bob.node.fail_reads(source, false);

    text_from(&mut receiver).await;
    assert!(bob.holds(key), "kept until a round reads to the end");
    nothing_from(&mut receiver).await;
    assert!(!bob.holds(key), "wiped after both queues were read");
}

#[tokio::test]
async fn an_intro_read_that_fails_once_keeps_the_pair_for_the_message_that_waits() {
    a_failed_read_wipes_no_key_of_a_message(BlobSource::IntroQueue, Key::Pair).await;
}

#[tokio::test]
async fn an_intro_read_that_fails_once_keeps_the_one_time_key_for_the_message_that_waits() {
    a_failed_read_wipes_no_key_of_a_message(BlobSource::IntroQueue, Key::OneTime).await;
}

#[tokio::test]
async fn a_mailbox_read_that_fails_once_keeps_the_pair_for_the_message_that_waits() {
    a_failed_read_wipes_no_key_of_a_message(BlobSource::Mailbox, Key::Pair).await;
}

#[tokio::test]
async fn a_mailbox_read_that_fails_once_keeps_the_one_time_key_for_the_message_that_waits() {
    a_failed_read_wipes_no_key_of_a_message(BlobSource::Mailbox, Key::OneTime).await;
}

// A read that was not to the end

#[tokio::test]
async fn a_full_page_of_blobs_that_never_open_keeps_the_keys_of_the_message_behind_it() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let mut bob = Bob::new().await;
        for number in 0..MAX_GET_BLOBS {
            bob.node
                .put(source, vec![u8::try_from(number).unwrap(); 40]);
        }
        bob.first_message_waits("alice", source).await;
        bob.retire_everything();
        bob.at(GRACE);
        let mut receiver = bob.receiver();

        nothing_from(&mut receiver).await;

        text_from(&mut receiver).await;
        bob.assert_kept("before a round that reads to the end");
        nothing_from(&mut receiver).await;
        bob.assert_wiped("after it");
    }
}

/// The production inbox, which loses the race for its first open.
struct ContendedOnce<'bob> {
    inner: ProfileOpens<'bob>,
    refused: bool,
}

impl Opens for ContendedOnce<'_> {
    fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        if std::mem::replace(&mut self.refused, true) {
            self.inner.open(account, blob, source)
        } else {
            Err(ReceiveError::Contended)
        }
    }

    fn take_replies(&mut self) -> Replies {
        self.inner.take_replies()
    }
}

#[tokio::test]
async fn a_blob_kept_for_a_later_try_keeps_its_keys() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let mut bob = Bob::new().await;
        bob.first_message_waits("alice", source).await;
        bob.retire_everything();
        bob.at(GRACE);
        let mut receiver = bob
            .receiver_opening(Box::new(ContendedOnce {
                inner: bob.inbox(),
                refused: false,
            }))
            .with_directory(Box::new(DirectoryClient::new(NoDirectoryNode)));

        nothing_from(&mut receiver).await;

        text_from(&mut receiver).await;
        bob.assert_kept("before a round that reads to the end");
        nothing_from(&mut receiver).await;
        bob.assert_wiped("after it");
    }
}

#[tokio::test]
async fn a_message_that_waits_for_a_list_keeps_the_keys_and_the_prekey_step_runs() {
    let bob = Bob::new().await;
    bob.retire_everything();
    bob.at(GRACE);
    let sender = peer("alice", 1).await.id();
    bob.peer.profile.add_correspondent_crypto(&sender).unwrap();
    let opens = ScriptedOpens::default();
    opens.script(TEXT, &[DUE, DUE, Step::Opens]);
    opens.due_for(TEXT, sender);
    bob.node.put(BlobSource::Mailbox, TEXT.to_vec());
    let contacts = Contacts::default();
    let mut receiver = bob
        .receiver_opening(Box::new(opens.clone()))
        .with_directory(Box::new(contacts.clone()));

    nothing_from(&mut receiver).await;
    assert_eq!(contacts.asked().prekey_steps, 1, "the upkeep does not wait");
    bob.assert_kept("in the round that holds it");
    nothing_from(&mut receiver).await;
    assert_eq!(opens.times_given(TEXT), 1, "only remembered in this round");
    bob.assert_kept("in a round that remembers it");

    contacts.answer();
    bob.clock.advance(NEXT_TRY);
    text_from(&mut receiver).await;
    nothing_from(&mut receiver).await;
    bob.assert_wiped("after both queues were read to the end");
}

#[tokio::test]
async fn a_linking_only_round_proves_nothing_and_is_no_attempt_of_the_late_rule() {
    let bob = Bob::new().await;
    bob.retire_everything();
    let mut receiver = bob.receiver();

    for after in [GRACE, LATE, LATE + DAY] {
        bob.at(after);
        assert!(receiver.poll_linking().await.unwrap().is_none());
        bob.assert_kept("a linking-only round");
        assert_eq!(late_note(&bob.peer.profile), None, "{after:?}");
    }

    bob.at(GRACE);
    nothing_from(&mut receiver).await;
    bob.assert_wiped("a round that takes everything");
}

// Every own network

#[tokio::test]
async fn an_own_mailbox_that_no_receiver_reads_keeps_the_keys_until_it_is_read_to_the_end() {
    let bob = Bob::new().await;
    add_own_mailbox(&bob.peer.profile, SECOND_NETWORK);
    bob.retire_everything();
    let mut receiver = bob.receiver();

    for after in [GRACE, short_of(LATE, DAY), short_of(LATE, MILLISECOND)] {
        bob.at(after);
        nothing_from(&mut receiver).await;
        bob.assert_kept("one network of two was read");
    }

    let mut second = bob.second_receiver(&Node::default());
    nothing_from(&mut second).await;
    nothing_from(&mut receiver).await;
    bob.assert_wiped("both networks were read");
}

#[tokio::test]
async fn a_second_receiver_that_read_nothing_to_the_end_keeps_the_keys() {
    let bob = Bob::new().await;
    add_own_mailbox(&bob.peer.profile, SECOND_NETWORK);
    bob.retire_everything();
    let node = Node::default();
    node.fail_reads(BlobSource::IntroQueue, true);
    let mut receiver = bob.receiver();
    let mut second = bob.second_receiver(&node);

    for after in [GRACE, short_of(LATE, MILLISECOND)] {
        bob.at(after);
        nothing_from(&mut second).await;
        nothing_from(&mut receiver).await;
        bob.assert_kept("the second intro queue was not read");
    }

    node.fail_reads(BlobSource::IntroQueue, false);
    nothing_from(&mut second).await;
    nothing_from(&mut receiver).await;
    bob.assert_wiped("both networks were read");
}

// The times

#[tokio::test]
async fn a_stamp_with_a_fraction_of_a_second_is_due_at_its_millisecond() {
    let fraction = Duration::from_millis(123);
    let bob = Bob::new().await;
    bob.at(fraction);
    bob.retire(Key::Pair);

    bob.at(short_of(fraction + GRACE, MILLISECOND));
    nothing_from(&mut bob.receiver()).await;
    assert!(bob.holds(Key::Pair), "one millisecond short");

    let bob = bob.reopened();
    bob.at(fraction + GRACE);
    nothing_from(&mut bob.receiver()).await;
    assert!(!bob.holds(Key::Pair), "the 30 days are over");
}

#[tokio::test]
async fn the_reads_are_judged_again_a_full_day_after_the_last_time() {
    let bob = Bob::new().await;
    bob.retire_everything();
    let first = short_of(GRACE, Duration::from_hours(1));
    let mut receiver = bob.receiver();

    bob.at(first);
    nothing_from(&mut receiver).await;
    bob.assert_kept("not due yet");
    bob.at(short_of(first + DAY, SECOND));
    nothing_from(&mut receiver).await;
    bob.assert_kept("one second short of a day");
    bob.at(first + DAY);
    nothing_from(&mut receiver).await;

    bob.assert_wiped("a full day later");
}

#[tokio::test]
async fn a_read_that_began_later_than_now_proves_nothing() {
    let bob = Bob::new().await;
    bob.retire_everything();
    bob.at(GRACE + DAY);
    // The mailbox is read before the clock goes back, the intro queue after it.
    let clock = bob.clock.clone();
    bob.node
        .before_next_intro_read(move || clock.set_back(short_of(DAY, SECOND)));
    let mut receiver = bob.receiver();

    nothing_from(&mut receiver).await;
    bob.assert_kept("the read began in the future");
    nothing_from(&mut receiver).await;

    bob.assert_wiped("a read that began now");
}

// No directory connection

#[tokio::test]
async fn a_receiver_with_no_directory_connection_wipes_and_sends_nothing() {
    let bob = Bob::new().await;
    bob.retire_everything();
    let profile = &bob.peer.profile;
    let current = plant_seen_row(profile, current_pair(profile), 2);
    bob.at(GRACE);

    nothing_from(&mut bob.receiver_opening(Box::new(bob.inbox()))).await;

    assert!(!bob.holds(Key::Pair) && !bob.holds(Key::OneTime));
    assert_eq!(
        seen_rows(&bob.peer.profile),
        [current],
        "only the seen base keys of the retired pair"
    );
    assert_eq!(bob.node.confirms(), [], "nothing was sent");
}

#[tokio::test]
async fn a_pair_with_no_stamp_is_never_wiped() {
    let bob = Bob::new().await;
    bob.pair.set(Some(plant_unstamped_pair(&bob.peer.profile)));
    let mut receiver = bob.receiver();

    for days in [30, 60, 61, 200, 201] {
        bob.at(DAY * days);
        nothing_from(&mut receiver).await;
        assert!(bob.holds(Key::Pair), "day {days}");
        assert_eq!(late_note(&bob.peer.profile), None, "day {days}");
    }
}

// One receiver that stays open

#[tokio::test]
async fn a_key_that_falls_due_while_the_receiver_runs_goes_within_a_day() {
    let bob = Bob::new().await;
    bob.retire_everything();
    let mut receiver = bob.receiver();

    let mut hour = 29 * 24;
    while bob.holds(Key::Pair) || bob.holds(Key::OneTime) {
        bob.at(Duration::from_hours(hour));
        nothing_from(&mut receiver).await;
        assert!(hour <= 31 * 24, "a day after the grace the keys are gone");
        hour += 7;
    }

    bob.assert_wiped("in the same open");
    assert!(hour > 30 * 24, "and not before the grace was over");
}

#[tokio::test]
async fn a_failed_first_round_does_not_use_up_the_wipe_of_the_open() {
    let bob = Bob::new().await;
    bob.retire_everything();
    bob.at(GRACE);
    bob.node.fail_reads(BlobSource::Mailbox, true);
    let mut receiver = bob.receiver();

    nothing_from(&mut receiver).await;
    bob.assert_kept("the mailbox was not read");
    bob.node.fail_reads(BlobSource::Mailbox, false);
    nothing_from(&mut receiver).await;

    bob.assert_wiped("in the same open");
}

// The upkeep

#[tokio::test]
async fn the_static_step_and_the_refill_do_not_wait_for_a_good_read() {
    for failing in [
        &[BlobSource::Mailbox][..],
        &[BlobSource::IntroQueue],
        &[BlobSource::Mailbox, BlobSource::IntroQueue],
    ] {
        let bob = Bob::new().await;
        for source in failing {
            bob.node.fail_reads(*source, true);
        }
        let (directory, steps) = CountingRefills::recording();
        let mut receiver = bob.receiver().with_directory(directory);

        let first = receiver.poll().await;

        assert_eq!(first.is_err(), failing.len() == 2, "{failing:?}");
        assert_eq!(steps.taken().len(), 2, "{failing:?}: in the first round");
        let _ = receiver.poll().await;
        assert_eq!(steps.taken().len(), 2, "{failing:?}: once");
    }
}

#[tokio::test]
async fn the_wipe_comes_before_the_static_step_of_its_round() {
    let bob = Bob::new().await;
    bob.retire_everything();
    bob.at(GRACE);
    let (directory, steps) = CountingRefills::recording();
    let mut receiver = bob.receiver().with_directory(directory);

    nothing_from(&mut receiver).await;

    assert_eq!(steps.pairs_held(), [false], "the pair was gone by then");
    bob.assert_wiped("in that round");
}
