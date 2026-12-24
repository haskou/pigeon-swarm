// SPDX-License-Identifier: AGPL-3.0-only
//! What becomes of a message of a held contact while no node serves the list of that contact
//! (ADR 0002 section 2.10, R7 receive side; ADR 0021 section 2.6.2): it waits at the node with
//! nothing stored, is named once a list confirms its device, and is handed out with no sender
//! when the hold ends. The real stack of `receive_fetch.rs`, on a wall clock the test moves.

use std::{
    future::{Future, ready},
    pin::Pin,
    time::Duration,
};

use pigeon_core::account::Account;
use pigeon_crypto::clock::timeout;
use pigeon_platform::{clock::ManualClock, timer::TokioTimer};
use pigeon_store::seen_messages::Seen;

use super::{
    super::{
        grants::grant_only,
        left::restart_on,
        seen_messages::{entry, id, send_id, texts},
    },
    receive_fetch::{
        Confirmed, Contacts, Lists, Queues, alice_holds_bob, drain, is_named, is_unnamed,
        receiver_counting,
    },
    *,
};
use crate::{
    contacts::StoredContact,
    error::TransportError,
    messenger::Receiver,
    own_recheck::OwnListLearner,
    profile::{ContactListLearner, ReceiverDirectory},
};

/// The longest wait before the next fetch, at the default settings.
const NEXT_TRY: Duration = Duration::from_secs(30);
/// The hold at the default settings.
const HOLD: Duration = Duration::from_mins(10);
const MILLISECOND: Duration = Duration::from_millis(1);
const TEXT: &[u8] = b"after the reopen";

/// Alice, reopened with no list fetched, and one text of Bob at her node (id 7), whose list a node
/// serves when the test says so.
struct Scene {
    alice: Party,
    bob: Party,
    text: Vec<u8>,
    clock: ManualClock,
    lists: Lists,
}

impl Scene {
    async fn with_a_silent_node() -> Self {
        let (mut alice, bob) = alice_holds_bob().await;
        let text = send_id(&bob, &mut alice, TEXT, id(7)).await;
        let clock = ManualClock::at_unix_secs(1_900_000_000);
        restart_on(&mut alice, &clock);
        let lists = Lists::of(&bob);
        lists.set_down(true);
        Self {
            alice,
            bob,
            text,
            clock,
            lists,
        }
    }

    fn receiver(&self) -> (Receiver<'_, Queues, Queues>, Confirmed) {
        receiver_counting(
            &self.alice,
            (vec![self.text.clone()], Vec::new()),
            Some(Box::new(Contacts::over(&self.lists))),
        )
    }

    /// Nothing of the text is stored and nobody is told of it.
    fn assert_not_stored(&self) {
        assert!(texts(&self.alice, &self.bob).is_empty(), "no row");
        assert_eq!(entry(&self.alice, &self.bob, &id(7)), None, "no id");
        assert!(self.alice.profile.owed_acks(None).is_empty(), "no ack");
    }

    /// The text has its row, its id and one acknowledgement.
    fn assert_stored_once(&self) {
        assert_eq!(texts(&self.alice, &self.bob), [TEXT.to_vec()], "one row");
        assert!(matches!(
            entry(&self.alice, &self.bob, &id(7)),
            Some(Seen::Owed(_))
        ));
        assert_eq!(self.alice.profile.owed_acks(None).len(), 1, "one ack");
    }
}

/// One round that hands out nothing.
async fn nothing_from(receiver: &mut Receiver<'_, Queues, Queues>) {
    let outcomes = drain(receiver).await;
    assert!(outcomes.is_empty(), "the text waits at the node");
}

#[tokio::test]
async fn a_text_whose_list_is_not_served_twice_waits_and_is_stored_and_named_at_the_third_try() {
    let scene = Scene::with_a_silent_node().await;
    let before = every_row_of(&scene.alice);
    let (mut receiver, confirmed) = scene.receiver();

    for tries in 1..=2 {
        nothing_from(&mut receiver).await;
        assert_eq!(scene.lists.asked(), tries);
        scene.clock.advance(NEXT_TRY);
    }
    scene.assert_not_stored();
    assert_eq!(confirmed.count(), 0, "the node keeps the text");
    drop(receiver);
    let changed = changed_rows(&before, &every_row_of(&scene.alice));
    assert!(changed.is_empty(), "{changed:?}");
    let (mut receiver, confirmed) = scene.receiver();
    scene.lists.set_down(false);

    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1);
    assert!(is_named(&outcomes[0], TEXT, &scene.bob));
    assert_eq!(scene.lists.asked(), 3);
    scene.assert_stored_once();
    assert_eq!(confirmed.count(), 1);
}

/// The names of the rows of `after` that `before` did not hold with the same value, and of the
/// rows that are gone.
fn changed_rows(before: &[(String, Vec<u8>)], after: &[(String, Vec<u8>)]) -> Vec<String> {
    let only_in = |these: &[(String, Vec<u8>)], those: &[(String, Vec<u8>)]| {
        these
            .iter()
            .filter(|row| !those.contains(row))
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>()
    };
    [only_in(before, after), only_in(after, before)].concat()
}

#[tokio::test(start_paused = true)]
async fn a_read_that_is_cut_during_the_fetch_leaves_the_text_waiting() {
    let scene = Scene::with_a_silent_node().await;
    scene.lists.set_down(false);
    scene.lists.set_hanging(true);
    let (mut receiver, _confirmed) = scene.receiver();

    let cut = timeout(&TokioTimer, Duration::from_secs(1), receiver.poll()).await;

    assert!(cut.is_err(), "control: the fetch hangs");
    scene.assert_not_stored();
    scene.lists.set_hanging(false);
    nothing_from(&mut receiver).await;
    assert_eq!(
        scene.lists.asked(),
        0,
        "the cut fetch counts as a failed one"
    );
    scene.clock.advance(NEXT_TRY);
    let outcomes = drain(&mut receiver).await;
    assert!(is_named(&outcomes[0], TEXT, &scene.bob));
    scene.assert_stored_once();
}

#[tokio::test]
async fn the_hold_ends_10_minutes_after_the_first_failed_fetch_and_the_text_has_no_sender() {
    let scene = Scene::with_a_silent_node().await;
    let (mut receiver, confirmed) = scene.receiver();
    nothing_from(&mut receiver).await;
    scene.clock.advance(HOLD.checked_sub(MILLISECOND).unwrap());
    nothing_from(&mut receiver).await;
    scene.assert_not_stored();
    scene.clock.advance(MILLISECOND);

    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1, "handed out once");
    assert!(is_unnamed(&outcomes[0], TEXT));
    scene.assert_not_stored();
    assert_eq!(confirmed.count(), 1, "the node may delete it");
    nothing_from(&mut receiver).await;
}

#[tokio::test]
async fn a_clock_that_is_set_back_ends_the_hold() {
    let scene = Scene::with_a_silent_node().await;
    let (mut receiver, _confirmed) = scene.receiver();
    nothing_from(&mut receiver).await;
    scene.clock.set_back(Duration::from_hours(1));

    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1);
    assert!(is_unnamed(&outcomes[0], TEXT));
    scene.assert_not_stored();
}

#[tokio::test]
async fn a_node_that_answers_with_no_list_ends_the_wait_at_once() {
    let scene = Scene::with_a_silent_node().await;
    let nothing_served = Lists::default();
    let (mut receiver, _confirmed) = receiver_counting(
        &scene.alice,
        (vec![scene.text.clone()], Vec::new()),
        Some(Box::new(Contacts::over(&nothing_served))),
    );

    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1);
    assert!(is_unnamed(&outcomes[0], TEXT));
    assert_eq!(nothing_served.asked(), 1);
    scene.assert_not_stored();
}

#[tokio::test]
async fn a_restart_during_the_hold_loses_nothing() {
    let mut scene = Scene::with_a_silent_node().await;
    let before = every_row_of(&scene.alice);
    let (mut receiver, _confirmed) = scene.receiver();
    nothing_from(&mut receiver).await;
    drop(receiver);
    // The process ends here: only the database file survives.
    restart_on(&mut scene.alice, &scene.clock);
    let changed = changed_rows(&before, &every_row_of(&scene.alice));
    assert!(changed.is_empty(), "{changed:?}");
    scene.lists.set_down(false);

    let (mut receiver, _confirmed) = scene.receiver();
    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1);
    assert!(is_named(&outcomes[0], TEXT, &scene.bob));
    scene.assert_stored_once();
}

#[tokio::test]
async fn a_held_text_opens_after_a_later_control_message_of_its_session() {
    let mut scene = Scene::with_a_silent_node().await;
    may_grant(&scene.bob, &scene.alice);
    let grant = grant_only(&scene.bob, &mut scene.alice).await.unwrap();
    let (mut receiver, confirmed) = receiver_counting(
        &scene.alice,
        (vec![scene.text.clone(), grant], Vec::new()),
        Some(Box::new(Contacts::over(&scene.lists))),
    );
    let first = drain(&mut receiver).await;
    assert!(
        matches!(first.as_slice(), [InboxOutcome::Control]),
        "the later message is handled, the text waits"
    );
    assert_eq!(confirmed.count(), 1);
    scene.lists.set_down(false);
    scene.clock.advance(NEXT_TRY);

    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1);
    assert!(is_named(&outcomes[0], TEXT, &scene.bob));
    scene.assert_stored_once();
}

#[tokio::test]
async fn a_send_that_fetches_the_list_ends_the_hold() {
    let mut scene = Scene::with_a_silent_node().await;
    let (mut receiver, _confirmed) = scene.receiver();
    nothing_from(&mut receiver).await;
    drop(receiver);
    send(&scene.alice, &mut scene.bob, b"to Bob").await.unwrap();

    let (mut receiver, _confirmed) = scene.receiver();
    let outcomes = drain(&mut receiver).await;

    assert!(is_named(&outcomes[0], TEXT, &scene.bob), "with no new wait");
    assert_eq!(scene.lists.asked(), 1, "and no other fetch");
}

/// A node that does not answer the first fetch of a contact's list, while the list of `other` is
/// recorded on another path, and that answers every later one.
struct SilentOnce {
    contacts: Contacts,
    other: Option<StoredContact>,
}

impl OwnListLearner for SilentOnce {
    fn learn_own_list<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        self.contacts.learn_own_list(profile, account)
    }
}

impl ContactListLearner for SilentOnce {
    fn learn_contact_list<'call>(
        &'call mut self,
        profile: &'call Profile,
        peer: &'call AccountId,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        let Some(other) = self.other.take() else {
            return self.contacts.learn_contact_list(profile, peer);
        };
        profile.note_lists_fetched_for_a_test(&other);
        Box::pin(ready(Err(SdkError::Transport(TransportError::TimedOut))))
    }
}

impl ReceiverDirectory for SilentOnce {
    fn contacts(&mut self) -> Option<&mut dyn ContactListLearner> {
        Some(self)
    }
}

#[tokio::test]
async fn a_list_recorded_in_the_round_of_a_failed_fetch_leaves_the_text_of_another_contact_waiting()
{
    let mut scene = Scene::with_a_silent_node().await;
    scene.lists.set_down(false);
    let mut dee = party("dee", 3).await;
    let first = send(&scene.alice, &mut dee, b"first").await.unwrap();
    open(&dee, &first).unwrap();
    scene
        .alice
        .profile
        .add_correspondent_crypto(&dee.account_id())
        .unwrap();
    let from_dee = send(&dee, &mut scene.alice, b"from Dee").await.unwrap();
    restart_on(&mut scene.alice, &scene.clock);
    scene.lists.serve(&dee, dee.device_list.clone());
    let carol = party("carol", 1).await;
    let other = scene
        .alice
        .profile
        .accept_contact_crypto(&carol.account_id(), &carol.identity_doc, &carol.device_list)
        .unwrap();
    let (mut receiver, confirmed) = receiver_counting(
        &scene.alice,
        (vec![scene.text.clone(), from_dee], Vec::new()),
        Some(Box::new(SilentOnce {
            contacts: Contacts::over(&scene.lists),
            other: Some(other),
        })),
    );

    nothing_from(&mut receiver).await;
    assert_eq!(scene.lists.asked(), 0, "no list was asked for Dee yet");
    assert_eq!(confirmed.count(), 0, "both texts stay at the node");

    let outcomes = drain(&mut receiver).await;

    assert_eq!(outcomes.len(), 1, "Bob's text still waits for its next try");
    assert!(is_named(&outcomes[0], b"from Dee", &dee));
    assert_eq!(texts(&scene.alice, &dee).len(), 1, "stored");
}
