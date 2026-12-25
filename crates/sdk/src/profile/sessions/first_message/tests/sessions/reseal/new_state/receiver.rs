// SPDX-License-Identifier: AGPL-3.0-only
//! What the receiver sees of a text that is sealed again on a new state. Both sides run a
//! messenger, each over a node double of its own, and the test carries what one node took to the
//! other side, in the order it chooses.

use super::super::super::{history::fill_to_the_conversation_bound, seen_messages::entry};
use super::*;

/// Past the longest wait before the first try of an acknowledgement (30 s).
const PAST_THE_FIRST_DELAY: Duration = Duration::from_secs(31);

/// What a node took from one side and the other did not read yet.
struct Post {
    intros: Vec<Vec<u8>>,
    puts: Vec<Vec<u8>>,
}

/// One side, and how much of what its node took was carried on.
struct Side<'a> {
    chat: Chat<'a>,
    carried: (usize, usize),
}

impl<'a> Side<'a> {
    /// `owner` with a messenger that reaches `peer` at `node`.
    async fn of(owner: &'a Party, peer: &Party, node: OneNode, clock: &ManualClock) -> Self {
        let chat = Chat::open(owner, peer, node, card_at(peer, 1), &one_node(), clock).await;
        Self {
            chat,
            carried: (0, 0),
        }
    }

    /// Everything the node took since the last call.
    fn post(&mut self) -> Post {
        let intros = stored_intro_blobs(&self.chat.mesh);
        let mut mailboxes = self.chat.mesh.put_mailboxes();
        mailboxes.dedup();
        assert!(mailboxes.len() <= 1, "one mailbox of the other side");
        let puts = mailboxes
            .first()
            .map(|mailbox| self.chat.mesh.stored_in(*mailbox.as_bytes()))
            .unwrap_or_default();
        let known = std::mem::replace(&mut self.carried, (intros.len(), puts.len()));
        Post {
            intros: intros[known.0..].to_vec(),
            puts: puts[known.1..].to_vec(),
        }
    }

    /// Reads `post` from the own queues until nothing is left.
    async fn reads(&mut self, post: Post) {
        self.chat.mesh.serve_own_intro(post.intros);
        self.chat.post.hold(post.puts);
        while self.chat.inbox.poll().await.unwrap().is_some() {}
        self.chat.mesh.serve_own_intro(Vec::new());
        self.chat.post.hold(Vec::new());
    }

    /// Sends what waits for the other side, acknowledgements included.
    async fn sends_what_waits(&mut self) {
        self.chat.clock.advance(PAST_THE_FIRST_DELAY);
        self.chat.resend().await;
    }

    /// The bundles this side fetched so far.
    fn fetches(&self) -> usize {
        fetches(&self.chat)
    }
}

/// Carries everything that `from` sent to `to`, which reads it.
async fn carry(from: &mut Side<'_>, to: &mut Side<'_>) {
    let post = from.post();
    to.reads(post).await;
}

/// The texts of the chat that `owner` has with `peer`, sorted.
fn chat_texts(owner: &Party, peer: &Party) -> Vec<String> {
    let mut all: Vec<String> = texts(owner, peer)
        .into_iter()
        .map(|text| String::from_utf8(text).unwrap())
        .collect();
    all.sort();
    all
}

/// Alice and Bob on their two sides: he accepted her "hello", and each holds the grant of the
/// other, so both write by `Put` on one answered state.
macro_rules! friends {
    ($clock:ident, $alice:ident, $bob:ident, $her:ident, $him:ident) => {
        let $clock = start();
        let (mut $alice, $bob, bobs_node) = parties(&$clock).await;
        let alices_node = node_of(&mut $alice);
        let ($alice, $bob) = ($alice, $bob);
        let mut $her = Side::of(&$alice, &$bob, bobs_node, &$clock).await;
        let mut $him = Side::of(&$bob, &$alice, alices_node, &$clock).await;
        become_friends(&mut $her, &mut $him).await;
    };
}

async fn become_friends(alice: &mut Side<'_>, bob: &mut Side<'_>) {
    let (_, hello) = alice.chat.say("hello").await;
    carry(alice, bob).await;
    let accepted = bob
        .chat
        .messenger
        .accept(&mut bob.chat.inbox, &bob.chat.card, &bob.chat.network)
        .await
        .unwrap();
    assert!(accepted.reply().is_ok(), "{accepted:?}");
    carry(bob, alice).await;
    carry(alice, bob).await;
    bob.sends_what_waits().await;
    carry(bob, alice).await;
    assert_eq!(alice.chat.state(&hello), DeliveryState::Acknowledged);
    assert_eq!(bob.chat.say("hi").await.0, Delivery::Put);
    carry(bob, alice).await;
    alice.sends_what_waits().await;
    carry(alice, bob).await;
}

#[tokio::test]
async fn a_receiver_who_was_away_shows_each_text_once_in_either_order_of_the_seals() {
    for old_first in [true, false] {
        friends!(clock, alice, bob, her, him);
        let (delivery, first) = her.chat.say("one").await;
        assert_eq!(delivery, Delivery::Put);
        let (_, second) = her.chat.say("two").await;
        him.chat.say("late").await;
        let (old, late) = (her.post(), him.post());
        let bundles = her.fetches();
        clock.advance(WAIT);

        her.chat.resend().await;

        assert_eq!(her.fetches(), bundles + 1);
        let new = her.post();
        assert_eq!((new.intros.len(), new.puts.len()), (0, 2));
        let order = if old_first { [old, new] } else { [new, old] };
        for post in order {
            him.reads(post).await;
        }
        assert_eq!(
            chat_texts(&bob, &alice),
            ["hello", "hi", "late", "one", "two"],
            "old first: {old_first}"
        );
        // What Bob sealed on the old state before he read any of it opens at Alice.
        her.reads(late).await;
        assert_eq!(chat_texts(&alice, &bob), chat_texts(&bob, &alice));
        him.sends_what_waits().await;
        carry(&mut him, &mut her).await;
        for id in [first, second] {
            assert_eq!(her.chat.state(&id), DeliveryState::Acknowledged);
        }
        assert_eq!(him.chat.say("reply").await.0, Delivery::Put);
        carry(&mut him, &mut her).await;
        assert_eq!(chat_texts(&alice, &bob), chat_texts(&bob, &alice));
    }
}

#[tokio::test]
async fn a_late_message_that_makes_the_silent_state_current_costs_one_state_more() {
    friends!(clock, alice, bob, her, him);
    let silent = current_state(&alice, &bob);
    her.chat.say("one").await;
    clock.advance(Duration::from_hours(1));
    her.chat.say("two").await;
    him.chat.say("late").await;
    let (_lost, late) = (her.post(), him.post());
    let bundles = her.fetches();
    clock.advance(WAIT.checked_sub(Duration::from_hours(1)).unwrap());
    her.chat.resend().await;
    let fresh = current_state(&alice, &bob);
    assert!(fresh != silent && her.fetches() == bundles + 1);
    her.reads(late).await;
    assert!(current_state(&alice, &bob) == silent, "it is current again");
    clock.advance(Duration::from_hours(1));

    her.chat.resend().await;

    assert_eq!(her.fetches(), bundles + 2);
    let last = current_state(&alice, &bob);
    assert!(last != silent && last != fresh);
    carry(&mut her, &mut him).await;
    assert_eq!(
        chat_texts(&bob, &alice),
        ["hello", "hi", "late", "one", "two"]
    );
}

#[tokio::test]
async fn two_people_who_both_seal_again_in_one_pass_lose_no_text() {
    friends!(clock, alice, bob, her, him);
    let (_, hers) = her.chat.say("from alice").await;
    let (_, his) = him.chat.say("from bob").await;
    let _lost = (her.post(), him.post());
    clock.advance(WAIT);

    her.chat.resend().await;
    him.chat.resend().await;

    let (from_her, from_him) = (her.post(), him.post());
    him.reads(from_her).await;
    her.reads(from_him).await;
    for (owner, peer) in [(&alice, &bob), (&bob, &alice)] {
        assert_eq!(
            chat_texts(owner, peer),
            ["from alice", "from bob", "hello", "hi"]
        );
    }
    her.sends_what_waits().await;
    him.sends_what_waits().await;
    let (from_her, from_him) = (her.post(), him.post());
    him.reads(from_her).await;
    her.reads(from_him).await;
    assert_eq!(her.chat.state(&hers), DeliveryState::Acknowledged);
    assert_eq!(him.chat.state(&his), DeliveryState::Acknowledged);
}

#[tokio::test]
async fn a_text_that_was_read_before_the_delete_changes_no_row_on_a_new_state() {
    for accepted in [false, true] {
        let clock = start();
        let (alice, bob, node) = parties(&clock).await;
        let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &clock).await;
        chat.say("read").await;
        bob_reads(&bob, &new_blobs(&chat, (0, 0)));
        assert_eq!(requested(&bob, &alice), ["read"]);
        if accepted {
            bob.profile.accept_request_for_a_test(&alice.account_id());
            bob.profile.delete_contact(&alice.account_id()).unwrap();
        } else {
            bob.profile
                .delete_message_request(&alice.account_id())
                .unwrap();
        }
        let before = every_row_of(&bob);
        clock.advance(WAIT);
        let silent = current_state(&alice, &bob);

        assert_eq!(sent_counts(&chat.resend().await), (1, 0, 0));

        assert!(current_state(&alice, &bob) != silent, "a new state");
        for blob in new_blobs(&chat, (1, 0)) {
            let opened = open(&bob, &blob);
            assert!(
                matches!(opened, Err(ReceiveError::AlreadyShown)),
                "accepted: {accepted}: {opened:?}"
            );
        }
        assert!(every_row_of(&bob) == before, "accepted: {accepted}");
        assert_eq!(bob.profile.owed_acks(None).len(), 0);
    }
}

#[tokio::test]
async fn a_text_that_was_shown_with_a_full_history_comes_back_once_after_a_delete() {
    friends!(clock, alice, bob, her, him);
    fill_to_the_conversation_bound(&bob, &alice);
    let (_, id) = her.chat.say("shown, not stored").await;
    carry(&mut her, &mut him).await;
    assert!(
        entry(&bob, &alice, &id.to_core()).is_none(),
        "the history is full: the id is not recorded"
    );
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    clock.advance(WAIT);
    her.chat.resend().await;
    let again = her.post();
    let copy = Post {
        intros: again.intros.clone(),
        puts: again.puts.clone(),
    };

    him.reads(again).await;

    assert_eq!(requested(&bob, &alice), ["shown, not stored"]);
    bob.profile
        .delete_message_request(&alice.account_id())
        .unwrap();
    him.reads(copy).await;
    clock.advance(WAIT);
    her.chat.resend().await;
    let last = her.post();
    assert_eq!((last.intros.len(), last.puts.len()), (0, 0));
    assert_eq!(requested(&bob, &alice), [""; 0], "never twice");
    assert!(matches!(her.chat.state(&id), DeliveryState::Failed(_)));
}

#[tokio::test]
async fn a_text_that_the_request_has_no_room_for_is_said_on_both_sides() {
    friends!(clock, alice, bob, her, him);
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    let longest = |letters: std::ops::RangeInclusive<char>| -> String {
        letters.cycle().take(MAX_TEXT_BYTES).collect()
    };
    let (kept, over) = (longest('a'..='z'), longest('A'..='Z'));
    let (_, first) = her.chat.say(&kept).await;
    let (_, second) = her.chat.say(&over).await;
    carry(&mut her, &mut him).await;
    assert_eq!(requested(&bob, &alice), [""; 0], "both are lost so far");
    clock.advance(WAIT);

    her.chat.resend().await;
    carry(&mut her, &mut him).await;

    assert!(requested(&bob, &alice) == [kept], "the first is kept whole");
    let account = SdkAccountId::from_crypto(alice.account_id());
    let request = bob.profile.message_request_texts(&account).unwrap();
    assert!(request.text_not_kept(), "the request says so");
    drop(request);
    // Bob accepts the request before the second wait is over. The next text of Alice brings him the
    // grant that his acknowledgements need: she answers his reply with none, for she answered this
    // device before in this open of her profile.
    let accepted = him
        .chat
        .messenger
        .accept(&mut him.chat.inbox, &him.chat.card, &him.chat.network)
        .await
        .unwrap();
    assert!(accepted.reply().is_ok(), "{accepted:?}");
    carry(&mut him, &mut her).await;
    her.chat.say("next").await;
    carry(&mut her, &mut him).await;
    him.sends_what_waits().await;
    carry(&mut him, &mut her).await;
    assert_eq!(her.chat.state(&first), DeliveryState::Acknowledged);
    assert_eq!(her.chat.state(&second), DeliveryState::Sent);
    clock.advance(WAIT);
    her.chat.resend().await;
    assert_eq!(her.chat.state(&first), DeliveryState::Acknowledged);
    assert_eq!(
        her.chat.state(&second),
        DeliveryState::Failed(FailedReason::Unacknowledged)
    );
}

mod early;
