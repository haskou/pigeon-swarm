// SPDX-License-Identifier: AGPL-3.0-only
//! Texts that are due before their wait has passed (ADR 0021 section 2.6.2, "Re-seal"), as both
//! sides see them: the contact who lost the session starts a new one, one silent text brings the
//! others of its state, and two people write first at the same moment.

use super::*;

/// The texts of the chat that `owner` has with `peer`, in the order the chat shows them.
fn chat_in_order(owner: &Party, peer: &Party) -> Vec<String> {
    texts(owner, peer)
        .into_iter()
        .rev()
        .map(|text| String::from_utf8(text).unwrap())
        .collect()
}

/// Each side sends what waits and reads what the other sent, acknowledgements included.
async fn settle(her: &mut Side<'_>, him: &mut Side<'_>) {
    her.sends_what_waits().await;
    carry(her, him).await;
    him.sends_what_waits().await;
    carry(him, her).await;
}

#[tokio::test]
async fn the_texts_that_a_contact_lost_come_at_the_first_resend_after_the_contact_writes_again() {
    friends!(clock, alice, bob, her, him);
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    let mut ids = Vec::new();
    for text in ["one", "two", "three"] {
        ids.push(her.chat.say(text).await.1);
        clock.advance(Duration::from_hours(1));
    }
    carry(&mut her, &mut him).await;
    assert_eq!(requested(&bob, &alice), [""; 0], "all are lost so far");
    him.chat.say("back").await;
    carry(&mut him, &mut her).await;
    let bundles = her.fetches();
    clock.advance(PAST_THE_FIRST_DELAY);

    let report = her.chat.resend().await;

    assert_eq!(
        sent_counts(&report),
        (3, 0, 0),
        "the acknowledgement of \"back\" goes before them: {report:?}"
    );
    assert_eq!(
        her.fetches(),
        bundles,
        "they go on the state that Bob started"
    );
    carry(&mut her, &mut him).await;
    assert_eq!(
        chat_in_order(&bob, &alice),
        ["back", "one", "two", "three"],
        "once each, in the order they were written"
    );
    him.sends_what_waits().await;
    carry(&mut him, &mut her).await;
    for id in &ids {
        assert_eq!(her.chat.state(id), DeliveryState::Acknowledged);
    }
    clock.advance(WAIT);
    assert_eq!(sent_counts(&her.chat.resend().await), (0, 0, 0));
}

#[tokio::test]
async fn one_silent_text_brings_the_later_texts_of_its_state_in_order() {
    friends!(clock, alice, bob, her, him);
    let hour = Duration::from_hours(1);
    her.chat.say("hour 0").await;
    clock.advance(20 * hour);
    her.chat.say("hour 20").await;
    clock.advance(40 * hour);
    her.chat.say("hour 60").await;
    let _lost = her.post();
    clock.advance(12 * hour);
    let bundles = her.fetches();

    let first = her.chat.resend().await;
    let second = her.chat.resend().await;

    assert_eq!(sent_counts(&first), (1, 0, 0), "the text of hour 0 is due");
    assert_eq!(
        sent_counts(&second),
        (2, 0, 0),
        "it proved the state silent"
    );
    assert_eq!(her.fetches(), bundles + 1, "one new state for the three");
    carry(&mut her, &mut him).await;
    let shown = chat_in_order(&bob, &alice);
    assert_eq!(shown[shown.len() - 3..], ["hour 0", "hour 20", "hour 60"]);
}

/// Alice and Bob each wrote a first text at the same moment, and each read that of the other: two
/// sessions met. The time of the acknowledgements of the two texts is over. Returns their ids.
async fn both_write_first(her: &mut Side<'_>, him: &mut Side<'_>) -> (MessageId, MessageId) {
    let (_, hers) = her.chat.say("from alice").await;
    let (_, his) = him.chat.say("from bob").await;
    let (from_her, from_him) = (her.post(), him.post());
    him.reads(from_her).await;
    her.reads(from_him).await;
    her.chat.clock.advance(PAST_THE_FIRST_DELAY);
    (hers, his)
}

/// The state of a text that was sealed again and that nothing acknowledged yet.
const SEALED_AGAIN: CoreState = CoreState::AwaitingAck(Round::Reseal);

#[tokio::test]
async fn two_people_who_write_first_at_the_same_moment_lose_nothing_and_seal_again_once() {
    let clock = start();
    let (mut alice, bob, bobs_node) = parties(&clock).await;
    let alices_node = node_of(&mut alice);
    let mut her = Side::of(&alice, &bob, bobs_node, &clock).await;
    let mut him = Side::of(&bob, &alice, alices_node, &clock).await;
    let (hers, his) = both_write_first(&mut her, &mut him).await;

    let (from_her, from_him) = (her.chat.resend().await, him.chat.resend().await);

    for report in [from_her, from_him] {
        assert_eq!(
            report.sent(),
            1,
            "the acknowledgement goes before it: {report:?}"
        );
    }
    assert_eq!(her.chat.core(&hers), SEALED_AGAIN);
    assert_eq!(him.chat.core(&his), SEALED_AGAIN);
    let (from_her, from_him) = (her.post(), him.post());
    him.reads(from_her).await;
    her.reads(from_him).await;
    for _ in 0..2 {
        settle(&mut her, &mut him).await;
    }
    for (owner, peer) in [(&alice, &bob), (&bob, &alice)] {
        assert_eq!(chat_texts(owner, peer), ["from alice", "from bob"]);
    }
    assert_eq!(her.chat.state(&hers), DeliveryState::Acknowledged);
    assert_eq!(him.chat.state(&his), DeliveryState::Acknowledged);
}

#[tokio::test]
async fn a_text_sealed_again_early_to_a_receiver_who_goes_away_fails_after_two_waits() {
    let clock = start();
    let (mut alice, bob, bobs_node) = parties(&clock).await;
    let alices_node = node_of(&mut alice);
    let mut her = Side::of(&alice, &bob, bobs_node, &clock).await;
    let mut him = Side::of(&bob, &alice, alices_node, &clock).await;
    let (hers, _) = both_write_first(&mut her, &mut him).await;
    her.chat.resend().await;
    assert_eq!(her.chat.core(&hers), SEALED_AGAIN);
    let second = Duration::from_secs(1);
    clock.advance(
        (2 * WAIT)
            .checked_sub(PAST_THE_FIRST_DELAY + second)
            .unwrap(),
    );

    her.chat.resend().await;

    assert_eq!(her.chat.state(&hers), DeliveryState::Sent, "not two waits");
    clock.advance(second);
    her.chat.resend().await;
    assert!(matches!(her.chat.state(&hers), DeliveryState::Failed(_)));
}
