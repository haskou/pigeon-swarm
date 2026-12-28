// SPDX-License-Identifier: AGPL-3.0-only
//! The texts of a message request against the real `pigeon-node` binary, through the owned handle
//! (ADR 0021 section 2.7.1, "The texts of a request"): what a stranger wrote is read with its
//! request, also after a restart, becomes the start of the chat when the user accepts, and only
//! then reads as acknowledged at the sender. A text over the bound of the request is told as not
//! kept and never reads as acknowledged.

use std::sync::Arc;

use pigeon_sdk::{
    AccountId, ContactCard, DeliveryState, Handle, HandleError, InboxOutcome, ReceiverId,
    handle::{HistoryPageSize, MessageRequestPageSize},
    messenger::{MIN_RECEIVE_POLL_INTERVAL, MessageId},
};

use super::delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY};
use crate::support::{
    networks::network,
    node_process::NodeProcess,
    username::{Account, Person, WAIT, roles_of},
};

/// Bob's device as one start of the application leaves it: a test closes it and starts another over
/// the same profile file.
struct Bob {
    handle: Handle,
    receiver: ReceiverId,
    card: ContactCard,
}

/// The account of Bob, whose clock the test moves, and Alice, who has never written to him, on one
/// node.
struct Scene {
    _node: NodeProcess,
    address: String,
    alice: Person,
    account: Account,
    clock: Arc<AheadClock>,
}

impl Scene {
    async fn start() -> Self {
        let (node, address) = NodeProcess::busy_identities_and_mailboxes();
        Self {
            alice: Person::start(&address).await,
            account: Account::published_at(&address).await,
            clock: Arc::new(AheadClock::default()),
            _node: node,
            address,
        }
    }

    /// Bob starts the application: only his profile file is left of an earlier start.
    async fn bob_starts(&self) -> Bob {
        let clock = Arc::clone(&self.clock);
        let handle = self.account.spawn_handle_timed_by(clock).await;
        let roles = roles_of(&self.address);
        Bob {
            receiver: handle.publish_inbox(&network(), &roles).await.unwrap(),
            card: handle
                .contact_card(&pigeon_sdk::NetworkId::public(), &roles)
                .await
                .unwrap(),
            handle,
        }
    }

    /// Alice sends `text` to `bob`, who reads that a request of hers got a text. The id of the
    /// message.
    async fn asks(&self, bob: &Bob, text: &[u8]) -> MessageId {
        let sent = self.alice.send(&bob.card, text).await;
        assert!(sent.taken_for_every_device(), "{sent:?}");
        let outcome = bob
            .handle
            .receive(bob.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap();
        let InboxOutcome::MessageRequest { account } = outcome else {
            panic!("a message request was expected");
        };
        assert_eq!(account, self.alice.id);
        sent.copies()[0].id
    }

    /// Bob sends everything his outbox holds for Alice once `delays` first delays of a copy passed
    /// since the start of the test.
    async fn drains(&self, bob: &Bob, delays: u64) -> usize {
        self.clock.move_ahead(delays * PAST_THE_FIRST_DELAY);
        bob.handle
            .resend_queued(bob.receiver, &self.alice.id, &self.alice.card, &network())
            .await
            .unwrap()
            .sent()
    }

    async fn state_at_alice(&self, id: MessageId) -> Option<DeliveryState> {
        self.alice.handle.outbox_state(id).await.unwrap()
    }
}

/// Reads one control message.
async fn next_control(of: &Handle, receiver: ReceiverId) {
    let outcome = of
        .receive(receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await
        .unwrap();
    assert!(matches!(outcome, InboxOutcome::Control));
}

/// The texts of the request of `from`, oldest first, and whether one was not kept.
async fn texts(of: &Handle, from: &AccountId) -> Result<(Vec<Vec<u8>>, bool), HandleError> {
    let kept = of.message_request_texts(from).await?;
    let texts = kept.texts().iter().map(|kept| kept.text().to_vec());
    Ok((texts.collect(), kept.text_not_kept()))
}

/// The chat of `of` with `with`, oldest first.
async fn chat(of: &Handle, with: &AccountId) -> Vec<Vec<u8>> {
    let page = of
        .history_page(with, None, HistoryPageSize::default())
        .await
        .unwrap();
    let texts = page.messages().iter().rev();
    texts.map(|message| message.text().to_vec()).collect()
}

/// How many message requests `of` lists.
async fn requests(of: &Handle) -> usize {
    let page = of.message_requests(None, MessageRequestPageSize::new(10).unwrap());
    page.await.unwrap().rows().len()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_keeps_its_texts_across_a_restart_and_the_acceptance_makes_them_the_chat() {
    let scene = Scene::start().await;
    let bob = scene.bob_starts().await;
    let one = scene.asks(&bob, b"may I?").await;
    let two = scene.asks(&bob, b"it is about the garden").await;
    let before = chat(&bob.handle, &scene.alice.id).await;
    assert!(before.is_empty(), "a request is not a chat");

    bob.handle.close().await.unwrap();
    let bob = scene.bob_starts().await;
    let asked = vec![b"may I?".to_vec(), b"it is about the garden".to_vec()];
    assert_eq!(requests(&bob.handle).await, 1);
    let kept = texts(&bob.handle, &scene.alice.id).await.unwrap();
    assert_eq!(kept, (asked.clone(), false));
    assert_eq!(
        scene.drains(&bob, 1).await,
        0,
        "nothing is due before the user decides"
    );
    for id in [one, two] {
        assert_eq!(scene.state_at_alice(id).await, Some(DeliveryState::Sent));
    }

    let accepted = bob
        .handle
        .accept(bob.receiver, &scene.alice.card, &network())
        .await
        .unwrap();

    assert_eq!(accepted.request_texts_deleted(), 0);
    assert!(accepted.reply().is_ok(), "{accepted:?}");
    assert_eq!(chat(&bob.handle, &scene.alice.id).await, asked);
    assert_eq!(requests(&bob.handle).await, 0);
    let over = texts(&bob.handle, &scene.alice.id).await;
    assert!(matches!(over, Err(HandleError::NoMessageRequest)));

    // Alice reads the grant of Bob, her answer brings hers, and his acknowledgements leave.
    next_control(&scene.alice.handle, scene.alice.receiver).await;
    next_control(&bob.handle, bob.receiver).await;
    assert_eq!(scene.drains(&bob, 2).await, 2, "one for each text");
    for _ in 0..2 {
        next_control(&scene.alice.handle, scene.alice.receiver).await;
    }
    for id in [one, two] {
        assert_eq!(
            scene.state_at_alice(id).await,
            Some(DeliveryState::Acknowledged)
        );
    }
    bob.handle.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_over_the_bound_of_the_request_is_told_as_not_kept_and_never_acknowledged() {
    let scene = Scene::start().await;
    let bob = scene.bob_starts().await;
    let (fits, over) = (vec![b'a'; 40_000], vec![b'b'; 40_000]);
    let kept = scene.asks(&bob, &fits).await;
    let lost = scene.asks(&bob, &over).await;
    let read = texts(&bob.handle, &scene.alice.id).await.unwrap();
    assert_eq!(read, (vec![fits.clone()], true));
    assert_eq!(scene.drains(&bob, 1).await, 0);

    bob.handle
        .accept(bob.receiver, &scene.alice.card, &network())
        .await
        .unwrap();
    next_control(&scene.alice.handle, scene.alice.receiver).await;
    next_control(&bob.handle, bob.receiver).await;

    assert_eq!(scene.drains(&bob, 2).await, 1, "one for the stored text");
    next_control(&scene.alice.handle, scene.alice.receiver).await;
    assert_eq!(
        scene.state_at_alice(kept).await,
        Some(DeliveryState::Acknowledged)
    );
    assert_eq!(scene.state_at_alice(lost).await, Some(DeliveryState::Sent));
    assert_eq!(chat(&bob.handle, &scene.alice.id).await, [fits]);
    bob.handle.close().await.unwrap();
}
