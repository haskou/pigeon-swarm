// SPDX-License-Identifier: AGPL-3.0-only
//! What a received message and the day set off, on a line where no request fits in one window of
//! the program: the list of the sender, the answer to a first message, and the prekey step (the
//! grant of a linked device is in `linked_correspondents`). Each test runs on a fast line too,
//! which shows that the scene itself works.
//!
//! The device was unlocked just before, so no list was fetched yet, and nothing is asked of the
//! outbox: its retries read the inbox with no window, and would do this work by themselves.

use pigeon_platform::clock::{Clock as _, ManualClock};
use pigeon_sdk::{
    DeliveryState, SourceRead,
    handle::{HistoryMessage, HistoryPageSize},
    messenger::MessageId,
};

use super::*;
use crate::{
    relay::{Relay, Slowness},
    send::delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY},
    support::{bundle_wire::BundleDirectory, type_node},
};

/// The window of one receive and its interval, as the desktop app asks for them.
const WINDOW: Duration = Duration::from_secs(2);
const INTERVAL: Duration = Duration::from_secs(1);
/// An answer takes two round trips, one for the protocol of its stream, so this delay makes each
/// answer take 3 seconds.
const SLOW: Slowness = Slowness {
    delay: Duration::from_millis(1_500),
    bytes_per_second: None,
};
/// The most windows that the work of a round gets.
const WINDOWS: usize = 25;
/// The time a message waits for the list of its sender, at the default settings.
const HOLD: Duration = Duration::from_mins(10);
/// The rotation period of the static prekeys.
const PERIOD: Duration = Duration::from_hours(30 * 24);
/// The one-time prekeys that [`Account::published_at`] gives the node.
const FIRST_ONE_TIME_PREKEYS: usize = 3;

/// What a window brought.
#[derive(Debug, PartialEq, Eq)]
enum Came {
    /// A text and the account it is shown under.
    Named(Vec<u8>, AccountId),
    /// A text with no sender.
    Unnamed(Vec<u8>),
    Control,
}

/// The node, and Bob's way to it.
struct Line {
    relay: Relay,
    direct: String,
    _node: NodeProcess,
}

impl Line {
    fn new() -> Self {
        // The longest one: at the default of 5 seconds a dial on this line works or not by luck.
        let flags = ["--handshake-timeout-secs", "10"];
        let (node, direct) = NodeProcess::busy_identities_and_mailboxes_with(&flags);
        let relay = Relay::in_front_of(&direct);
        type_node(relay.address());
        Self {
            relay,
            direct,
            _node: node,
        }
    }

    /// A device that reaches the node directly.
    async fn contact(&self) -> Device {
        Device::start(&self.direct, &roles_of(&self.direct)).await
    }

    async fn bob(&self) -> Bob {
        let device = Device::start(self.relay.address(), &roles_of(self.relay.address())).await;
        let card = ContactCard::new(&device.account.identity, std::slice::from_ref(&self.direct));
        Bob {
            device,
            card: card.unwrap(),
            clock: ManualClock::at(SystemClock.now()),
            waits: Arc::default(),
        }
    }
}

struct Bob {
    device: Device,
    /// His card for the contacts, which names the node and not the relay.
    card: ContactCard,
    /// The wall clock of his profile, from the unlock on.
    clock: ManualClock,
    /// The clock of his handle, which the waits of the outbox run on.
    waits: Arc<AheadClock>,
}

impl Bob {
    /// `contact` writes to Bob, he accepts, and each holds a grant of the other.
    async fn accepts(&self, contact: &Device) {
        contact.send(&self.card, b"first").await;
        assert_eq!(self.device.next_message().await, b"first");
        self.device
            .handle
            .accept(self.device.receiver, &contact.card, &network())
            .await
            .unwrap()
            .into_reply()
            .unwrap();
        contact.next_control().await;
        self.device.next_control().await;
        self.device
            .handle
            .confirm_delivered(self.device.receiver)
            .await
            .unwrap();
    }

    fn lock(&self) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.device.handle.close()
    }

    /// Opens the profile again, with its inbox. No round has run when this returns.
    async fn unlock(&mut self, line: &Line) {
        let (path, clock) = (self.device.account.path.clone(), self.clock.clone());
        self.device.handle = Handle::spawn(
            HandleLimits::default(),
            self.waits.clone(),
            crate::support::connector(),
            move || {
                let environment =
                    support::test_cost_environment().with_wall_clock(clock.wall_clock());
                Profile::open_existing_in(&path, PASSWORD, &environment)
            },
        )
        .await
        .unwrap();
        let roles = roles_of(line.relay.address());
        self.device.receiver = self
            .device
            .handle
            .publish_inbox(&network(), &roles)
            .await
            .unwrap();
    }

    /// Reads once with nothing to read: the node closes a connection that opens no stream.
    async fn reads_nothing(&self) {
        assert_eq!(self.reads(1, |_| false).await, []);
    }

    /// Reads as the app does, in at most `windows` windows, until `enough` says so of what came.
    async fn reads(&self, windows: usize, enough: impl Fn(&[Came]) -> bool) -> Vec<Came> {
        let (handle, receiver) = (&self.device.handle, self.device.receiver);
        let mut all = Vec::new();
        for window in 1..=windows {
            let came = match handle.receive(receiver, WINDOW, INTERVAL).await {
                Ok(InboxOutcome::Message(text, sender)) => {
                    Some(Came::Named(text.to_vec(), sender.account_id()))
                }
                Ok(InboxOutcome::UnconfirmedMessage(text)) => Some(Came::Unnamed(text.to_vec())),
                Ok(InboxOutcome::Control) => Some(Came::Control),
                Ok(_) => panic!("neither a request nor a linking event was sent"),
                Err(HandleError::Sdk(_)) => None,
                Err(other) => panic!("the window ended with {other:?}"),
            };
            let reads = handle.inbox_reads(receiver).await.unwrap();
            println!("window {window}: {came:?}; {reads:?}");
            assert!(
                !matches!(reads.mailbox(), SourceRead::Failed(_)),
                "the node answers the reads: {reads:?}"
            );
            if let Some(came) = came {
                handle.confirm_delivered(receiver).await.unwrap();
                all.push(came);
            }
            if enough(&all) {
                break;
            }
        }
        all
    }

    /// The texts of the conversation with `contact`, the newest first.
    async fn history_with(&self, contact: &Device) -> Vec<Vec<u8>> {
        let size = HistoryPageSize::default();
        let account = &contact.account.identity;
        let page = self.device.handle.history_page(account, None, size);
        let page = page.await.unwrap();
        let texts = page.messages().iter().map(HistoryMessage::text);
        texts.map(<[u8]>::to_vec).collect()
    }
}

/// Puts `text` in Bob's mailbox and returns its id.
async fn puts(contact: &Device, bob: &Bob, text: &[u8]) -> MessageId {
    let sent = contact.send(&bob.card, text).await;
    let device = bob.device.account.device;
    assert_eq!(sent.devices(), &[(device, Delivery::Put)]);
    sent.copies()[0].id
}

// The list of the sender and the acknowledgement

async fn texts_after_an_unlock_have_their_sender(slowness: Slowness) {
    let line = Line::new();
    let mut bob = line.bob().await;
    let (alice, carol) = two_devices(&line.direct).await;
    bob.accepts(&alice).await;
    bob.accepts(&carol).await;
    bob.lock().await.unwrap();
    bob.unlock(&line).await;
    bob.reads_nothing().await;
    line.relay.slow_down(slowness);

    let from_alice = puts(&alice, &bob, b"from alice").await;
    let mut came = bob.reads(WINDOWS, |came| !came.is_empty()).await;
    println!("in the first windows: {came:?}; ten minutes pass");
    bob.clock.advance(HOLD);
    if came.is_empty() {
        came = bob.reads(WINDOWS, |came| !came.is_empty()).await;
    }
    let from_carol = puts(&carol, &bob, b"from carol").await;
    came.extend(bob.reads(WINDOWS, |came| !came.is_empty()).await);
    println!(
        "came: {came:?}; history: {:?} and {:?}",
        bob.history_with(&alice).await,
        bob.history_with(&carol).await
    );

    assert_eq!(
        came,
        [
            Came::Named(b"from alice".to_vec(), alice.account.identity),
            Came::Named(b"from carol".to_vec(), carol.account.identity),
        ]
    );
    line.relay.slow_down(Slowness::default());
    bob.waits.move_ahead(PAST_THE_FIRST_DELAY);
    for (contact, id, text) in [
        (&alice, from_alice, b"from alice"),
        (&carol, from_carol, b"from carol"),
    ] {
        let history = bob.history_with(contact).await;
        let stored = history.iter().filter(|stored| *stored == text).count();
        assert_eq!(stored, 1, "{history:?}");
        let device = &bob.device;
        device
            .handle
            .resend_queued(
                device.receiver,
                &contact.account.identity,
                &contact.card,
                &network(),
            )
            .await
            .unwrap();
        // One for the text and one for the first message of the scene.
        contact.next_control().await;
        contact.next_control().await;
        let state = contact.handle.outbox_state(id).await.unwrap();
        assert_eq!(state, Some(DeliveryState::Acknowledged));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn texts_after_an_unlock_have_their_sender_on_a_fast_line() {
    texts_after_an_unlock_have_their_sender(Slowness::default()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn texts_after_an_unlock_have_their_sender_on_a_slow_line() {
    texts_after_an_unlock_have_their_sender(SLOW).await;
}

// The prekey step of the day

async fn the_prekey_step_reaches_the_node(slowness: Slowness) {
    let line = Line::new();
    let mut bob = line.bob().await;
    bob.lock().await.unwrap();
    bob.clock.advance(PERIOD);
    bob.unlock(&line).await;
    line.relay.slow_down(slowness);

    let account = *bob.device.account.identity.as_bytes();
    let device = bob.device.account.device.get();
    let mut directory = BundleDirectory::at(&line.direct).await;
    // The version of the pair, and whether a one-time prekey was left. The node gives out each once.
    let mut fetches = async || {
        let served = directory.fetch_bundle(account, device).await.unwrap();
        (served.bundle.version, served.one_time_prekey.is_some())
    };
    for _ in 0..FIRST_ONE_TIME_PREKEYS {
        assert_eq!(fetches().await, (1, true));
    }
    let (mut version, mut was_refilled) = fetches().await;
    assert_eq!((version, was_refilled), (1, false), "the old pair only");

    for _ in 0..WINDOWS {
        assert_eq!(bob.reads(1, |_| false).await, []);
        let served = fetches().await;
        println!("bundle versions {served:?}");
        // These fetches may use up a refill before the new pair is there.
        (version, was_refilled) = (served.0, was_refilled || served.1);
        if (version, was_refilled) == (2, true) {
            break;
        }
    }

    assert_eq!(
        (version, was_refilled),
        (2, true),
        "a new pair and a refill"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_prekey_step_reaches_the_node_on_a_fast_line() {
    the_prekey_step_reaches_the_node(Slowness::default()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_prekey_step_reaches_the_node_on_a_slow_line() {
    the_prekey_step_reaches_the_node(SLOW).await;
}

// The answer to a first message

/// Alice is a contact of Bob and holds no grant of him. Her first message is answered with one, so
/// her next text goes to his mailbox.
async fn a_first_message_of_a_contact_is_answered(slowness: Slowness) {
    let line = Line::new();
    let mut bob = line.bob().await;
    let alice = line.contact().await;
    let added = bob
        .device
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await;
    drop(added.unwrap());
    bob.lock().await.unwrap();
    bob.unlock(&line).await;
    bob.reads_nothing().await;
    line.relay.slow_down(slowness);
    let sent = alice.send(&bob.card, b"a first message").await;
    let device = bob.device.account.device;
    assert_eq!(sent.devices(), &[(device, Delivery::Intro)]);

    let mut answered = None;
    for _ in 0..WINDOWS {
        let came = bob.reads(1, |_| false).await;
        answered = alice.handle.poll(alice.receiver).await.unwrap();
        println!("came: {came:?}; an answer: {}", answered.is_some());
        if answered.is_some() {
            break;
        }
    }

    assert!(matches!(answered, Some(InboxOutcome::Control)), "an answer");
    puts(&alice, &bob, b"with the grant").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_of_a_contact_is_answered_on_a_fast_line() {
    a_first_message_of_a_contact_is_answered(Slowness::default()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_of_a_contact_is_answered_on_a_slow_line() {
    a_first_message_of_a_contact_is_answered(SLOW).await;
}
