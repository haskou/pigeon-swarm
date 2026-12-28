// SPDX-License-Identifier: AGPL-3.0-only
//! An inbox read over a slow line, in windows shorter than one read, as the desktop app reads it.
//! The node works; what it sends reaches the device late, through a relay. One read of a source is
//! two answers of the node, the number to sign and the page, so a window can end before the page.
//!
//! The senders reach the node directly, and the line is made slow after the inbox is open and both
//! notify streams are up: the node ends a handshake that takes 5 seconds.

use pigeon_crypto::local_protection::MonotonicClock as _;
use pigeon_platform::monotonic::SuspendCountingClock;
use pigeon_sdk::{SourceRead, error::SdkError};

use super::*;
use crate::{
    relay::{Relay, Slowness},
    support::type_node,
};

/// The window of one receive and its interval, as the desktop app asks for them.
const WINDOW: Duration = Duration::from_secs(2);
const INTERVAL: Duration = Duration::from_secs(1);
/// The window that brings the notify stream of each connection up.
const WARM_UP: Duration = Duration::from_secs(4);
/// The delay that the time of one answer is measured with.
const MEASURED_WITH: Duration = Duration::from_millis(500);
/// The most answers that one empty round takes: two for each of the two sources.
const ANSWERS_OF_A_ROUND: u32 = 4;
/// The longest text of a message.
const LONGEST_TEXT: usize = 60_000;
/// The first message of the stranger, which waits in the queue for first messages.
const REQUEST: &[u8] = b"a first message of a stranger";

/// Bob behind a relay, with a contact and a stranger who reach the node directly.
struct Scene {
    relay: Relay,
    bob: Device,
    bob_direct: ContactCard,
    contact: Device,
    stranger: Device,
    /// What the time of one answer is, for each second of delay.
    answer_per_delay: f64,
    _node: NodeProcess,
}

impl Scene {
    /// A device whose contact wrote to it once in this open, so that the list of the contact was
    /// served and its next texts wait for no other request. Nothing waits in the inbox.
    async fn new() -> Self {
        let (node, direct) = NodeProcess::busy_identities_and_mailboxes_with(&[]);
        let relay = Relay::in_front_of(&direct);
        type_node(relay.address());
        let bob = Device::start(relay.address(), &roles_of(relay.address())).await;
        let (contact, stranger) = two_devices(&direct).await;
        let bob_direct =
            ContactCard::new(&bob.account.identity, std::slice::from_ref(&direct)).unwrap();
        contact.send(&bob_direct, b"first").await;
        assert_eq!(bob.next_message().await, b"first");
        bob.handle
            .accept(bob.receiver, &contact.card, &network())
            .await
            .unwrap()
            .into_reply()
            .unwrap();
        contact.next_control().await;
        bob.next_control().await;
        contact.send(&bob_direct, b"named").await;
        let named = bob.next_outcome().await;
        assert!(matches!(named, InboxOutcome::Message(..)), "it has a name");
        bob.handle.confirm_delivered(bob.receiver).await.unwrap();

        let mut scene = Self {
            relay,
            bob,
            bob_direct,
            contact,
            stranger,
            answer_per_delay: 0.0,
            _node: node,
        };
        let warm_up = scene
            .bob
            .handle
            .receive(scene.bob.receiver, WARM_UP, INTERVAL)
            .await;
        assert!(matches!(
            warm_up,
            Err(HandleError::Sdk(SdkError::NothingReceived))
        ));
        scene.measure_one_answer().await;
        scene
    }

    /// Times an empty round with no window on a line with a known delay.
    async fn measure_one_answer(&mut self) {
        self.relay.slow_down(Slowness {
            delay: MEASURED_WITH,
            bytes_per_second: None,
        });
        let clock = SuspendCountingClock::process();
        let began = clock.now();
        let polled = self.bob.handle.poll(self.bob.receiver).await.unwrap();
        let answer = clock.now().saturating_sub(began) / ANSWERS_OF_A_ROUND;
        self.relay.slow_down(Slowness::default());
        assert!(polled.is_none(), "the inbox is empty");
        self.answer_per_delay = answer.as_secs_f64() / MEASURED_WITH.as_secs_f64();
        println!("one answer takes {answer:?} at a delay of {MEASURED_WITH:?}");
    }

    /// The line on which one short answer takes `answer`.
    fn answers_in(&self, answer: Duration) -> Slowness {
        Slowness {
            delay: answer.div_f64(self.answer_per_delay),
            bytes_per_second: None,
        }
    }

    /// The contact puts `texts` in the mailbox and the stranger writes a first message.
    async fn write(&self, texts: &[Vec<u8>]) {
        for text in texts {
            let sent = self.contact.send(&self.bob_direct, text).await;
            let device = self.bob.account.device;
            assert_eq!(sent.devices(), &[(device, Delivery::Put)]);
        }
        self.stranger.send(&self.bob_direct, REQUEST).await;
    }

    /// Reads as the app does, in at most `windows` windows on `line`, until `expected` messages
    /// came. Each one that comes is confirmed, as the app does after it stored it. No window costs
    /// a connection.
    async fn read_on(&self, line: Slowness, windows: usize, expected: usize) -> Vec<Vec<u8>> {
        let (dials, arrived) = (self.relay.taken_connections(), self.relay.arrived());
        self.relay.slow_down(line);
        println!("the line: {line:?}");
        let mut texts = Vec::new();
        for window in 1..=windows {
            let ended = self
                .bob
                .handle
                .receive(self.bob.receiver, WINDOW, INTERVAL)
                .await;
            let came = match ended {
                Ok(InboxOutcome::Control) => "a control message".to_owned(),
                Ok(outcome) => {
                    let text = support::message_through(&self.bob.handle, outcome).await;
                    let bytes = text.len();
                    texts.push(text.to_vec());
                    self.bob
                        .handle
                        .confirm_delivered(self.bob.receiver)
                        .await
                        .unwrap();
                    format!("a message of {bytes} bytes")
                }
                Err(HandleError::Sdk(error)) => format!("{error:?}"),
                Err(other) => panic!("the window ended with {other:?}"),
            };
            let reads = self
                .bob
                .handle
                .inbox_reads(self.bob.receiver)
                .await
                .unwrap();
            println!(
                "window {window}: {came}; {reads:?}; dials {}, bytes arrived {}",
                self.relay.taken_connections() - dials,
                self.relay.arrived() - arrived,
            );
            if texts.len() == expected {
                break;
            }
        }
        self.relay.slow_down(Slowness::default());
        assert_eq!(self.relay.taken_connections(), dials, "no dial again");
        texts
    }
}

/// `text` and the first message of the stranger arrive on a line with `answer` for each answer.
async fn both_sources_arrive(answer: Duration, windows: usize) {
    let scene = Scene::new().await;
    let text = b"a text of the contact".to_vec();
    scene.write(std::slice::from_ref(&text)).await;

    let mut read = scene.read_on(scene.answers_in(answer), windows, 2).await;

    read.sort();
    assert_eq!(read, [REQUEST.to_vec(), text]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_messages_arrive_when_each_answer_takes_a_second_and_a_half() {
    both_sources_arrive(Duration::from_millis(1_500), 20).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_messages_arrive_when_each_answer_takes_three_seconds() {
    both_sources_arrive(Duration::from_secs(3), 20).await;
}

/// The person sees a text and the app confirms it while the next read of the mailbox is already
/// out: the confirm has a stream of its own beside that read and the notify stream.
#[tokio::test(flavor = "multi_thread")]
async fn a_confirm_beside_a_read_that_is_out_keeps_the_connection() {
    let scene = Scene::new().await;
    let text = b"a text of the contact".to_vec();
    let sent = scene.contact.send(&scene.bob_direct, &text).await;
    let device = scene.bob.account.device;
    assert_eq!(sent.devices(), &[(device, Delivery::Put)]);
    let (bob, receiver) = (&scene.bob.handle, scene.bob.receiver);
    let outcome = bob.receive(receiver, WINDOW, INTERVAL).await.unwrap();
    assert_eq!(
        support::message_through(bob, outcome).await.as_slice(),
        text
    );
    let dials = scene.relay.taken_connections();
    scene
        .relay
        .slow_down(scene.answers_in(Duration::from_secs(3)));

    let cut = bob.receive(receiver, WINDOW, INTERVAL).await;
    assert!(matches!(
        cut,
        Err(HandleError::Sdk(SdkError::NothingReceived))
    ));
    let reads = bob.inbox_reads(receiver).await.unwrap();
    assert!(
        matches!(reads.mailbox(), SourceRead::NoAnswer { .. }),
        "a read is out: {reads:?}"
    );
    bob.confirm_delivered(receiver).await.unwrap();

    assert!(bob.poll(receiver).await.unwrap().is_none(), "it came once");
    assert_eq!(scene.relay.taken_connections(), dials, "no dial again");
}

/// The mailbox holds more than one page of the largest texts. A page takes more than four seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_page_arrives_on_a_line_of_two_megabits() {
    let scene = Scene::new().await;
    let texts: Vec<Vec<u8>> = (0..17)
        .map(|text| vec![b'a' + text; LONGEST_TEXT])
        .collect();
    scene.write(&texts).await;
    let line = Slowness {
        delay: Duration::ZERO,
        bytes_per_second: Some(2_000_000 / 8),
    };

    let mut read = scene.read_on(line, 40, texts.len() + 1).await;

    read.sort();
    let mut expected = texts;
    expected.push(REQUEST.to_vec());
    expected.sort();
    assert!(
        read == expected,
        "{} of {} came",
        read.len(),
        expected.len()
    );
}
