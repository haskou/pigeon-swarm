// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses the first messages of strangers (ADR 0021 section 2.7.1), against the
//! real `pigeon-node` binary: the sender sees the same states, and asks the nodes the same, for a
//! text that was refused, one whose request was deleted or evicted and one that nobody read, over
//! the two waits of the text; and an account the user added gets through.

use std::time::UNIX_EPOCH;

use pigeon_crypto::clock::{Clock as _, MaybeSend};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::ManualClock;
use pigeon_sdk::{
    DeliveryState, FailedReason, MessageRequestPageSize, error::TransportError,
    port::LinkingConnector,
};
use tokio::sync::Semaphore;

use super::*;
use crate::support::recording_connector::Recording;

/// How many message requests `device` holds.
async fn requests(device: &Device) -> usize {
    let size = MessageRequestPageSize::new(10).unwrap();
    device
        .handle
        .message_requests(None, size)
        .await
        .unwrap()
        .total()
}

/// `device` reads its queues until nothing is left; no text comes out.
async fn reads_nothing(device: &Device) {
    for _ in 0..2 {
        assert!(device.handle.poll(device.receiver).await.unwrap().is_none());
    }
}

/// `device` reads `count` messages and then nothing more, from a node that was started again: the
/// first reads may find the old connection gone.
async fn reads_after_a_restart(device: &Device, count: usize) {
    let mut read = 0;
    let all_read = async {
        loop {
            match device.handle.poll(device.receiver).await {
                Ok(Some(_)) => read += 1,
                Ok(None) if read == count => return,
                Ok(None) | Err(_) => TokioTimer.sleep(Duration::from_millis(50)).await,
            }
        }
    };
    timeout(&TokioTimer, WAIT, all_read)
        .await
        .expect("the node answers and gives every message");
}

/// The most message requests a profile holds.
const REQUEST_CAP: usize = 64;
/// A little past the wait before a text that nothing answered is sealed again (72 hours).
const PAST_THE_WAIT: Duration = Duration::from_mins(72 * 60 + 1);

/// The handle asks its connector for the linking of a device too, which these tests never use: it
/// goes to the node unrecorded.
impl LinkingConnector for Recording {
    type Node = <Libp2pConnector as LinkingConnector>::Node;

    fn connect_linking(
        &self,
        network: &pigeon_sdk::NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend {
        let (connector, address) = (support::connector(), address.to_owned());
        async move { connector.connect_linking(network, &address).await }
    }
}

/// A device whose profile reads `clock` and whose requests to every node `recording` lists.
async fn recorded(
    address: &str,
    roles: &NodeRoles,
    clock: &ManualClock,
    recording: Recording,
) -> Device {
    let account = Account::published_at(address).await;
    let path = account.path.clone();
    let environment = support::test_cost_environment().with_wall_clock(clock.wall_clock());
    let handle = Handle::spawn(
        HandleLimits::default(),
        Arc::new(SystemClock),
        recording,
        move || Profile::open_existing_in(&path, PASSWORD, &environment),
    )
    .await
    .unwrap();
    Device::over(account, handle, roles).await
}

/// A node with room for the accounts of the eviction, at a request rate and with the ticket limits
/// that let them all write from the one source prefix of a test.
const ROOMY_NODE: &[&str] = &[
    "--mailbox-admission",
    "open",
    "--max-mailboxes",
    "160",
    "--mailbox-prefix-divisor",
    "2",
    "--register-burst-per-prefix",
    "1024",
    "--max-incoming-per-prefix",
    "64",
    "--max-incoming-per-ipv6-48",
    "64",
    "--max-incoming-per-ipv6-32",
    "64",
    "--allow-new-identities",
    "--max-identities",
    "80",
    "--requests-per-second",
    "200",
    "--request-burst",
    "200",
    "--intro-prefix-per-hour",
    "1000",
    "--intro-prefix-burst",
    "100",
    "--intro-requester-per-hour",
    "60",
    "--intro-requester-burst",
    "20",
];

/// How many strangers one start of the node serves: one source prefix gets 20 intro tickets for a
/// device at once, and a restart, which forgets the count in memory, gives them back.
const STRANGERS_PER_START: usize = 16;
/// How many strangers work beside each other: the node takes 8 unfinished handshakes of one
/// source prefix (`--max-pending-per-prefix`), a stranger makes one at a time, and those of the
/// device that reads beside them have to fit too.
const STRANGERS_AT_ONCE: usize = 4;
/// How many of them publish at once: the node drops a publish over 2 in flight of one source
/// prefix (`--max-concurrent-publishes-per-prefix`). The device that reads beside them leaves both
/// places to them: it refilled its one-time prekeys before they start.
const PUBLISHES_AT_ONCE: usize = 2;

/// A new stranger publishes its account and then its inbox, each in one of the places of
/// `publishes`, and writes its first message to `card`.
async fn stranger_writes(
    card: &ContactCard,
    address: &str,
    roles: &NodeRoles,
    publishes: &Semaphore,
) {
    let place = publishes.acquire().await.unwrap();
    let account = Account::published_at(address).await;
    drop(place);
    let handle = account.handle().await;
    let place = publishes.acquire().await.unwrap();
    let stranger = Device::over(account, handle, roles).await;
    drop(place);
    let report = stranger.send(card, b"newer").await;
    assert_eq!(report.devices()[0].1, Delivery::Intro);
}

/// So many strangers write to `device` that its oldest message request is evicted. The clock of
/// `device` moved on since it read that one, so the order of the strangers does not matter. Each
/// stranger at work has a thread of its own, because its profile is opened and published on the
/// thread that asks for it.
async fn oldest_request_is_evicted(
    device: &Device,
    node: &mut NodeProcess,
    address: &str,
    roles: &NodeRoles,
) {
    let runtime = tokio::runtime::Handle::current();
    let publishes = Semaphore::new(PUBLISHES_AT_ONCE);
    let writes = || {
        for _ in 0..STRANGERS_PER_START / STRANGERS_AT_ONCE {
            runtime.block_on(stranger_writes(&device.card, address, roles, &publishes));
        }
    };
    for _ in 0..REQUEST_CAP / STRANGERS_PER_START {
        node.stop();
        node.restart();
        assert_eq!(node.address(), address);
        tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                for _ in 0..STRANGERS_AT_ONCE {
                    scope.spawn(writes);
                }
                runtime.block_on(reads_after_a_restart(device, STRANGERS_PER_START));
            });
        });
    }
    assert_eq!(requests(device).await, REQUEST_CAP);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sender_sees_the_same_state_for_a_refused_a_deleted_and_an_unread_message() {
    let mut node = NodeProcess::spawn_on_port(NodeProcess::free_port(), ROOMY_NODE);
    let address = node.address();
    let roles = roles_of(&address);
    let now = SystemClock.now().duration_since(UNIX_EPOCH).unwrap();
    let clock = ManualClock::at_unix_secs(now.as_secs());
    let recording = Recording::new();
    let alice = recorded(&address, &roles, &clock, recording.clone()).await;
    let refusing = Device::start(&address, &roles).await;
    let deleting = Device::start(&address, &roles).await;
    let evicting_clock = ManualClock::at_unix_secs(now.as_secs());
    let evicting = recorded(&address, &roles, &evicting_clock, Recording::new()).await;
    let unread = Device::start(&address, &roles).await;
    let receivers = [&refusing, &deleting, &evicting, &unread];
    refusing.handle.set_refuse_strangers(true).await.unwrap();
    let (mut sent, mut asked) = (Vec::new(), Vec::new());
    for to in receivers {
        recording.clear();
        let report = alice.send(&to.card, b"hello").await;
        assert_eq!(report.devices(), &[(to.account.device, Delivery::Intro)]);
        sent.push(report.copies()[0].id);
        asked.push(recording.events());
    }
    assert!(!asked[0].is_empty(), "the requests are recorded");
    assert!(asked.iter().all(|one| *one == asked[0]), "{asked:?}");

    reads_nothing(&refusing).await;
    assert_eq!(deleting.next_message().await, b"hello");
    assert_eq!(evicting.next_message().await, b"hello");
    assert_eq!(requests(&deleting).await, 1);
    deleting
        .handle
        .delete_message_request(&alice.account.identity)
        .await
        .unwrap();
    // The first read that finds nothing refills the prekeys: a publish that would take a place of
    // the strangers.
    reads_nothing(&evicting).await;
    // Requests of one second have no order of arrival: that of alice is the oldest from here on.
    evicting_clock.advance(Duration::from_secs(1));
    oldest_request_is_evicted(&evicting, &mut node, &address, &roles).await;
    let of_alice = evicting
        .handle
        .message_request_texts(&alice.account.identity)
        .await;
    assert!(matches!(of_alice, Err(HandleError::NoMessageRequest)));
    for device in [&alice, &refusing, &deleting] {
        reads_after_a_restart(device, 0).await;
    }
    reads_nothing(&deleting).await;
    reads_nothing(&alice).await;

    let states = alice.handle.outbox_states(sent.clone()).await.unwrap();
    let states: Vec<_> = states.into_iter().map(Result::unwrap).collect();
    assert_eq!(states, [Some(DeliveryState::Sent); 4]);
    assert_eq!(requests(&refusing).await, 0);

    for after in [
        DeliveryState::Sent,
        DeliveryState::Failed(FailedReason::Unanswered),
    ] {
        clock.advance(PAST_THE_WAIT);
        let (mut reports, mut asked) = (Vec::new(), Vec::new());
        for to in receivers {
            recording.clear();
            let account = &to.account.identity;
            let report = alice
                .handle
                .resend_queued(alice.receiver, account, &to.card, &network())
                .await
                .unwrap();
            reports.push((report.sent(), report.failed()));
            asked.push(recording.events());
        }
        assert!(asked.iter().all(|one| *one == asked[0]), "{asked:?}");
        assert!(reports.iter().all(|one| *one == reports[0]), "{reports:?}");
        let states = alice.handle.outbox_states(sent.clone()).await.unwrap();
        let states: Vec<_> = states.into_iter().map(Result::unwrap).collect();
        assert_eq!(states, [Some(after); 4]);
        for device in [&refusing, &deleting, &evicting] {
            reads_nothing(device).await;
        }
    }
    assert_eq!(
        requests(&deleting).await,
        0,
        "the request does not come back"
    );
    refusing.handle.set_refuse_strangers(false).await.unwrap();
    reads_nothing(&refusing).await;
    assert_eq!(
        requests(&refusing).await,
        0,
        "the refused message was confirmed: the node does not hold it any more"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_the_user_added_gets_through_while_strangers_are_refused() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    bob.handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await
        .unwrap();
    bob.handle.set_refuse_strangers(true).await.unwrap();

    alice.send(&bob.card, b"it is me").await;

    assert_eq!(bob.next_message().await, b"it is me");
}
