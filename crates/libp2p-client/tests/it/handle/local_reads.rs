// SPDX-License-Identifier: AGPL-3.0-only
//! The reads of the profile beside a confirm at silent nodes, with the real connector (ADR 0028
//! section 2.9, "Reads beside every command"): the nodes of the card take the TCP connection and
//! then say nothing, and the list of the contacts does not wait for them.

use pigeon_crypto::local_protection::MonotonicClock as _;
use pigeon_platform::monotonic::SuspendCountingClock;
use pigeon_sdk::ContactListPageSize;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc::{UnboundedReceiver, unbounded_channel},
};

use super::*;

/// The longest a read may take, whatever a node does (ADR 0028 section 2.9, "The read bound").
const READ_BOUND: Duration = Duration::from_secs(5);

/// The most nodes that a card names.
const NODES: usize = 4;

/// Addresses that take every TCP connection and never answer, and the connections they took, open
/// until the end of the test. Made before the handles, whose connectors take the typed nodes when
/// they start.
async fn silent_nodes() -> (UnboundedReceiver<TcpStream>, Vec<String>) {
    let (took, taken) = unbounded_channel();
    let mut addresses = Vec::new();
    for _ in 0..NODES {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = libp2p::PeerId::random();
        let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}");
        support::type_node(&address);
        addresses.push(address);
        let took = took.clone();
        tokio::spawn(async move {
            while let Ok((connection, _)) = listener.accept().await {
                drop(took.send(connection));
            }
        });
    }
    (taken, addresses)
}

/// The time of `contact_list` while a confirm waits for its first silent node.
async fn time_of_a_list_beside_a_confirm() -> Duration {
    let (mut taken, silent) = silent_nodes().await;
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    let card = ContactCard::new(&bob.account.identity, &silent).unwrap();
    let clock = SuspendCountingClock::process();

    let _confirm = alice
        .handle
        .confirm_senders(&pigeon_sdk::NetworkId::public(), &card);
    let _open = timeout(&TokioTimer, WAIT, taken.recv())
        .await
        .expect("the confirm dials a node of the card");
    let asked = clock.now();
    let list = alice
        .handle
        .contact_list(None, ContactListPageSize::default());
    let list = list.await.unwrap();
    let took = clock.now().saturating_sub(asked);

    assert_eq!(list.rows().len(), 1);
    took
}

#[tokio::test(flavor = "multi_thread")]
async fn the_contact_list_does_not_wait_for_a_confirm_at_silent_nodes() {
    let took = time_of_a_list_beside_a_confirm().await;

    println!("contact_list beside a confirm at {NODES} silent nodes: {took:?}");
    assert!(took < READ_BOUND, "{took:?}");
}
