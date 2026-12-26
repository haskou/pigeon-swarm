// SPDX-License-Identifier: AGPL-3.0-only
//! What a node learns of a client from the connection alone (ADR 0018 sections 3.1 and 3.3), seen
//! from the node's end: a peer id that no other connection had, the protocol of the one stream that
//! the client was asked to open, and nothing that the client serves or announces.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a test: a failure stops it, and the setting for tests does not reach its helpers"
)]

use std::time::Duration;

use libp2p::{
    Multiaddr, SwarmBuilder, futures::StreamExt as _, identify, identity::Keypair, ping,
    swarm::NetworkBehaviour, tcp, tls, yamux,
};
use pigeon_libp2p_client::{resolve::Admission, transport::Connection};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    directory::{DirectoryClient, FetchKind},
    port::OwnMailboxNode as _,
};

use crate::{
    probe_node::{ProbeCodec, ProbeNode, Seen, offer},
    raw_peer::{ANSWER, RawPeer, accepted_of, proposal_on, tcp_transport, timeout},
    support::{TestProfile, connect_directory, connect_own, networks::network, type_node},
};

/// How long the probe node keeps an idle connection.
const IDLE: Duration = Duration::from_secs(1);
/// How long a test waits for something that the peers do in milliseconds.
const WAIT: Duration = Duration::from_secs(20);
/// How long no stream may come before the peer takes the list of streams as complete. Identify and
/// ping open theirs as soon as the connection is up.
const QUIET: Duration = Duration::from_secs(1);

const IDENTIFY: &str = "/ipfs/id/1.0.0";
const PING: &str = "/ipfs/ping/1.0.0";
const DIRECTORY: &str = "/pigeon/directory/0";
const MAILBOX_NOTIFY: &str = "/pigeon/mailbox-notify/1";

/// What a node may ask of a peer; a client serves none of it.
const ASKED: [&str; 8] = [
    IDENTIFY,
    "/ipfs/id/push/1.0.0",
    PING,
    "/ipfs/kad/1.0.0",
    DIRECTORY,
    "/pigeon/mailbox/1",
    MAILBOX_NOTIFY,
    "/pigeon/intro-notify/1",
];

async fn connect(node: &ProbeNode) -> Connection<ProbeCodec> {
    // The node is one that the test started: the low-level dial takes the typed admission.
    Connection::open(
        &node.address,
        offer(&[0], 0),
        Admission::Typed,
        pigeon_libp2p_client::transport::Access::public(),
    )
    .await
    .unwrap()
}

async fn next_seen(node: &mut ProbeNode) -> Seen {
    timeout(WAIT, node.seen()).await.expect("the node reports")
}

#[tokio::test]
async fn two_connections_and_the_one_after_an_idle_close_present_three_peer_ids() {
    let mut node = ProbeNode::start(&[0], IDLE).await;
    let mut first = connect(&node).await;
    let second = connect(&node).await;
    let presented = [first.local_peer(), second.local_peer()];
    let (mut up, mut down) = (Vec::new(), Vec::new());
    while down.len() < 2 {
        match next_seen(&mut node).await {
            Seen::Up(peer) => up.push(peer),
            Seen::Down(peer) => down.push(peer),
        }
    }

    // The node reports a close before the client hears of it, and a request on the old connection
    // fails with it.
    let answered = async { while first.request(b"probe".to_vec()).await.is_err() {} };
    timeout(WAIT, answered).await.expect("the node answers");

    assert_eq!(up, presented, "the node saw what the clients presented");
    assert_ne!(
        presented[0], presented[1],
        "two connections share a peer id"
    );
    assert_eq!(next_seen(&mut node).await, Seen::Up(first.local_peer()));
    assert!(
        !presented.contains(&first.local_peer()),
        "the connection after the idle close shows a peer id of an earlier one"
    );
}

/// What a node saw of one client over the whole life of its connection.
#[derive(Debug, PartialEq, Eq)]
struct Presence {
    /// The protocol of each stream that the client opened, sorted.
    opened: Vec<String>,
    /// The first of [`ASKED`] that the client serves.
    serves: Option<&'static str>,
}

/// Runs `client` with the address of a raw peer and records what it shows there. The client opens
/// at least one stream and keeps its connection.
async fn presence_of<F>(client: impl FnOnce(String) -> F) -> Presence
where
    F: Future<Output = ()> + Send + 'static,
{
    let key = Keypair::generate_ed25519();
    let peer_id = key.public().to_peer_id();
    let transport = tcp_transport(&key);
    let (address, peer) = RawPeer::listen(transport, peer_id, "/ip4/127.0.0.1/tcp/0").await;
    type_node(&address);
    let client = tokio::spawn(client(address));
    let mut peer = timeout(WAIT, peer)
        .await
        .expect("the client dials")
        .unwrap();
    // The streams stay open to the end, as a node that is slow to answer keeps them.
    let mut streams = Vec::new();
    let mut opened = Vec::new();

    let first = timeout(WAIT, peer.opened()).await;
    let mut next = first.expect("the client opens a stream");
    while let Some(mut stream) = next {
        opened.push(proposal_on(&mut stream).await);
        streams.push(stream);
        next = timeout(QUIET, peer.opened()).await.unwrap_or_default();
    }
    let mut asking = timeout(ANSWER, peer.open()).await.expect("a stream");
    let serves = accepted_of(&mut asking, &ASKED).await;

    client.abort();
    let late = timeout(ANSWER, peer.opened()).await;
    assert!(
        late.expect("the connection ends with the client").is_none(),
        "the client opened a stream late"
    );
    opened.sort();
    Presence { opened, serves }
}

#[tokio::test]
async fn a_client_that_asks_the_directory_opens_that_stream_only_and_serves_nothing() {
    let presence = presence_of(async |address: String| {
        let mut directory = DirectoryClient::new(connect_directory(&address).await.unwrap());
        // The raw peer never answers, so the request ends with the client.
        let _ = directory
            .fetch_record(FetchKind::IdentityDoc, [7; 32])
            .await;
    })
    .await;

    let opened = vec![DIRECTORY.to_owned()];
    assert_eq!(
        presence,
        Presence {
            opened,
            serves: None
        }
    );
}

#[tokio::test]
async fn a_client_that_waits_for_its_mailbox_opens_that_stream_only_and_serves_nothing() {
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&network(), &SystemClock)
        .unwrap();

    let presence = presence_of(async move |address: String| {
        let mut own = connect_own(&address).await.unwrap();
        let _ = own.subscribe_mailbox(mailbox.mailbox_key()).await;
    })
    .await;

    let opened = vec![MAILBOX_NOTIFY.to_owned()];
    assert_eq!(
        presence,
        Presence {
            opened,
            serves: None
        }
    );
}

/// The behaviours that a client must not run: they announce it.
#[derive(NetworkBehaviour)]
struct Announcing {
    identify: identify::Behaviour,
    ping: ping::Behaviour,
}

/// The control of the two tests above: a raw peer sees a client that runs identify and ping.
#[tokio::test]
async fn a_raw_peer_sees_the_streams_and_the_service_of_a_client_that_announces_itself() {
    let presence = presence_of(async |address: String| {
        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                tls::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|key| Announcing {
                identify: identify::Behaviour::new(identify::Config::new(
                    "test/1".to_owned(),
                    key.public(),
                )),
                ping: ping::Behaviour::default(),
            })
            .unwrap()
            .with_swarm_config(|config| config.with_idle_connection_timeout(WAIT))
            .build();
        swarm.dial(address.parse::<Multiaddr>().unwrap()).unwrap();
        loop {
            swarm.select_next_some().await;
        }
    })
    .await;

    let opened = vec![IDENTIFY.to_owned(), PING.to_owned()];
    let serves = Some(IDENTIFY);
    assert_eq!(presence, Presence { opened, serves });
}
