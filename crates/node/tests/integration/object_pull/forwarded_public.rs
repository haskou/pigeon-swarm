// SPDX-License-Identifier: AGPL-3.0-only
//! With three real nodes on the public network: one that nobody can dial, one that is its relay
//! and may forward, and one that orders a pull from the first by its address behind the relay
//! (ADR 0040 sections 2.1 and 2.10). No byte of an object goes over the relay itself.
//!
//! All nodes are on loopback addresses, where no forwarder is ever dialed. So the node that
//! orders is connected to the relay already, and its order names the relay at another address.

use std::{fs, time::Duration};

use libp2p::{Multiaddr, PeerId, futures::AsyncReadExt as _, multiaddr::Protocol};
use pigeon_net::forwarding::ask_hop;
use pigeon_proto::{
    member_forwarding::{HopCode, HopFrame, HopKind, PROTOCOL_NAME},
    object_manifest::ObjectRoot,
};
use tokio::time::Instant;

use super::support::{pull, pulled, said, second, text};
use crate::{
    block_download::through_a_node::{Wire, request, status},
    block_serving::{Data, OBJECT_BYTES, STORE, node_class, object},
    common::{
        NodeProcess, WAIT,
        circuit::FreeRelay,
        fixture::{Fixture, provision_third},
        peer_of,
        proof_peer::{FAST_34, FAST_77, FAST_153, negotiate},
        raw_streams::RawClient,
    },
};

/// The address at which others reach the relay, as its operator says and an order names it.
const RELAY_ADDRESS: &str = "/ip4/203.0.114.7/tcp/4001";
const RELAY: [&str; 4] = ["--relay-server", "true", "--public-address", RELAY_ADDRESS];
pub(super) const FORWARDS: [&str; 2] = ["--member-forwarding", "true"];
/// A node takes a forwarder at an internal address only with this option.
const DIALS_INTERNAL: [&str; 1] = ["--allow-internal-addresses"];
const STATUS: [&str; 2] = ["--status-interval-secs", "1"];
/// Two nodes that meet through a relay need less than this, and one block is more. A relay may
/// be set to carry no more than this on a circuit.
const MEETING: u64 = 48 * 1024;
/// Two writes of the status file.
const TWO_WRITES: Duration = Duration::from_millis(2_500);

/// One node of a test.
pub(super) struct Place {
    /// Before `data`: fields drop in this order, and a node that still runs writes into its folder.
    pub(super) node: NodeProcess,
    pub(super) data: Data,
    pub(super) address: Multiaddr,
}

impl Place {
    /// A node on `data`.
    fn start(data: Data, options: &[&str]) -> Self {
        let (node, address) = data.serve(&[&STATUS[..], options].concat());
        Self {
            node,
            data,
            address,
        }
    }

    fn id(&self) -> PeerId {
        peer_of(&self.address)
    }

    async fn count(&self, name: &str, least: u64) -> u64 {
        let value = status(self.data.0.path(), name, least).await;
        value.expect("a status file")
    }

    /// The count `name`, once the node wrote what happened so far.
    async fn settled(&self, name: &str) -> u64 {
        tokio::time::sleep(TWO_WRITES).await;
        self.count(name, 0).await
    }
}

/// The relay, and the node behind it, which holds an object and a place at the relay.
pub(super) struct Behind {
    pub(super) relay: Place,
    pub(super) holder: Place,
    pub(super) root: ObjectRoot,
}

impl Behind {
    /// Starts both, the relay and the holder with `more` options each.
    pub(super) async fn start(relay: &[&str], holder: &[&str]) -> Self {
        let third = Data::new();
        provision_third(third.0.path());
        let relay = Place::start(third, &[&RELAY[..], relay].concat());
        let data = Data::new();
        let root = data.import(1, false);
        let at_the_relay = relay.address.to_string();
        let options = [&STORE[..], &["--peer", &at_the_relay], holder].concat();
        let holder = Place::start(data, &options);
        found_behind(&holder.address, relay.id()).await;
        Self {
            relay,
            holder,
            root,
        }
    }

    /// A node that orders pulls, with `more` options and a connection to the relay.
    async fn asker(&self, more: &[&str]) -> Place {
        let at_the_relay = self.relay.address.to_string();
        let options = [&STORE[..], &["--peer", &at_the_relay], more].concat();
        let asker = Place::start(second(), &options);
        let connected = asker.count("authenticated_peers", 1).await;
        assert!(connected > 0, "no connection to the relay");
        asker
    }

    /// Orders the object for `asker` from the address of the holder.
    async fn pull_to(&self, asker: &Place) -> (Option<i32>, String) {
        let address = behind(RELAY_ADDRESS, self.relay.id());
        said(&pull(&asker.data, self.root, &address).await)
    }

    /// The relayed bytes at the relay, the holder and `asker`, once all three wrote them.
    async fn relayed(&self, asker: &Place) -> [u64; 3] {
        let name = "relay_bytes";
        let first = self.relay.settled(name).await;
        [
            first,
            self.holder.count(name, 0).await,
            asker.count(name, 0).await,
        ]
    }

    /// Says that the holder and `asker` met through the relay, and that it carried nothing more
    /// for them.
    async fn assert_only_met(&self, asker: &Place) {
        let relayed = self.relayed(asker).await;
        let is_a_meeting = relayed.iter().all(|bytes| (1..MEETING).contains(bytes));
        assert!(is_a_meeting, "relayed bytes: {relayed:?}");
    }
}

/// The address of the holder behind `relay` at `address`.
fn behind(address: &str, relay: PeerId) -> String {
    let holder = Fixture::A.peer_id();
    format!("{address}/p2p/{relay}/p2p-circuit/p2p/{holder}")
}

/// Waits until the node at `address` says that it is found behind `relay`. Gives the connection
/// on which it said so.
async fn found_behind(address: &Multiaddr, relay: PeerId) -> RawClient {
    let client = node_class(address, &FAST_34).await;
    let place = Multiaddr::empty()
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit)
        .to_vec();
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        let stream = negotiate(client.open().await.unwrap(), "/ipfs/id/1.0.0").await;
        let mut told = Vec::new();
        stream.unwrap().read_to_end(&mut told).await.unwrap();
        if told.windows(place.len()).any(|part| part == place) {
            return client;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("the node has no place at the relay");
}

fn unavailable() -> (Option<i32>, String) {
    (Some(1), "error=ObjectUnavailable\n".to_owned())
}

/// The two try to connect directly first, over the relay. The relay counts what it carries for
/// that, and apart from it what it forwards: the whole object is there.
#[tokio::test]
async fn a_forwarded_pull_is_equal_and_the_relay_carries_only_the_meeting() {
    let there = Behind::start(&FORWARDS, &[]).await;
    let here = there.asker(&[]).await;

    let output = there.pull_to(&here).await;

    assert_eq!(output, pulled(there.root));
    let kept = fs::read(here.data.blocks_file(&there.root)).unwrap();
    assert!(kept == object(1), "other bytes");
    let object = OBJECT_BYTES as u64;
    let forwarded = there.relay.count("forwarded_bytes", object).await;
    assert!(forwarded >= object, "{forwarded} bytes forwarded");
    there.assert_only_met(&here).await;
    // Neither end writes who asked whom for what.
    for (name, mut place, other) in [
        ("holder", there.holder, Fixture::B),
        ("asker", here, Fixture::A),
    ] {
        let (stdout, stderr) = place.node.stop_and_collect_output();
        for secret in [other.peer_id().to_string(), text(there.root)] {
            let is_told = [&stdout, &stderr].iter().any(|log| log.contains(&secret));
            assert!(!is_told, "{secret} in the log of the {name}");
        }
    }
}

#[tokio::test]
async fn with_forwarding_off_the_pull_ends_in_object_unavailable() {
    let there = Behind::start(&[], &[]).await;
    let here = there.asker(&[]).await;

    let output = there.pull_to(&here).await;

    assert_eq!(output, unavailable());
    let refused = there.relay.count("forwarding_refused", 1).await;
    assert!(refused >= 1, "the relay was not asked for a path");
    there.assert_only_met(&here).await;
    assert_eq!(there.relay.count("forwarded_bytes", 0).await, 0);
}

/// The asker names the holder as a peer too, so the two have met through the relay.
#[tokio::test]
async fn a_circuit_address_gives_a_path_and_never_a_stream_on_the_relayed_connection() {
    let there = Behind::start(&FORWARDS, &[]).await;
    let mut at_the_relay = there.relay.address.clone();
    at_the_relay.pop();
    let address = behind(&at_the_relay.to_string(), there.relay.id());
    let here = there.asker(&["--peer", &address]).await;
    assert!(here.count("relay_bytes", 1).await > 0, "they did not meet");
    let mut before = [0; 3];
    let mut is_over = false;
    // Until the meeting is over: the counts stay the same for two writes of the status.
    for _ in 0..10 {
        let now = there.relayed(&here).await;
        is_over = now == before;
        if is_over {
            break;
        }
        before = now;
    }
    assert!(is_over, "the meeting does not end: {before:?}");

    let output = there.pull_to(&here).await;

    assert_eq!(output, pulled(there.root));
    // They met a moment ago, so the pull asks for no second meeting.
    assert_eq!(there.relayed(&here).await, before);
}

/// The connection to the relay is there, and still no other name than its own leads to it.
#[tokio::test]
async fn a_forwarder_is_the_peer_that_the_address_names_and_no_other() {
    let there = Behind::start(&FORWARDS, &[]).await;
    let here = there.asker(&DIALS_INTERNAL).await;
    let other = FAST_153.keypair().public().to_peer_id();
    // Nobody answers there.
    let named_wrong = behind("/ip4/10.0.0.7/tcp/4001", other);

    let output = pull(&here.data, there.root, &named_wrong).await;
    assert_eq!(said(&output), unavailable(), "{output:?}");
    assert_eq!(there.relay.settled("forwarded_bytes").await, 0);

    assert_eq!(there.pull_to(&here).await, pulled(there.root));
}

/// The node has a connection to the relay all the time, so what differs is only the address
/// at which the order names it.
#[tokio::test]
async fn a_relay_is_a_forwarder_only_at_an_address_that_a_pull_may_dial() {
    const INTERNAL: &str = "/ip4/10.0.0.7/tcp/4001";
    let there = Behind::start(&FORWARDS, &[]).await;
    let relay = there.relay.id();
    let careful = there.asker(&[]).await;

    let output = pull(&careful.data, there.root, &behind(INTERNAL, relay)).await;
    assert_eq!(said(&output), unavailable(), "{output:?}");
    assert_eq!(there.relay.settled("forwarded_bytes").await, 0);
    drop(careful);

    let here = there.asker(&DIALS_INTERNAL).await;
    let output = pull(&here.data, there.root, &behind(INTERNAL, relay)).await;
    assert_eq!(said(&output), pulled(there.root), "{output:?}");
}

/// A forwarder may close its connection and come back with a new one. Only the connection that
/// carries the reservation of the holder brings it paths.
#[tokio::test]
async fn a_delivery_from_the_relay_on_another_connection_is_no_path() {
    let relay = FreeRelay::start(1, &FAST_77, false).await;
    let at_the_relay = relay.address.to_string();
    let options = [&STORE[..], &["--peer", &at_the_relay]].concat();
    let holder = Place::start(Data::new(), &options);
    let stranger = found_behind(&holder.address, relay.id).await;
    let of_the_relay = node_class(&holder.address, &FAST_77).await;

    let delivery = HopFrame {
        kind: HopKind::Delivery,
        ..request(FAST_153.keypair().public().to_peer_id())
    };
    for (name, connection) in [("stranger", stranger), ("relay", of_the_relay)] {
        let stream = negotiate(connection.open().await.unwrap(), PROTOCOL_NAME).await;
        let answer = ask_hop(&mut Wire(stream.unwrap()), &delivery, WAIT).await;
        assert!(
            matches!(answer, Ok(HopCode::ForwardingOff)),
            "{name}: {answer:?}"
        );
    }
}
