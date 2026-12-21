// SPDX-License-Identifier: AGPL-3.0-only
//! The version floor of the client (ADR 0012 section 10.2, row V10, and section 10.3).
//!
//! A release serves one id per protocol, so no product protocol has two versions to choose from.
//! These tests use a pair that exists only here, `/pigeon-test/probe/0` and
//! `/pigeon-test/probe/1`, served by a real `libp2p` node over TCP and dialled through the same
//! `Connection` that dials the mailbox and the directory protocols: the offer of ids, the floor
//! under them and the refusal that names the protocol and the floor are the code of the product.
//! The node answers a request with the id it negotiated, so a test reads the chosen version from
//! the response.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{io, time::Duration};

use libp2p::{
    Multiaddr, StreamProtocol, SwarmBuilder,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt as _},
    noise,
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
    tcp, yamux,
};
use pigeon_libp2p_client::{
    directory_node::Libp2pDirectoryNode,
    libp2p_node::{ClassU, Libp2pNode},
    offer::{FloorRefusal, NotifyFloors, ProtocolOffer},
    resolve::Admission,
    transport::Connection,
};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    error::TransportError,
    port::{NotifyError, OwnMailboxNode as _},
};

use crate::support::{TestProfile, networks::network};

const PROBE_NAME: &str = "probe";
/// More than any id or request of this test.
const READ_CAP: u64 = 256;

fn probe_id(version: u32) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/pigeon-test/probe/{version}")).unwrap()
}

/// The ids that a client speaks, as an offer above `floor`.
fn offer(speaks: &[u32], floor: u32) -> ProtocolOffer {
    let speaks = speaks.iter().map(|version| (*version, probe_id(*version)));
    ProtocolOffer::new(PROBE_NAME, speaks, floor).unwrap()
}

/// The codec of the probe: a request is some bytes, and the response is the text of the id that the
/// node negotiated, so the client learns which version it got.
#[derive(Clone, Default)]
struct ProbeCodec;

async fn read_all<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io.take(READ_CAP).read_to_end(&mut bytes).await?;
    Ok(bytes)
}

async fn write_all<T: AsyncWrite + Unpin + Send>(io: &mut T, bytes: &[u8]) -> io::Result<()> {
    io.write_all(bytes).await?;
    io.close().await
}

impl request_response::Codec for ProbeCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        read_all(io).await
    }

    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        read_all(io).await
    }

    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _protocol: &StreamProtocol,
        io: &mut T,
        request: Vec<u8>,
    ) -> io::Result<()> {
        write_all(io, &request).await
    }

    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        _response: Vec<u8>,
    ) -> io::Result<()> {
        write_all(io, protocol.as_ref().as_bytes()).await
    }
}

/// A node on a loopback TCP port that serves the probe versions `serves`, answering every request;
/// its address ends in its peer id.
async fn probe_node(serves: &[u32]) -> String {
    let protocols: Vec<_> = serves
        .iter()
        .map(|version| (probe_id(*version), ProtocolSupport::Inbound))
        .collect();
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| {
            request_response::Behaviour::<ProbeCodec>::new(
                protocols,
                request_response::Config::default(),
            )
        })
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse::<Multiaddr>().unwrap())
        .unwrap();
    let local = *swarm.local_peer_id();
    let listen = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            break address;
        }
    };
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::Behaviour(request_response::Event::Message {
                message: request_response::Message::Request { channel, .. },
                ..
            }) = swarm.select_next_some().await
            {
                let _ = swarm.behaviour_mut().send_response(channel, Vec::new());
            }
        }
    });
    format!("{listen}/p2p/{local}")
}

/// The id that the node negotiated for one request of a client with `offer`.
async fn negotiated(address: &str, offer: ProtocolOffer) -> Result<String, TransportError> {
    // The probe node is one that the test started: the typed admission.
    let mut connection = Connection::<ProbeCodec>::open(address, offer, Admission::Typed).await?;
    let answer = connection.request(b"probe".to_vec()).await?;
    Ok(String::from_utf8(answer).unwrap())
}

#[tokio::test]
async fn a_client_with_floor_one_refuses_a_node_that_serves_only_version_zero_and_says_why() {
    let address = probe_node(&[0]).await;

    let error = negotiated(&address, offer(&[0, 1], 1)).await.unwrap_err();

    let TransportError::Request(cause) = &error else {
        panic!("a node that serves nothing at the floor fails the request: {error:?}");
    };
    assert_eq!(
        cause.inner().downcast_ref::<FloorRefusal>(),
        Some(&FloorRefusal::NodeBelowFloor {
            protocol: PROBE_NAME,
            floor: 1
        })
    );
    assert_eq!(
        cause.to_string(),
        "the node serves no version of the probe protocol at or above the floor 1"
    );
}

#[tokio::test]
async fn the_same_dial_with_floor_zero_works_and_gets_version_zero() {
    let address = probe_node(&[0]).await;

    let chosen = negotiated(&address, offer(&[0, 1], 0)).await.unwrap();

    assert_eq!(chosen, "/pigeon-test/probe/0");
}

#[tokio::test]
async fn a_node_that_serves_both_versions_gives_a_client_that_speaks_both_version_one() {
    let address = probe_node(&[0, 1]).await;

    let chosen = negotiated(&address, offer(&[0, 1], 0)).await.unwrap();

    assert_eq!(chosen, "/pigeon-test/probe/1");
}

#[tokio::test]
async fn a_client_that_speaks_only_version_zero_gets_version_zero_from_a_node_that_serves_both() {
    let address = probe_node(&[0, 1]).await;

    let chosen = negotiated(&address, offer(&[0], 0)).await.unwrap();

    assert_eq!(chosen, "/pigeon-test/probe/0");
}

#[tokio::test]
async fn a_floor_above_the_version_of_the_release_is_refused_before_any_dial() {
    // The address is not dialled: the offer is made first.
    let address = "/ip4/127.0.0.1/tcp/1";

    let mailbox = Libp2pNode::<ClassU>::connect_with_floors(
        address,
        2,
        NotifyFloors::newest(),
        Admission::Typed,
    )
    .await
    .err();
    let directory = Libp2pDirectoryNode::connect_with_floor(address, 1, Admission::Typed)
        .await
        .err();

    for (error, protocol, floor) in [(mailbox, "mailbox", 2), (directory, "directory", 1)] {
        let Some(TransportError::Connect(cause)) = error else {
            panic!("a floor above the release is a refused connection");
        };
        assert_eq!(
            cause.inner().downcast_ref::<FloorRefusal>(),
            Some(&FloorRefusal::NoVersionAtFloor { protocol, floor })
        );
    }
}

#[tokio::test]
async fn a_notify_stream_is_dialled_at_the_floor_and_refused_above_the_release() {
    // The node serves no notify protocol, so a stream that is dialled comes back unsupported,
    // and one that the floor refuses is never dialled at all.
    let address = probe_node(&[0]).await;
    let profile = TestProfile::new();
    let mailbox = profile
        .create_mailbox_for_test(&network(), &SystemClock)
        .unwrap();
    let mut at_floor = Libp2pNode::<ClassU>::connect_with_floors(
        &address,
        1,
        NotifyFloors::new(1, 1),
        Admission::Typed,
    )
    .await
    .unwrap();
    let mut above = Libp2pNode::<ClassU>::connect_with_floors(
        &address,
        1,
        NotifyFloors::new(2, 1),
        Admission::Typed,
    )
    .await
    .unwrap();

    let dialled = at_floor.subscribe_mailbox(mailbox.mailbox_key()).await;
    let refused = above.subscribe_mailbox(mailbox.mailbox_key()).await;

    assert_eq!(dialled, Err(NotifyError::Unsupported));
    let Err(NotifyError::Failed(TransportError::Connect(cause))) = refused else {
        panic!("a floor above the release refuses the stream: {refused:?}");
    };
    assert_eq!(
        cause.inner().downcast_ref::<FloorRefusal>(),
        Some(&FloorRefusal::NoVersionAtFloor {
            protocol: "mailbox-notify",
            floor: 2
        })
    );
}
