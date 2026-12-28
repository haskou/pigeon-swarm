// SPDX-License-Identifier: AGPL-3.0-only
//! What a node serves at the end of a forwarded path on the public network, and who pays for it
//! (ADR 0009 section 2.10, ADR 0040 section 2.4). The test is the requester.

use std::time::Duration;

use libp2p::{
    PeerId,
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
};
use pigeon_net::forwarding::{InnerEnd, InnerError, InnerStream, PathJudge, ask_hop};
use pigeon_proto::{
    block_protocol::BlockRequest,
    member_forwarding::{HopCode, InnerProtocol, PROTOCOL_NAME},
    object_manifest::ObjectRoot,
};

use super::forwarded_public::{Behind, FORWARDS};
use crate::{
    block_download::through_a_node::{Wire, request},
    block_serving::{blocks_stream, node_class},
    common::{
        WAIT,
        fixture::Fixture,
        proof_peer::{FAST_34, FAST_77, FAST_153, FAST_252, FastKey, negotiate},
        raw_streams::RawClient,
    },
};

/// The smallest day of a node is 1 GiB. An eighth of it is the share of one peer, and another
/// one the share of all forwarded paths; a request counts as 64 KiB or more.
const SMALL_DAY: [&str; 2] = ["--data-plane-serve-gib-per-day", "1"];
const REQUESTS_OF_A_SHARE: usize = 2_048;

const BUSY: u8 = 0x01;
const UNAVAILABLE: u8 = 0x03;

/// The gate of the requester: the holder with its own proof.
struct TheHolder;

impl PathJudge for TheHolder {
    fn admits_key(&self, _: &PeerId) -> bool {
        true
    }

    fn admits(&self, peer: &PeerId, proof: Option<&[u8; 9]>) -> bool {
        *peer == Fixture::A.peer_id() && proof == Some(&Fixture::A.floor_proof())
    }
}

/// A path to the holder as the peer `key`, which says `proof` inside it, with the connection
/// that carries it.
async fn path(
    there: &Behind,
    key: &FastKey,
    proof: [u8; 9],
) -> (RawClient, Result<InnerStream<Wire>, InnerError>) {
    let client = node_class(&there.relay.address, key).await;
    let holder = Fixture::A.peer_id();
    let mut hop = None;
    // The relay has one path at a time for one source prefix and one target: the path before
    // this one may still end.
    for _ in 0..3 {
        let stream = negotiate(client.open().await.unwrap(), PROTOCOL_NAME).await;
        let mut stream = Wire(stream.unwrap());
        match ask_hop(&mut stream, &request(holder), WAIT).await.unwrap() {
            HopCode::Ok => {
                hop = Some(stream);
                break;
            }
            HopCode::Busy => tokio::time::sleep(Duration::from_secs(1)).await,
            refused => panic!("no path to the holder: {refused:?}"),
        }
    }
    let hop = hop.expect("the relay stays busy");
    let end = InnerEnd::new(&key.keypair(), Some(proof), WAIT).unwrap();
    let inner = InnerProtocol::Blocks;
    let opened = end.request(hop, &holder, inner, &TheHolder).await;
    (client, opened)
}

/// Asks for an object that nobody has: the code of the answer.
async fn ask<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> u8 {
    let request = BlockRequest::Manifest(ObjectRoot::new([0x5a; 32]));
    let mut code = [0xff];
    let asking = async {
        stream.write_all(&request.encode()).await?;
        stream.flush().await?;
        stream.read_exact(&mut code).await
    };
    let answered = tokio::time::timeout(WAIT, asking).await;
    answered.expect("no answer").expect("the stream ended");
    code[0]
}

/// What the holder answers to `key` on a connection of its own.
async fn ask_directly(there: &Behind, key: &FastKey) -> u8 {
    let client = node_class(&there.holder.address, key).await;
    ask(&mut blocks_stream(&client).await).await
}

#[tokio::test]
async fn a_path_is_served_as_forwarded_with_the_proven_peer() {
    let there = Behind::start(&FORWARDS, &SMALL_DAY).await;
    let (client, opened) = path(&there, &FAST_77, FAST_77.floor_proof()).await;
    let mut first = opened.expect("an inner channel");

    for number in 0..REQUESTS_OF_A_SHARE {
        assert_eq!(ask(&mut first).await, UNAVAILABLE, "request {number}");
    }
    assert_eq!(ask(&mut first).await, BUSY, "over the share");
    drop((first, client));

    // The proven peer paid, on whatever way it comes.
    assert_eq!(ask_directly(&there, &FAST_77).await, BUSY, "the peer");
    // Every path paid with it, whoever asks on it.
    let (_client, opened) = path(&there, &FAST_153, FAST_153.floor_proof()).await;
    let mut second = opened.expect("an inner channel");
    assert_eq!(ask(&mut second).await, BUSY, "another path");
    // The forwarder and its source prefix, which is the one of this peer too, paid nothing.
    let other = ask_directly(&there, &FAST_34).await;
    assert_eq!(other, UNAVAILABLE, "the prefix of the forwarder");
}

/// The relay admitted the peer with its good proof. The holder asks for one of its own.
#[tokio::test]
async fn a_requester_whose_proof_is_below_the_floor_gets_no_channel() {
    let there = Behind::start(&FORWARDS, &[]).await;

    let (client, refused) = path(&there, &FAST_252, FAST_252.below_floor_proof()).await;
    assert!(refused.is_err(), "a channel without a proof");
    drop((client, refused));

    let (_client, taken) = path(&there, &FAST_252, FAST_252.floor_proof()).await;
    assert!(taken.is_ok(), "control: {taken:?}");
}
