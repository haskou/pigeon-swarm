// SPDX-License-Identifier: AGPL-3.0-only
//! The request that names the network of a connection: the first one, once.

use std::time::Duration;

use libp2p::PeerId;
use pigeon_net::directory::codec::protocol;
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind},
    mailbox_v1::{
        ChallengeRequest, ErrorCode as MailboxError, Put, Request, Response, notify::NotifyKind,
    },
};

use super::support::{
    ABSENT, NOW_MS, ONE, TWO, admitted_register, client_in, connected_in, flags, id, node,
    with_tokens,
};
use crate::common::{
    TestClient, WAIT,
    fixture::next_node_identity,
    intro_node::{IntroNode, ServedIntro},
    mailbox_owner::{Owner, register_request},
    notify_client::{Read, connected},
    raw_streams::{RawClient, exchange},
};

/// Long enough for a node that closes a connection to have done it.
const SETTLE: Duration = Duration::from_millis(300);

fn open(network: &str) -> DirectoryRequest {
    DirectoryRequest::OpenNetwork {
        network_id: id(network),
    }
}

fn fetch() -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind: RecordKind::Profile,
        account_id: [1; 32],
    }
}

/// `OpenNetwork` now, which the node answers by closing the connection.
async fn is_closed_by_open(client: &mut TestClient, peer: PeerId) {
    assert!(client.directory_request(peer, open(ONE)).await.is_err());
    assert!(!client.stays_connected(peer, SETTLE).await);
}

async fn public_client(served: &ServedIntro) -> (TestClient, PeerId) {
    client_in(served, "public").await
}

#[tokio::test]
async fn a_served_and_an_absent_network_open_with_the_same_answer_and_stay_open() {
    let served = node().serve().await;
    for network in [ONE, TWO, ABSENT] {
        // It asserts the answer.
        let (mut client, peer) = client_in(&served, network).await;
        assert!(client.stays_connected(peer, SETTLE).await, "{network}");
        assert!(client.directory_request(peer, fetch()).await.is_ok());
    }
}

/// A write that another node hands on may be older than the one of a client.
#[tokio::test]
async fn a_listed_peer_hands_on_writes_in_the_public_network_only() {
    let identity = next_node_identity();
    let peer = format!("/ip4/127.0.0.1/tcp/1/p2p/{}", identity.peer_id());
    let mut flags = flags();
    flags.extend(["--peer".to_owned(), peer]);
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    let served = with_tokens(IntroNode::new(&flags), 1).serve().await;
    let owner = Owner::new();
    for (network, register) in [
        ("public", Some(register_request(&owner.record(1)))),
        (ONE, Some(admitted_register(&served.node, ONE, &owner))),
        (ABSENT, None),
    ] {
        let peer = TestClient::node(&identity);
        let (mut peer, node) = connected_in(peer, &served, network).await;
        if let Some(register) = register {
            let answer = peer.request_v1(node, register).await.unwrap();
            assert_eq!(answer, Response::Register, "{network}");
        }
        let handed_on = Request::Put(Put {
            replica: true,
            ..owner.put(b"a blob", NOW_MS - 3_600_000)
        });
        let answer = peer.request_v1(node, handed_on).await.unwrap();
        let expected = match network {
            "public" => Response::Put,
            _ => Response::Error(MailboxError::Invalid),
        };
        assert_eq!(answer, expected, "{network}");
    }
}

#[tokio::test]
async fn a_connection_that_already_asked_something_cannot_name_a_network() {
    let served = node().serve().await;

    let (mut client, peer) = public_client(&served).await;
    client.directory_request(peer, fetch()).await.unwrap();
    is_closed_by_open(&mut client, peer).await;

    let (mut client, peer) = public_client(&served).await;
    let challenge = ChallengeRequest::MailboxRead(Owner::new().id());
    client
        .request_v1(peer, Request::Challenge(challenge))
        .await
        .unwrap();
    is_closed_by_open(&mut client, peer).await;

    for kind in [NotifyKind::Mailbox, NotifyKind::Intro] {
        let (mut client, peer) = public_client(&served).await;
        let mut stream = client.open_unsubscribed(peer, kind).await;
        stream.nonce(&mut client).await;
        is_closed_by_open(&mut client, peer).await;
    }
}

/// The sets of the private networks are there, and still no protocol that the operator
/// left out answers from them.
#[tokio::test]
async fn a_protocol_that_the_node_does_not_serve_has_no_answer_in_a_private_network() {
    let node_without_directory = node();
    let mailbox = node_without_directory.mailbox.clone();
    let served = node_without_directory
        .serve_only(|node| node.serving_mailbox_v1(mailbox))
        .await;
    let (mut client, peer) = connected(&served).await;
    for request in [open(ONE), fetch()] {
        assert!(client.directory_request(peer, request).await.is_err());
    }

    let node_without_mailboxes = node();
    let directory = node_without_mailboxes.directory.service();
    let served = node_without_mailboxes
        .serve_only(|node| node.serving_directory(directory))
        .await;
    let (mut client, peer) = client_in(&served, ONE).await;
    for kind in NotifyKind::ALL {
        let mut stream = client.open_unsubscribed(peer, kind).await;
        assert_eq!(stream.read(&mut client, WAIT).await, Read::End, "{kind:?}");
    }
}

#[tokio::test]
async fn a_connection_names_its_network_once() {
    let served = node().serve().await;
    for network in [ONE, ABSENT] {
        let (mut client, peer) = client_in(&served, network).await;
        is_closed_by_open(&mut client, peer).await;
    }
}

#[tokio::test]
async fn a_refused_network_is_answered_and_its_connection_closed() {
    let served = node().serve().await;
    // Field 9 with one field 1 of `length` bytes.
    let named = |id: &[u8]| {
        let mut body = vec![0x0a];
        prost_length(&mut body, id.len());
        body.extend_from_slice(id);
        let mut request = vec![0x4a];
        prost_length(&mut request, body.len());
        request.extend(body);
        request
    };
    let refused = DirectoryResponse::error(ErrorCode::Invalid)
        .encode()
        .unwrap();
    let opened = DirectoryResponse::OpenNetwork.encode().unwrap();
    for (request, answer) in [
        (named(&[b'n'; 255]), &opened),
        (named(&[b'n'; 256]), &refused),
        (named(b"public"), &refused),
        (named(b""), &refused),
        (vec![0x4a, 0], &refused),
    ] {
        let mut client = RawClient::connect_tcp(&served.addr).await;
        let stream = client.open().await.unwrap();
        let said = exchange(stream, &protocol(), &request).await.unwrap();
        assert_eq!(&said, answer, "{} bytes", request.len());
        let within = if answer == &refused { WAIT } else { SETTLE };
        assert_eq!(client.closed_within(within).await, answer == &refused);
    }
}

/// Appends `length` as protobuf writes a length.
fn prost_length(bytes: &mut Vec<u8>, length: usize) {
    match u8::try_from(length) {
        Ok(short @ 0..0x80) => bytes.push(short),
        _ => bytes.extend([
            u8::try_from(length & 0x7f).unwrap() | 0x80,
            u8::try_from(length >> 7).unwrap(),
        ]),
    }
}
