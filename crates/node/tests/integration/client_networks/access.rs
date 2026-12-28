// SPDX-License-Identifier: AGPL-3.0-only
//! A device proves its account on a connection to a private network (ADR 0039): what the
//! proof opens, for how long, and what everybody else hears.

use std::time::{Duration, Instant};

use pigeon_node::{directory::DIRECTORY_DB_FILE, networks::PRIVATE_REFUSAL_FLOOR};
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind},
    mailbox_v1::{
        ErrorCode as MailboxError, Response,
        notify::{NotifyKind, SubscribeStatus},
    },
};
use rusqlite::Connection;

use super::{
    requests::{Asker, Said},
    support::{
        ABSENT, ONE, TWO, access_challenge, access_proof, answer, client_in, empty_folder,
        fill_account, filling_directory, folder, id, node, opens, prove, proven_in, publish,
        register_in, rows_in,
    },
};
use crate::common::{
    TestClient, WAIT,
    intro_node::{IntroNode, ServedIntro, reserve_request},
    mailbox_owner::Owner,
    notify_client::{Read, intro_stream},
    records::{Account, Device},
};

/// Long enough for a node that closes a connection to have done it.
const SETTLE: Duration = Duration::from_millis(300);
/// The kinds of request that a member is granted and a stranger is not, by the numbers
/// of [`Asker`]: the directory, the intro queues and the intro stream.
const MEMBER_KINDS: [usize; 19] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 18, 19, 20, 21, 22, 29,
];

fn fetch(account: &Account) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind: RecordKind::IdentityDoc,
        account_id: account.account_id_bytes(),
    }
}

fn not_found() -> DirectoryResponse {
    DirectoryResponse::error(ErrorCode::NotFound)
}

/// A node on which `account` with `device` is a member of [`ONE`] and of [`TWO`].
fn node_with(account: &Account, device: &Device) -> IntroNode {
    let mut node = node();
    for network in [ONE, TWO] {
        fill_account(&node, network, account, device);
    }
    node.networks = None;
    node.with_networks()
}

/// Every request of `device` of `account` about itself in `network`, on connections
/// that prove it.
fn asker<'a>(
    served: &'a ServedIntro,
    network: &'a str,
    (account, device): (&'a Account, &'a Device),
    mailbox: &'a Owner,
) -> Asker<'a> {
    Asker {
        served,
        scope: network,
        network,
        account,
        device,
        mailbox,
        version: 2,
        holds_keys: true,
    }
}

fn is_refused(said: &Said) -> bool {
    let directory = DirectoryResponse::decode(&said.bytes);
    let mailbox = Response::decode(&said.bytes);
    match said.kind {
        0..=12 => matches!(directory, Ok(DirectoryResponse::Error { .. })),
        28 | 29 => said.bytes != [SubscribeStatus::Accepted as u8],
        _ => matches!(mailbox, Ok(Response::Error(_))),
    }
}

/// The client of `served` asks for the document of `account`.
async fn fetched(client: &mut TestClient, served: &ServedIntro, account: &Account) -> Heard {
    let start = Instant::now();
    let answer = client.directory_request(served.node.peer, fetch(account));
    let answer = answer.await.unwrap();
    Heard {
        bytes: answer.encode().unwrap(),
        answer,
        took: start.elapsed(),
    }
}

struct Heard {
    answer: DirectoryResponse,
    bytes: Vec<u8>,
    took: Duration,
}

#[tokio::test]
async fn a_member_is_served_by_the_set_of_his_network_and_by_no_other() {
    let (account, device, owner) = (Account::alice(), Device::new(1), Owner::new());
    let served = node_with(&account, &device).serve().await;
    let other = rows_in(&folder(&served.node, TWO));
    let mine = rows_in(&folder(&served.node, ONE));
    let said = asker(&served, ONE, (&account, &device), &owner)
        .ask_all_proven()
        .await;
    for said in &said {
        let granted = MEMBER_KINDS.contains(&said.kind);
        assert!(!granted || !is_refused(said), "{said:?}");
    }
    assert_ne!(rows_in(&folder(&served.node, ONE)), mine, "his records");
    assert_eq!(rows_in(&folder(&served.node, TWO)), other);
    let empty = rows_in(&empty_folder(&served.node));
    assert!(
        empty.iter().all(|row| !row.contains("identity_docs")),
        "{empty:?}"
    );
}

#[tokio::test]
async fn a_proof_is_answered_with_the_networks_of_the_account_on_that_connection() {
    let (alice, bob, device) = (Account::alice(), Account::bob(), Device::new(1));
    let served = node_with(&alice, &device).serve().await;
    for (network, account, expected) in [
        ("public", &alice, opens(&[ONE, "public", TWO])),
        (ONE, &alice, opens(&[ONE])),
        (ABSENT, &alice, opens(&[])),
        ("public", &bob, opens(&["public"])),
        (ONE, &bob, opens(&[])),
    ] {
        let (mut client, peer) = client_in(&served, network).await;
        let start = Instant::now();
        let answer = prove(&mut client, peer, network, (account, &device)).await;
        assert_eq!(answer, expected, "{network}");
        assert!(
            start.elapsed() >= PRIVATE_REFUSAL_FLOOR,
            "{network} is early"
        );
        assert!(client.stays_connected(peer, SETTLE).await, "{network}");
    }
}

/// Everybody writes the networks of his own document: in the public set it says nothing
/// about a member.
#[tokio::test]
async fn a_public_document_that_lists_a_network_makes_nobody_a_member_of_it() {
    let (alice, bob, device) = (Account::alice(), Account::bob(), Device::new(1));
    let mut node = node();
    fill_account(&node, ONE, &alice, &device);
    let public = filling_directory(&node, "public");
    for request in [
        publish(RecordKind::IdentityDoc, bob.doc(1, &[ONE, "public"])),
        publish(RecordKind::DeviceList, bob.list(1, &device)),
    ] {
        let stored = answer(&public, request);
        assert_eq!(stored, DirectoryResponse::PublishRecord { version: 1 });
    }
    node.networks = None;
    let served = node.with_networks().serve().await;
    for (network, expected) in [("public", opens(&["public"])), (ONE, opens(&[]))] {
        let (mut client, peer) = client_in(&served, network).await;
        let answer = prove(&mut client, peer, network, (&bob, &device)).await;
        assert_eq!(answer, expected, "{network}");
        let heard = fetched(&mut client, &served, &alice).await;
        assert_eq!(heard.answer, not_found(), "{network}");
    }
}

#[tokio::test]
async fn a_failed_proof_an_unknown_account_and_an_absent_network_say_the_same_bytes() {
    let (alice, bob, device) = (Account::alice(), Account::bob(), Device::new(1));
    let (owner, stranger) = (Owner::new(), Device::new(1));
    let served = node_with(&alice, &device).serve().await;
    let mut heard = Vec::new();
    for (network, who) in [
        // His own key under the account id of a member, and an account nobody knows.
        (ONE, (&alice, &stranger)),
        (ONE, (&bob, &stranger)),
        (ABSENT, (&alice, &device)),
        (ABSENT, (&bob, &stranger)),
    ] {
        let (mut client, peer) = client_in(&served, network).await;
        assert_eq!(prove(&mut client, peer, network, who).await, opens(&[]));
        let asker = Asker {
            holds_keys: false,
            version: 1,
            ..asker(&served, network, who, &owner)
        };
        let said = asker.ask_all_proven().await;
        heard.push(said.into_iter().map(|said| {
            assert!(
                said.kind == super::requests::MAILBOX_CHALLENGE
                    || said.took >= PRIVATE_REFUSAL_FLOOR,
                "{said:?} is early"
            );
            (said.kind, said.bytes)
        }));
    }
    let heard: Vec<Vec<_>> = heard.into_iter().map(Iterator::collect).collect();
    for others in &heard[1..] {
        assert_eq!(others, &heard[0]);
    }
}

#[tokio::test]
async fn a_revoked_device_is_a_stranger_from_the_next_request_on() {
    let (account, first, second) = (Account::alice(), Device::new(1), Device::new(2));
    let mut node = node();
    fill_account(&node, ONE, &account, &first);
    let both = account.list_of(2, &[&first, &second]);
    answer(
        &filling_directory(&node, ONE),
        publish(RecordKind::DeviceList, both),
    );
    node.networks = None;
    let served = node.with_networks().serve().await;
    let (mut revoked, peer) = proven_in(&served, ONE, (&account, &second)).await;
    let (mut stays, _) = proven_in(&served, ONE, (&account, &first)).await;
    let record = fetched(&mut revoked, &served, &account).await.answer;
    assert!(
        matches!(record, DirectoryResponse::FetchRecord { .. }),
        "{record:?}"
    );
    // A connection of the device with a stream on its queue.
    let (mut listening, _) = proven_in(&served, ONE, (&account, &first)).await;
    let mut queue = intro_stream(&mut listening, peer, &account, &first, 1).await;
    assert_eq!(
        queue.status(&mut listening).await,
        Some(SubscribeStatus::Accepted)
    );

    let revoking = account.list_revoking(3, &[&first], &[&second]);
    let stored = stays
        .directory_request(peer, publish(RecordKind::DeviceList, revoking))
        .await;
    assert_eq!(
        stored.unwrap(),
        DirectoryResponse::PublishRecord { version: 3 }
    );

    let heard = fetched(&mut revoked, &served, &account).await;
    assert_eq!(heard.answer, not_found());
    assert!(heard.took >= PRIVATE_REFUSAL_FLOOR);
    let kept = fetched(&mut stays, &served, &account).await;
    assert!(matches!(kept.answer, DirectoryResponse::FetchRecord { .. }));
    assert!(
        !queue.ended_within(&mut listening, SETTLE).await,
        "of another device"
    );
}

#[tokio::test]
async fn an_account_that_leaves_is_a_stranger_from_the_next_request_on_and_its_stream_ends() {
    let (account, device) = (Account::alice(), Device::new(1));
    let served = node_with(&account, &device).serve().await;
    let (mut client, peer) = proven_in(&served, ONE, (&account, &device)).await;
    let (mut listening, _) = proven_in(&served, ONE, (&account, &device)).await;
    let mut queue = intro_stream(&mut listening, peer, &account, &device, 1).await;
    assert_eq!(
        queue.status(&mut listening).await,
        Some(SubscribeStatus::Accepted)
    );

    let leaves = publish(RecordKind::IdentityDoc, account.doc(2, &["public", TWO]));
    let stored = client.directory_request(peer, leaves).await;
    assert_eq!(
        stored.unwrap(),
        DirectoryResponse::PublishRecord { version: 2 }
    );

    assert_eq!(
        fetched(&mut client, &served, &account).await.answer,
        not_found()
    );
    let reserve = reserve_request(&account, 1);
    let (mut elsewhere, _) = client_in(&served, ABSENT).await;
    let absent = elsewhere.request_v1(peer, reserve).await;
    let reserve = reserve_request(&account, 1);
    assert_eq!(
        client.request_v1(peer, reserve).await.unwrap(),
        absent.unwrap()
    );
    assert!(queue.ended_within(&mut listening, WAIT).await, "the stream");
    let (mut again, _) = client_in(&served, ONE).await;
    let list = prove(&mut again, peer, ONE, (&account, &device)).await;
    assert_eq!(list, opens(&[]));
}

#[tokio::test]
async fn a_second_proof_closes_the_connection_after_a_good_and_after_a_bad_one() {
    let (account, device) = (Account::alice(), Device::new(1));
    let served = node_with(&account, &device).serve().await;
    for network in ["public", ONE, ABSENT] {
        for first in [&device, &Device::new(1)] {
            let (mut client, peer) = proven_in(&served, network, (&account, first)).await;
            assert!(client.stays_connected(peer, SETTLE).await);
            let nonce = access_challenge(&mut client, peer, &account).await;
            let who = (&account, &device);
            let second = access_proof(&client, peer, network, who, &nonce);
            let request = DirectoryRequest::ProveAccess(Box::new(second));
            assert!(client.directory_request(peer, request).await.is_err());
            assert!(!client.stays_connected(peer, SETTLE).await, "{network}");
        }
    }
}

#[tokio::test]
async fn a_proof_holds_for_its_own_connection_and_its_own_network() {
    let (account, device) = (Account::alice(), Device::new(1));
    let served = node_with(&account, &device).serve().await;
    let who = (&account, &device);
    proven_in(&served, ONE, who).await;
    let (mut other, _) = client_in(&served, ONE).await;
    assert_eq!(
        fetched(&mut other, &served, &account).await.answer,
        not_found()
    );

    for signed_for in ["public", TWO] {
        let (mut client, peer) = client_in(&served, ONE).await;
        let nonce = access_challenge(&mut client, peer, &account).await;
        let proof = access_proof(&client, peer, signed_for, who, &nonce);
        let request = DirectoryRequest::ProveAccess(Box::new(proof));
        let list = client.directory_request(peer, request).await.unwrap();
        assert_eq!(list, opens(&[]), "signed for {signed_for}");
        assert_eq!(
            fetched(&mut client, &served, &account).await.answer,
            not_found()
        );
    }
}

#[tokio::test]
async fn the_challenge_may_come_before_the_network_and_the_proof_may_not() {
    let (account, device) = (Account::alice(), Device::new(1));
    let served = node_with(&account, &device).serve().await;
    let open = DirectoryRequest::OpenNetwork {
        network_id: id(ONE),
    };
    let (mut client, peer) = client_in(&served, "public").await;
    let nonce = access_challenge(&mut client, peer, &account).await;
    let opened = client.directory_request(peer, open.clone()).await;
    assert_eq!(opened.unwrap(), DirectoryResponse::OpenNetwork);
    let proof = access_proof(&client, peer, ONE, (&account, &device), &nonce);
    let request = DirectoryRequest::ProveAccess(Box::new(proof));
    let list = client.directory_request(peer, request).await.unwrap();
    assert_eq!(list, opens(&[ONE]));

    let (mut client, peer) = proven_in(&served, "public", (&account, &device)).await;
    assert!(client.directory_request(peer, open).await.is_err());
    assert!(!client.stays_connected(peer, SETTLE).await);
}

/// The proof of a member changes nothing in the public network.
#[tokio::test]
async fn a_proof_on_a_public_connection_opens_no_private_network_on_it() {
    let (account, device) = (Account::alice(), Device::new(1));
    let served = node_with(&account, &device).serve().await;
    let (mut client, _) = proven_in(&served, "public", (&account, &device)).await;
    let heard = fetched(&mut client, &served, &account).await;
    assert_eq!(heard.answer, not_found());
}

#[tokio::test]
async fn a_member_hears_that_his_network_cannot_be_read_and_a_stranger_does_not() {
    let (account, device, stranger) = (Account::alice(), Device::new(1), Device::new(1));
    let served = node_with(&account, &device).serve().await;
    let (mut member, peer) = proven_in(&served, ONE, (&account, &device)).await;
    let (mut other, _) = proven_in(&served, ONE, (&account, &stranger)).await;
    let (mut absent, _) = proven_in(&served, ABSENT, (&account, &stranger)).await;
    let file = folder(&served.node, ONE).join(DIRECTORY_DB_FILE);
    let raw = Connection::open(file).unwrap();
    raw.execute_batch("ALTER TABLE admitted_identities RENAME TO away")
        .unwrap();

    let heard = fetched(&mut member, &served, &account).await;
    assert_eq!(heard.answer, DirectoryResponse::error(ErrorCode::Internal));
    assert!(heard.took >= PRIVATE_REFUSAL_FLOOR);
    let reserve = reserve_request(&account, 1);
    let answer = member.request_v1(peer, reserve).await.unwrap();
    assert_eq!(answer, Response::Error(MailboxError::Internal));
    let nobody = fetched(&mut absent, &served, &account).await.bytes;
    assert_eq!(fetched(&mut other, &served, &account).await.bytes, nobody);

    let (mut client, _) = client_in(&served, "public").await;
    let list = prove(&mut client, peer, "public", (&account, &device)).await;
    let expected = DirectoryResponse::ProveAccess {
        networks: vec![id("public"), id(TWO)],
        incomplete: true,
    };
    assert_eq!(list, expected);
    let (mut client, _) = client_in(&served, "public").await;
    let list = prove(&mut client, peer, "public", (&account, &stranger)).await;
    assert_eq!(list, opens(&["public"]));
    // No notice can say it: the stream of a member just ends.
    let (mut listening, _) = proven_in(&served, ONE, (&account, &device)).await;
    let mut stream = listening.open_unsubscribed(peer, NotifyKind::Intro).await;
    assert_eq!(stream.read(&mut listening, WAIT).await, Read::End);

    raw.execute_batch("ALTER TABLE away RENAME TO admitted_identities")
        .unwrap();
    let heard = fetched(&mut member, &served, &account).await;
    assert!(
        matches!(heard.answer, DirectoryResponse::FetchRecord { .. }),
        "the proof is still good: {:?}",
        heard.answer
    );
}

#[tokio::test]
async fn a_node_without_a_directory_or_notices_answers_nobody_in_a_private_network() {
    let (account, device) = (Account::alice(), Device::new(1));
    // Its private networks are open, and it serves neither a directory nor a mailbox.
    let served = node_with(&account, &device).serve_only(|node| node).await;
    for kind in [None, Some(NotifyKind::Mailbox)] {
        let mut client = TestClient::new();
        let peer = client.connect(&served.addr).await;
        let open = DirectoryRequest::OpenNetwork {
            network_id: id(ONE),
        };
        // It gets no answer either, and the connection is in the network from here on.
        client.directory_request(peer, open).await.unwrap_err();
        if let Some(kind) = kind {
            let mut stream = client.open_unsubscribed(peer, kind).await;
            assert_eq!(stream.read(&mut client, WAIT).await, Read::End);
        } else {
            let answer = client.directory_request(peer, fetch(&account)).await;
            answer.unwrap_err();
        }
    }
}

#[tokio::test]
async fn a_mailbox_of_a_member_needs_no_proof() {
    let (account, device, owner) = (Account::alice(), Device::new(1), Owner::new());
    let served = node_with(&account, &device).serve().await;
    let (mut client, peer) = client_in(&served, ONE).await;
    register_in(&served, ONE, &mut client, peer, &owner).await;
    let read = client.read_v1(peer, &owner).await;
    assert!(matches!(read, Response::Get { .. }), "{read:?}");
}
