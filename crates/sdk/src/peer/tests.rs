// SPDX-License-Identifier: AGPL-3.0-only
//! `resolve_peer` over real signed records. The refusals are in `refusals`;
//! here are what a good resolution returns and how the node's own answers
//! are handled.

mod fixture;
mod fold_order;
mod refusals;
mod rollback;

use pigeon_core::registration::{
    PublicationRoom, draw_one_time_prekeys, sign_drawn_one_time_prekeys,
};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};

use self::fixture::{ALICE_SEED, Person, device, reader};
use super::*;
use crate::{error::TransportError, mailbox_vault::SendPermit, scripted::MemoryDirectory};

/// Alice's records, bundle and `count` one-time prekeys published to a
/// directory that works like a node, and the directory.
async fn published_by_alice(alice: &Person, count: usize) -> DirectoryClient<MemoryDirectory> {
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    let mut records = alice.first_records();
    let batch = sign_drawn_one_time_prekeys(
        &alice.account.batch_signer(&alice.device_key).unwrap(),
        &mut records.private_prekeys,
        &directory.node_peer_id(),
        1,
        draw_one_time_prekeys(PublicationRoom::check(0, count).unwrap(), &[], &|_| false).unwrap(),
    )
    .unwrap();
    directory
        .publish_record_proto(
            RecordKind::IdentityDoc,
            records.identity_doc,
            SendPermit::for_test(),
        )
        .await
        .unwrap();
    directory
        .publish_record_proto(
            RecordKind::DeviceList,
            records.device_list,
            SendPermit::for_test(),
        )
        .await
        .unwrap();
    directory
        .publish_bundle(records.device_bundle, SendPermit::for_test())
        .await
        .unwrap();
    directory
        .publish_prekeys(batch, SendPermit::for_test())
        .await
        .unwrap();
    directory
}

#[tokio::test]
async fn a_published_device_resolves_to_a_verified_device_and_bundle() {
    let alice = Person::new(ALICE_SEED);
    let mut directory = published_by_alice(&alice, 2).await;
    let peer = resolve_peer(
        &mut directory,
        &alice.account_id(),
        alice.account.device_id(),
        &PeerPins::default(),
        &reader(),
    )
    .await
    .unwrap();

    assert_eq!(peer.device().account_id(), &alice.account_id());
    assert_eq!(peer.device().device_id(), alice.account.device_id());
    assert_eq!(*peer.device().key(), alice.device_key.public_key().unwrap());
    assert_eq!(peer.bundle().version(), 1);
    assert_eq!(peer.account_keys().account_id(), &alice.account_id());
    assert_eq!(peer.identity_doc().version(), 1);
    assert_eq!(peer.device_list().version(), 1);
    assert!(peer.one_time_prekey().is_some());
}

#[tokio::test]
async fn the_bundle_is_fetched_after_both_records() {
    let alice = Person::new(ALICE_SEED);
    let outcome = alice.served().resolve(&alice.account_id(), 1).await;
    assert!(outcome.result.is_ok());
    let asked: Vec<&str> = outcome
        .requests
        .iter()
        .map(|request| match request {
            DirectoryRequest::FetchRecord {
                kind: RecordKind::IdentityDoc,
                ..
            } => "identity-doc",
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            } => "device-list",
            DirectoryRequest::FetchBundle { .. } => "bundle",
            _ => "other",
        })
        .collect();
    assert_eq!(asked, ["identity-doc", "device-list", "bundle"]);
}

#[tokio::test]
async fn each_resolution_gets_the_next_one_time_prekey_and_then_none() {
    let alice = Person::new(ALICE_SEED);
    let mut directory = published_by_alice(&alice, 2).await;
    let mut handed_out = Vec::new();
    for _ in 0..3 {
        let peer = resolve_peer(
            &mut directory,
            &alice.account_id(),
            device(1),
            &PeerPins::default(),
            &reader(),
        )
        .await
        .unwrap();
        handed_out.push(peer.one_time_prekey().copied());
    }
    assert!(handed_out[0].is_some() && handed_out[1].is_some());
    assert_ne!(handed_out[0], handed_out[1]);
    assert_eq!(handed_out[2], None);
}

#[tokio::test]
async fn the_one_time_prekey_goes_into_the_public_bundle_for_the_session() {
    let alice = Person::new(ALICE_SEED);
    let served = alice.served();
    let outcome = served.resolve(&alice.account_id(), 1).await;
    let peer = outcome.result.unwrap();
    assert_eq!(peer.one_time_prekey(), served.one_time_prekey.as_ref());
    let public_bundle = peer.bundle().public_bundle(peer.one_time_prekey()).unwrap();
    assert!(public_bundle.has_one_time_prekey());
}

#[tokio::test]
async fn a_node_that_hands_out_no_one_time_prekey_still_resolves() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.one_time_prekey = None;
    let peer = served.resolve(&alice.account_id(), 1).await.result.unwrap();
    assert_eq!(peer.one_time_prekey(), None);
    assert!(
        !peer
            .bundle()
            .public_bundle(None)
            .unwrap()
            .has_one_time_prekey()
    );
}

#[tokio::test]
async fn the_pq_key_of_the_account_is_the_one_to_pin_and_the_pin_is_honoured() {
    let alice = Person::new(ALICE_SEED);
    let served = alice.served();
    let peer = served.resolve(&alice.account_id(), 1).await.result.unwrap();
    let pinned = peer.account_keys().identity_pq_public_key().clone();
    assert_eq!(pinned, alice.identity_pq());

    let pins = PeerPins {
        identity_pq: Some(&pinned),
    };
    let again = served
        .resolve_with(&alice.account_id(), 1, &pins)
        .await
        .result;
    assert!(again.is_ok());
}

#[tokio::test]
async fn the_node_refusing_a_record_is_a_transport_error_and_asks_for_nothing_more() {
    let alice = Person::new(ALICE_SEED);
    let mut directory = DirectoryClient::new(crate::scripted::ScriptedNode::answering(vec![
        DirectoryResponse::error(ErrorCode::NotFound),
    ]));
    let result = resolve_peer(
        &mut directory,
        &alice.account_id(),
        device(1),
        &PeerPins::default(),
        &reader(),
    )
    .await;
    assert_eq!(
        result.err(),
        Some(SdkError::Transport(TransportError::DirectoryRefused {
            code: ErrorCode::NotFound,
            current: None
        }))
    );
    assert_eq!(directory.into_node().requests.len(), 1);
}

#[tokio::test]
async fn an_answer_of_the_wrong_kind_to_the_bundle_request_is_unexpected() {
    let alice = Person::new(ALICE_SEED);
    let served = alice.served();
    let mut directory = DirectoryClient::new(crate::scripted::ScriptedNode::answering(vec![
        DirectoryResponse::FetchRecord {
            record: served.identity_doc.clone(),
        },
        DirectoryResponse::FetchRecord {
            record: served.device_list.clone(),
        },
        DirectoryResponse::FetchRecord { record: vec![1] },
    ]));
    let result = resolve_peer(
        &mut directory,
        &alice.account_id(),
        device(1),
        &PeerPins::default(),
        &reader(),
    )
    .await;
    assert_eq!(
        result.err(),
        Some(SdkError::Transport(TransportError::UnexpectedResponse))
    );
}
