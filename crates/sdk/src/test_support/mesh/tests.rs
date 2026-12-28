// SPDX-License-Identifier: AGPL-3.0-only
//! What the mesh serves per address, what it answers when a test scripts it, what it holds as the
//! own intro queue and what it counts of the directory requests.

mod mailboxes;

use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};

use super::{Ask, Fetch, FetchAnswer, Mesh};
use crate::{
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OwnIntroQueue, ViaClient},
    profile::{Profile, devices::own_observation::tests::Scene},
};

const ACCOUNT: [u8; 32] = [7; 32];
const OTHER_ACCOUNT: [u8; 32] = [8; 32];

fn fetch(kind: RecordKind) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind,
        account_id: ACCOUNT,
    }
}

fn fetch_bundle(account_id: [u8; 32], device_id: u8) -> DirectoryRequest {
    DirectoryRequest::FetchBundle {
        account_id,
        device_id,
    }
}

fn record(byte: u8) -> DirectoryResponse {
    DirectoryResponse::FetchRecord { record: vec![byte] }
}

fn not_found() -> DirectoryResponse {
    DirectoryResponse::error(ErrorCode::NotFound)
}

/// What the node at `address` answers to `request`.
async fn ask(mesh: &Mesh, address: &str, request: DirectoryRequest) -> DirectoryResponse {
    let mut node = mesh
        .connect_directory(crate::port::NetworkEntry::public(), address)
        .await
        .unwrap();
    node.request(request, &ViaClient::for_test()).await.unwrap()
}

/// What a read of the own intro queue of `profile` returns over a connection of
/// the mesh.
async fn read_own_intro(mesh: &Mesh, profile: &Profile) -> Vec<Vec<u8>> {
    let own = OwnIntroQueue::of(profile);
    let mut node = mesh
        .connect_outbound(crate::port::NetworkEntry::public(), "node")
        .await
        .unwrap();
    node.read_own_intro(&own, profile.intro_signer_for_test().unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_record_served_at_one_address_is_served_there_and_nowhere_else() {
    let mesh = Mesh::default();
    mesh.serve_record_at("a", ACCOUNT, RecordKind::DeviceList, vec![1]);

    assert_eq!(
        ask(&mesh, "a", fetch(RecordKind::DeviceList)).await,
        record(1)
    );
    assert_eq!(
        ask(&mesh, "b", fetch(RecordKind::DeviceList)).await,
        not_found(),
        "another address serves nothing"
    );
    assert_eq!(
        ask(&mesh, "a", fetch(RecordKind::IdentityDoc)).await,
        not_found(),
        "another kind is not served at the address"
    );
}

#[tokio::test]
async fn a_record_served_everywhere_is_served_at_every_address() {
    let mesh = Mesh::default();
    mesh.serve_record(ACCOUNT, RecordKind::DeviceList, vec![9]);

    assert_eq!(
        ask(&mesh, "a", fetch(RecordKind::DeviceList)).await,
        record(9)
    );
    assert_eq!(
        ask(&mesh, "b", fetch(RecordKind::DeviceList)).await,
        record(9)
    );
}

#[tokio::test]
async fn a_record_served_at_an_address_beats_the_one_served_everywhere_there_only() {
    let mesh = Mesh::default();
    mesh.serve_record(ACCOUNT, RecordKind::DeviceList, vec![9]);
    mesh.serve_record_at("a", ACCOUNT, RecordKind::DeviceList, vec![1]);

    assert_eq!(
        ask(&mesh, "a", fetch(RecordKind::DeviceList)).await,
        record(1)
    );
    assert_eq!(
        ask(&mesh, "b", fetch(RecordKind::DeviceList)).await,
        record(9)
    );
}

#[tokio::test]
async fn the_own_intro_queue_is_read_back_whole_every_time() {
    let mesh = Mesh::default();
    mesh.serve_own_intro(vec![vec![1], vec![2, 2]]);

    let scene = Scene::new();

    let first = read_own_intro(&mesh, &scene.profile).await;
    let second = read_own_intro(&mesh, &scene.profile).await;

    assert_eq!(first, [vec![1], vec![2, 2]]);
    assert_eq!(second, first, "reading removes nothing");
}

#[tokio::test]
async fn an_own_intro_queue_nobody_filled_reads_empty() {
    let mesh = Mesh::default();

    let scene = Scene::new();

    assert_eq!(
        read_own_intro(&mesh, &scene.profile).await,
        Vec::<Vec<u8>>::new()
    );
}

#[tokio::test]
async fn a_request_that_is_no_fetch_is_counted_answered_invalid_and_not_an_ask() {
    let mesh = Mesh::default();
    let publish = DirectoryRequest::PublishRecord {
        kind: RecordKind::DeviceList,
        record: vec![1],
    };

    let answer = ask(&mesh, "a", publish).await;

    assert_eq!(answer, DirectoryResponse::error(ErrorCode::Invalid));
    assert_eq!(mesh.other_requests(), 1);
    assert_eq!(mesh.asks(), Vec::new(), "a publish is no ask");
}

#[tokio::test]
async fn a_fetch_is_an_ask_and_no_other_request() {
    let mesh = Mesh::default();

    ask(&mesh, "a", fetch(RecordKind::DeviceList)).await;

    assert_eq!(mesh.other_requests(), 0);
    assert_eq!(mesh.asks(), [("a".to_owned(), Ask::List(ACCOUNT))]);
}

#[tokio::test]
async fn a_bundle_fetch_is_counted_by_account_and_by_device_whatever_the_answer() {
    let mesh = Mesh::default();
    for (account, device) in [
        (ACCOUNT, 1),
        (ACCOUNT, 1),
        (ACCOUNT, 2),
        (OTHER_ACCOUNT, 1),
        (OTHER_ACCOUNT, 1),
    ] {
        let answer = ask(&mesh, "a", fetch_bundle(account, device)).await;
        assert_eq!(answer, not_found(), "no bundle is served");
    }
    ask(&mesh, "a", fetch(RecordKind::DeviceList)).await;

    assert_eq!(mesh.bundle_fetches(), 5, "the list is no bundle");
    assert_eq!(mesh.bundle_fetches_of(ACCOUNT, 1), 2);
    assert_eq!(mesh.bundle_fetches_of(ACCOUNT, 2), 1);
    assert_eq!(mesh.bundle_fetches_of(OTHER_ACCOUNT, 2), 0);
    assert_eq!(mesh.bundle_fetches_by_device(1), 4);
    assert_eq!(mesh.bundle_fetches_by_device(2), 1);
    assert_eq!(mesh.bundle_fetches_by_device(3), 0);
}

#[tokio::test]
async fn an_ask_is_listed_with_its_account_and_its_address() {
    let mesh = Mesh::default();
    ask(&mesh, "a", fetch(RecordKind::IdentityDoc)).await;
    ask(&mesh, "b", fetch_bundle(OTHER_ACCOUNT, 1)).await;
    ask(&mesh, "a", fetch(RecordKind::DeviceList)).await;

    assert_eq!(
        mesh.asks(),
        [
            ("a".to_owned(), Ask::Doc(ACCOUNT)),
            ("b".to_owned(), Ask::Bundle(OTHER_ACCOUNT, 1)),
            ("a".to_owned(), Ask::List(ACCOUNT)),
        ]
    );
    assert_eq!(mesh.asks_about(ACCOUNT), 2);
    assert_eq!(mesh.asks_about(OTHER_ACCOUNT), 1);
    assert_eq!(
        mesh.accounts_asked_about(),
        [ACCOUNT, OTHER_ACCOUNT, ACCOUNT]
    );
    assert_eq!(
        mesh.directory_addresses(),
        ["a", "b"],
        "each address once, in the order of its first request"
    );
    assert_eq!(
        mesh.directory_connections(),
        ["a", "b", "a"],
        "every connection, repeats included"
    );
}

#[tokio::test]
async fn a_scripted_answer_is_given_once_to_the_fetch_it_names() {
    let mesh: Mesh = Mesh::default();
    mesh.serve_records(ACCOUNT, vec![1], vec![2]);
    mesh.answer_fetch(ACCOUNT, Fetch::DeviceList, FetchAnswer::NotFound);
    mesh.answer_fetch(ACCOUNT, Fetch::Bundle(2), FetchAnswer::Silence);
    let mut node = mesh
        .connect_directory(crate::port::NetworkEntry::public(), "a")
        .await
        .unwrap();
    let via = ViaClient::for_test();

    let doc = node.request(fetch(RecordKind::IdentityDoc), &via).await;
    let first = node.request(fetch(RecordKind::DeviceList), &via).await;
    let second = node.request(fetch(RecordKind::DeviceList), &via).await;
    let other_device = node.request(fetch_bundle(ACCOUNT, 1), &via).await;
    let silent = node.request(fetch_bundle(ACCOUNT, 2), &via).await;
    let after = node.request(fetch_bundle(ACCOUNT, 2), &via).await;

    assert_eq!(doc, Ok(record(1)), "another kind is served as usual");
    assert_eq!(first, Ok(not_found()));
    assert_eq!(second, Ok(record(2)), "the script is used up");
    assert_eq!(other_device, Ok(not_found()), "another device is answered");
    assert_eq!(silent, Err(TransportError::TimedOut));
    assert_eq!(after, Ok(not_found()), "the script is used up");
}

#[tokio::test]
async fn a_hidden_account_is_served_only_where_an_address_names_it() {
    let mesh = Mesh::default();
    mesh.serve_record(ACCOUNT, RecordKind::DeviceList, vec![9]);
    mesh.serve_record_at("a", ACCOUNT, RecordKind::DeviceList, vec![1]);

    mesh.hide(ACCOUNT);

    let list = || fetch(RecordKind::DeviceList);
    assert_eq!(ask(&mesh, "a", list()).await, record(1));
    assert_eq!(ask(&mesh, "b", list()).await, not_found());
}

/// Whether a directory connection to `address` can be made.
async fn directory_answers(mesh: &Mesh, address: &str) -> bool {
    mesh.connect_directory(crate::port::NetworkEntry::public(), address)
        .await
        .is_ok()
}

#[tokio::test]
async fn a_directory_that_is_down_answers_nowhere_until_it_is_up_again() {
    let mesh = Mesh::default();

    mesh.take_directory_down();
    assert!(!directory_answers(&mesh, "a").await);

    mesh.bring_directory_up();
    assert!(directory_answers(&mesh, "a").await);
}

#[tokio::test]
async fn a_directory_that_goes_down_after_two_connections_answers_the_first_two() {
    let mesh = Mesh::default();
    mesh.take_directory_down_after(2);

    let mut answered = Vec::new();
    for _ in 0..4 {
        answered.push(directory_answers(&mesh, "a").await);
    }

    assert_eq!(answered, [true, true, false, false]);
}
