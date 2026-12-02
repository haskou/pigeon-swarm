// SPDX-License-Identifier: AGPL-3.0-only
//! What the mesh serves per address, what it holds as the own intro queue and
//! what it counts of the requests that are no fetch.

use pigeon_core::account::Account;
use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthKey, mothers, registration_id::RegistrationId,
};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};

use super::{Ask, Mesh};
use crate::port::{
    DirectoryConnector, DirectoryNode, IntroNode, NodeConnector, OwnIntroQueue, SendPermit,
    ViaClient,
};

const ACCOUNT: [u8; 32] = [7; 32];

fn fetch(kind: RecordKind) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind,
        account_id: ACCOUNT,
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
    let mut node = mesh.connect_directory(address).await.unwrap();
    node.request(request, &ViaClient::for_test()).await.unwrap()
}

/// What a read of the own intro queue returns over a connection of the mesh.
async fn read_own_intro(mesh: &Mesh) -> Vec<Vec<u8>> {
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let account = Account::from_seed_bytes(mothers::provisioning_a(), RegistrationId::generate())
        .unwrap()
        .account_id()
        .unwrap();
    let own = OwnIntroQueue::for_test(account, DeviceId::new(1).unwrap(), &key);
    let mut node = mesh.connect_outbound("node").await.unwrap();
    node.read_own_intro(&own, SendPermit::for_test())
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

    let first = read_own_intro(&mesh).await;
    let second = read_own_intro(&mesh).await;

    assert_eq!(first, [vec![1], vec![2, 2]]);
    assert_eq!(second, first, "reading removes nothing");
}

#[tokio::test]
async fn an_own_intro_queue_nobody_filled_reads_empty() {
    let mesh = Mesh::default();

    assert_eq!(read_own_intro(&mesh).await, Vec::<Vec<u8>>::new());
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
