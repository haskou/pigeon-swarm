// SPDX-License-Identifier: AGPL-3.0-only
//! A stranger is refused with no look at the files of a private network (ADR 0038
//! section 2.2): another program holds all three of them and a member waits for them,
//! and every answer comes all the same.

use pigeon_node::{
    directory::DIRECTORY_DB_FILE, intro::wiring::INTRO_DB_FILE, store::MAILBOX_DB_FILE,
};
use pigeon_proto::mailbox_v1::{ErrorCode, Request, Response};
use rusqlite::Connection;

use super::{
    requests::Asker,
    support::{ABSENT, ONE, client_in, fill_account, folder, node, register_in},
};
use crate::common::{
    TestClient,
    mailbox_owner::{Owner, copy_request},
    notify_client::{blob, put_request_of},
    records::{Account, Device},
};

/// Handles that keep every reader out of the mailboxes and the intro queues in `folder`,
/// and every writer out of the records.
fn lock_files(folder: &std::path::Path) -> Vec<Connection> {
    [
        (MAILBOX_DB_FILE, "BEGIN EXCLUSIVE"),
        (INTRO_DB_FILE, "BEGIN EXCLUSIVE"),
        (DIRECTORY_DB_FILE, "BEGIN IMMEDIATE"),
    ]
    .map(|(file, lock)| {
        let handle = Connection::open(folder.join(file)).unwrap();
        handle.execute_batch(lock).unwrap();
        handle
    })
    .into()
}

/// Sends `request` until the node could store it: a store that waits too long for its
/// file answers `INTERNAL`, which means "ask again".
async fn stored(client: &mut TestClient, node: libp2p::PeerId, request: Request) {
    loop {
        match client.request_v1(node, copy_request(&request)).await {
            Ok(Response::Put) => return,
            Ok(Response::Error(ErrorCode::Internal)) => {}
            other => panic!("the blob of the member: {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_stranger_is_refused_while_the_files_of_the_network_are_locked_and_a_member_waits() {
    let (account, device, owner) = (Account::alice(), Device::new(1), Owner::new());
    let node = node();
    fill_account(&node, ONE, &account, &device);
    let served = node.serve().await;
    let (mut member, peer) = client_in(&served, ONE).await;
    register_in(&served, ONE, &mut member, peer, &owner).await;
    let ask = |network| Asker {
        served: &served,
        scope: network,
        network,
        account: &account,
        device: &device,
        mailbox: &owner,
        version: 1,
        holds_keys: false,
    };
    let (one, absent) = (ask(ONE), ask(ABSENT));

    let locked = lock_files(&folder(&served.node, ONE));
    let blob = put_request_of(&served, &owner, &blob(1));
    let mut waiting = Box::pin(stored(&mut member, peer, blob));
    let (in_one, in_absent) = tokio::select! {
        said = async { tokio::join!(one.ask_all(), absent.ask_all()) } => said,
        () = &mut waiting => panic!("the member did not wait for the file"),
    };

    for (one, other) in in_one.iter().zip(&in_absent) {
        assert_eq!((one.kind, &one.bytes), (other.kind, &other.bytes));
    }
    drop(locked);
    waiting.await;
}
