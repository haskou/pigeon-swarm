// SPDX-License-Identifier: AGPL-3.0-only
//! A file of a private network that is damaged while the node runs closes that
//! network for its clients until the next start (ADR 0038 section 2.5): the member whose
//! request met the damage hears a failure, and from then on everybody hears what a
//! network that is not there says.

use pigeon_node::{directory::DIRECTORY_DB_FILE, store::MAILBOX_DB_FILE};
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, ErrorCode as DirectoryErrorCode, RecordKind},
    mailbox_v1::{ErrorCode, Response},
};

use super::support::{
    ABSENT, ONE, TWO, answer, client_in, fill_account, folder, id, node, register_in,
};
use crate::common::{
    mailbox_owner::{Owner, register_request},
    notify_client::{blob, put, put_request_of},
    records::{Account, Device},
};

/// Garbage from the counter of changes on, which every reader of the file compares
/// first: no page that was read before is used again.
fn damage(file: &std::path::Path) {
    let mut bytes = std::fs::read(file).unwrap();
    bytes[24..].fill(0xa5);
    std::fs::write(file, bytes).unwrap();
}

/// No client reaches the directory of a private network yet, so the test asks it as the
/// node will.
#[test]
fn a_damaged_directory_of_a_running_node_closes_its_network() {
    let node = node();
    let (account, device) = (Account::alice(), Device::new(1));
    for network in [ONE, TWO] {
        fill_account(&node, network, &account, &device);
    }
    let networks = node.networks.as_ref().unwrap();
    let served = |network| networks.served(&id(network));
    let fetch = || DirectoryRequest::FetchRecord {
        kind: RecordKind::Profile,
        account_id: account.account_id_bytes(),
    };
    damage(&folder(&node, ONE).join(DIRECTORY_DB_FILE));

    let said = answer(served(ONE).unwrap().directory(), fetch());

    assert_eq!(said, DirectoryResponse::error(DirectoryErrorCode::Internal));
    assert!(served(ONE).is_none());
    let said = answer(served(TWO).unwrap().directory(), fetch());
    assert!(
        matches!(said, DirectoryResponse::FetchRecord { .. }),
        "{said:?}"
    );
    assert!(served(TWO).is_some());
}

#[tokio::test]
async fn a_file_damaged_while_the_node_runs_closes_its_network_for_the_clients() {
    let served = node().serve().await;
    let owner = Owner::new();
    let (mut one, peer) = client_in(&served, ONE).await;
    register_in(&served, ONE, &mut one, peer, &owner).await;
    let (mut two, _) = client_in(&served, TWO).await;
    register_in(&served, TWO, &mut two, peer, &owner).await;
    put(&served, &mut one, peer, &owner, &blob(1)).await;

    damage(&folder(&served.node, ONE).join(MAILBOX_DB_FILE));

    let met_the_damage = one
        .request_v1(peer, put_request_of(&served, &owner, &blob(2)))
        .await;
    assert_eq!(
        met_the_damage.unwrap(),
        Response::Error(ErrorCode::Internal)
    );

    let (mut absent, _) = client_in(&served, ABSENT).await;
    let requests = [
        put_request_of(&served, &owner, &blob(2)),
        register_request(&owner.record(1)),
    ];
    for request in requests {
        let copy = crate::common::mailbox_owner::copy_request(&request);
        let said = one.request_v1(peer, request).await.unwrap();
        assert!(matches!(said, Response::Error(_)), "{said:?}");
        assert_eq!(said, absent.request_v1(peer, copy).await.unwrap());
    }
    put(&served, &mut two, peer, &owner, &blob(2)).await;
}
