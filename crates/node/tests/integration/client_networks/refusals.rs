// SPDX-License-Identifier: AGPL-3.0-only
//! A network that the node does not serve, one that it serves and that the client
//! gives no proof for, and one that is closed: the same bytes, never early.

use pigeon_node::{networks::PRIVATE_REFUSAL_FLOOR, store::MAILBOX_DB_FILE};
use pigeon_proto::{identity_records::NetworkId, mailbox_v1::Response};

use super::{
    requests::{Asker, MAILBOX_CHALLENGE, Said},
    support::{
        ABSENT, ONE, client_in, empty_folder, fill_account, folder, id, node, register_in, rows_in,
    },
};
use crate::common::{
    intro_node::{IntroNode, ServedIntro},
    mailbox_owner::Owner,
    notify_client::{blob, put},
    records::{Account, Device},
};

/// What a stranger hears about `network` on `node`, after which the empty set of the
/// node still holds no row.
async fn heard(
    served: &ServedIntro,
    network: &str,
    account: &Account,
    device: &Device,
    owner: &Owner,
) -> Vec<Said> {
    let empty = rows_in(&empty_folder(&served.node));
    let asker = Asker {
        served,
        scope: network,
        network,
        account,
        device,
        mailbox: owner,
        // What anybody can fetch from a member and send again.
        version: 1,
        holds_keys: false,
    };
    let said = asker.ask_all().await;
    assert_eq!(rows_in(&empty_folder(&served.node)), empty, "{network}");
    said
}

/// A node whose set of [`ONE`] is closed: a file of it is damaged.
fn closed_node(account: &Account, device: &Device) -> IntroNode {
    let mut node = node();
    fill_account(&node, ONE, account, device);
    node.networks = None;
    let file = folder(&node, ONE).join(MAILBOX_DB_FILE);
    std::fs::write(&file, b"not a database").unwrap();
    let node = node.with_networks();
    let served = |network: &NetworkId| node.networks.as_ref().unwrap().served(network).is_some();
    assert!(!served(&id(ONE)));
    node
}

#[tokio::test]
async fn an_absent_a_served_and_a_closed_network_say_the_same_bytes_and_none_early() {
    let (account, device, owner) = (Account::alice(), Device::new(1), Owner::new());

    let node = node();
    fill_account(&node, ONE, &account, &device);
    let served = node.serve().await;
    let (mut member, peer) = client_in(&served, ONE).await;
    register_in(&served, ONE, &mut member, peer, &owner).await;
    put(&served, &mut member, peer, &owner, &blob(b'o')).await;
    let unproven = heard(&served, ONE, &account, &device, &owner).await;

    let elsewhere = heard(&served, ABSENT, &account, &device, &owner).await;
    let without = IntroNode::new(&["--requests-per-second", "1000", "--request-burst", "1000"])
        .with_networks()
        .serve()
        .await;
    let absent = heard(&without, ONE, &account, &device, &owner).await;
    let shut = closed_node(&account, &device).serve().await;
    let closed = heard(&shut, ONE, &account, &device, &owner).await;

    let zero = Response::Challenge {
        nonce: pigeon_proto::challenge::ChallengeNonce::new([0; 32]),
    };
    assert_eq!(unproven[MAILBOX_CHALLENGE].bytes, zero.encode().unwrap());
    for others in [elsewhere, absent, closed] {
        for (one, other) in unproven.iter().zip(others) {
            assert_eq!((one.kind, &one.bytes), (other.kind, &other.bytes));
            for said in [one, &other] {
                assert!(
                    said.kind == MAILBOX_CHALLENGE || said.took >= PRIVATE_REFUSAL_FLOOR,
                    "{said:?} is early"
                );
            }
        }
    }
}
