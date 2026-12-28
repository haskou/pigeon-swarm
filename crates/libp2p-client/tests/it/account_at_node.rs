// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a node holds an account, asked of two real `pigeon-node` processes on the loopback
//! address: the one where the account was published, and one that never saw it. The table of the
//! answers is in `pigeon-sdk` (`directory::account_at_node`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_sdk::{
    directory::{AccountAtNode, account_at_node},
    error::SdkError,
    node_address::ConnectFailure,
};

use crate::support::{connector, contact::Contact, node_process::NodeProcess, type_node};

/// `address` with the node id of `other` in the place of its own.
fn with_the_id_of(address: &str, other: &str) -> String {
    let (place, _) = address.split_once("/p2p/").unwrap();
    let (_, id) = other.split_once("/p2p/").unwrap();
    format!("{place}/p2p/{id}")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_with_the_account_holds_it_the_other_does_not_and_a_wrong_id_is_an_error() {
    let (_with, holder) = NodeProcess::identities_and_mailboxes();
    let (_without, stranger) = NodeProcess::identities_and_mailboxes();
    let account = Contact::published_at(&holder).await;
    let id = *account.account_id.as_bytes();

    assert_eq!(
        account_at_node(
            &connector(),
            pigeon_sdk::port::NetworkEntry::public(),
            &holder,
            id
        )
        .await,
        Ok(AccountAtNode::Held)
    );
    assert_eq!(
        account_at_node(
            &connector(),
            pigeon_sdk::port::NetworkEntry::public(),
            &stranger,
            id
        )
        .await,
        Ok(AccountAtNode::NotHeld)
    );

    // The node at this address has the account, and it is not the node the address names.
    let wrong_id = with_the_id_of(&holder, &stranger);
    type_node(&wrong_id);
    let refused = account_at_node(
        &connector(),
        pigeon_sdk::port::NetworkEntry::public(),
        &wrong_id,
        id,
    )
    .await;
    let Err(SdkError::Transport(error)) = &refused else {
        panic!("a node that proves another id gave an answer: {refused:?}");
    };
    assert_eq!(
        ConnectFailure::of(error),
        Some(ConnectFailure::NodeIdChanged)
    );
}
