// SPDX-License-Identifier: AGPL-3.0-only
//! No request on a connection reaches the stores of another network.

use std::time::Duration;

use pigeon_proto::mailbox_v1::{Response, notify::NodeFrame};

use super::{
    requests::Asker,
    support::{
        ONE, TWO, client_in, empty_folder, fill_account, folder, node, profile_name, register_in,
        rows_in,
    },
};
use crate::common::{
    WAIT,
    mailbox_owner::{Owner, register_request},
    notify_client::{accepted_mailbox_stream, blob, put},
    records::{Account, Device},
};

/// How long the test waits for a notice that must not come.
const QUIET: Duration = Duration::from_millis(700);

const NETWORKS: [&str; 3] = ["public", ONE, TWO];

/// The same account, device and mailbox in the public network and in two private
/// ones, with other records and other messages in each. Then every kind of request,
/// with every proof right, on a connection of each network: the rows of the others
/// stay as they are, and no answer holds a byte of theirs.
#[tokio::test]
async fn no_request_on_a_connection_reaches_the_stores_of_another_network() {
    let node = node();
    let (account, device) = (Account::alice(), Device::new(1));
    for network in NETWORKS {
        fill_account(&node, network, &account, &device);
    }
    let served = node.serve().await;
    let owner = Owner::new();
    for network in NETWORKS {
        let (mut client, peer) = client_in(&served, network).await;
        if network == "public" {
            let request = register_request(&owner.record(1));
            let response = client.request_v1(peer, request).await.unwrap();
            assert_eq!(response, Response::Register);
        } else {
            register_in(&served, network, &mut client, peer, &owner).await;
        }
        let message = blob(network.as_bytes()[0]);
        put(&served, &mut client, peer, &owner, &message).await;
    }

    let rows = || NETWORKS.map(|network| rows_in(&folder(&served.node, network)));
    for (at, network) in NETWORKS.into_iter().enumerate() {
        let before = rows();
        let asker = Asker {
            served: &served,
            scope: network,
            network,
            account: &account,
            device: &device,
            mailbox: &owner,
            version: 2,
            holds_keys: true,
        };
        let said = asker.ask_all().await;

        let get = Response::Get {
            blobs: vec![blob(network.as_bytes()[0])],
        };
        assert!(
            said.iter().any(|said| said.bytes == get.encode().unwrap()),
            "{network}: the mailbox of the network answers"
        );
        for other in NETWORKS.into_iter().filter(|other| *other != network) {
            let theirs = [blob(other.as_bytes()[0]), profile_name(other).into_bytes()];
            for said in &said {
                for theirs in &theirs {
                    let found = said
                        .bytes
                        .windows(theirs.len())
                        .any(|bytes| bytes == theirs);
                    assert!(!found, "{network}: kind {} shows {other}", said.kind);
                }
            }
        }
        for (other, (before, after)) in before.iter().zip(rows()).enumerate() {
            assert_eq!(
                before == &after,
                other != at,
                "requests in {network}, rows of {}",
                NETWORKS[other]
            );
        }
        assert_eq!(
            rows_in(&empty_folder(&served.node)),
            empty_rows(),
            "{network}"
        );
    }
}

/// One mailbox in two networks: a message in one of them wakes the stream there only.
#[tokio::test]
async fn a_message_wakes_no_stream_of_another_network() {
    let served = node().serve().await;
    let owner = Owner::new();
    let mut held = Vec::new();
    for network in [ONE, TWO] {
        let (mut client, peer) = client_in(&served, network).await;
        register_in(&served, network, &mut client, peer, &owner).await;
        let stream = accepted_mailbox_stream(&mut client, peer, &owner).await;
        held.push((network, client, stream));
    }
    let (mut writer, peer) = client_in(&served, ONE).await;
    put(&served, &mut writer, peer, &owner, &blob(1)).await;

    for (network, client, stream) in &mut held {
        let (within, expected) = if *network == ONE {
            (WAIT, Some(NodeFrame::Notice))
        } else {
            (QUIET, None)
        };
        let heard = stream.frame(client, within).await;
        assert_eq!(heard, Ok(expected), "{network}");
    }
}

/// The rows of a set that nothing was written to.
fn empty_rows() -> Vec<String> {
    rows_in(&empty_folder(&node()))
}
