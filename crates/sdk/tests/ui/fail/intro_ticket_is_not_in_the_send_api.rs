// SPDX-License-Identifier: AGPL-3.0-only
//! No intro ticket is in the send API: the ticket is taken and spent inside
//! `send_intro`, on one connection, and the two steps are private. A caller
//! cannot take a ticket and keep it, spend it on a blob of its own on another
//! connection, or spend it twice (card PS-996). `IntroTicket` is `Copy`, so
//! the move of a typed value cannot stop a second use: the privacy of the two
//! steps does.
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_sdk::libp2p_node::{ClassN, Libp2pNode};

async fn probe(node: &mut Libp2pNode<ClassN>, device: &RemoteDevice) {
    let ticket = node.take_intro_ticket(device).await;
    let _ = node.put_intro_blob(device, ticket.unwrap(), vec![0; 5000]).await;
}

fn main() {}
