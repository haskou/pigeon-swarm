// SPDX-License-Identifier: AGPL-3.0-only
//! An intro blob is sent to a `RemoteDevice`, the active holder of
//! a device id in a verified `DeviceList`, never to raw account
//! bytes and a device number a caller typed (ADR 0021 section 2.7).
use pigeon_libp2p_client::libp2p_node::{ClassN, Libp2pNode};
use pigeon_sdk::port::{IntroNode, SendPermit};

async fn probe(node: &mut Libp2pNode<ClassN>, permit: SendPermit<'_>) {
    let account_id = [1_u8; 32];
    let _ = node.send_intro(&account_id, vec![0; 5000], permit).await;
}

fn main() {}
