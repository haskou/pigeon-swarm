// SPDX-License-Identifier: AGPL-3.0-only
//! The intro calls are class N (ADR 0021 section 2.13): `IntroNode` is
//! implemented for `Libp2pNode<ClassN>` only, so a class U connection, which
//! names no account, cannot send or read an intro (card PS-996).
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_sdk::{
    libp2p_node::{ClassU, Libp2pNode},
    port::{IntroNode, OwnIntroQueue},
};

async fn sends(node: &mut Libp2pNode<ClassU>, device: &RemoteDevice) {
    let _ = node.send_intro(device, vec![0; 5000]).await;
}

async fn reads(node: &mut Libp2pNode<ClassU>, own: &OwnIntroQueue<'_>) {
    let _ = node.read_own_intro(own).await;
}

fn main() {}
