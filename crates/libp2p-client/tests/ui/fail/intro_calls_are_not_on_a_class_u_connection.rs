// SPDX-License-Identifier: AGPL-3.0-only
//! The intro calls are class N (ADR 0021 section 2.13): `IntroNode`
//! is implemented for `Libp2pNode<ClassN>` only, so a class U
//! connection, which names no account, cannot send or read an intro.
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_libp2p_client::libp2p_node::{ClassU, Libp2pNode};
use pigeon_sdk::port::{IntroNode, IntroSigner, OwnIntroQueue, SendPermit};

async fn sends(node: &mut Libp2pNode<ClassU>, device: &RemoteDevice, permit: SendPermit<'_>) {
    let _ = node.send_intro(device, vec![0; 5000], permit).await;
}

async fn reads(node: &mut Libp2pNode<ClassU>, own: &OwnIntroQueue, signer: IntroSigner<'_>) {
    let _ = node.read_own_intro(own, signer).await;
}

fn main() {}
