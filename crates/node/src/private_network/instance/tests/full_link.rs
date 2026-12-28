// SPDX-License-Identifier: AGPL-3.0-only
//! What a target answers on a link that has no bulk stream left.

use libp2p::{futures::AsyncReadExt as _, identity::Keypair};
use pigeon_net::forwarding::ask_hop;
use pigeon_proto::member_forwarding::{HopCode, HopFrame, HopKind};
use tokio::time::timeout;

use super::{
    forwarding::{Joining, request},
    *,
};

/// The answer is the one of a target, not the one of a node that does not forward. Nobody writes
/// a frame, so the four places of the link stay taken while the fifth stream comes.
#[tokio::test]
async fn a_delivery_on_a_full_link_finds_no_target() {
    let (mut forwarder, address) = Joining::new(7).listen().await;
    let mut place = Place::new();
    let instance = member(&mut place, 7, &["--private-peer", &peer_flag(&address)]);
    let running = tokio::spawn(instance.run());
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(forwarder.stream().await);
    }
    // A lazy negotiation reaches the instance with the first read.
    for stream in &mut held {
        let _ = timeout(Duration::from_millis(300), stream.read(&mut [0; 1])).await;
    }
    let requester = Keypair::ed25519_from_bytes([0x21; 32])
        .unwrap()
        .public()
        .to_peer_id();
    let frame = HopFrame {
        kind: HopKind::Delivery,
        ..request(requester)
    };

    let mut fifth = forwarder.stream().await;
    let answer = ask_hop(&mut fifth, &frame, WAIT).await;

    running.abort();
    assert!(
        matches!(answer, Ok(HopCode::TargetUnavailable)),
        "{answer:?}"
    );
}
