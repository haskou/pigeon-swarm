// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of the intro calls: the same
//! imports compile, and the permitted shapes are accepted, so the
//! failures cannot be the harness. A blob is sent to a `RemoteDevice` and
//! the own queue is read as `OwnIntroQueue::of` a profile, on a class N
//! connection; the send takes the `SendPermit` and the read the `IntroSigner`
//! of the removed-state refusal (ADR 0027 section 2.4). The calls sit in functions that are never
//! called, so nothing dials or opens a profile when this file runs.
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_libp2p_client::libp2p_node::{ClassN, Libp2pNode};
use pigeon_sdk::{Profile, error::{IntroSendError, TransportError}, port::{IntroNode, IntroSigner, OwnIntroQueue, SendPermit}};

async fn sends(
    node: &mut Libp2pNode<ClassN>,
    device: &RemoteDevice,
    blob: Vec<u8>,
    permit: SendPermit<'_>,
) -> Result<(), IntroSendError> {
    node.send_intro(device, blob, permit).await
}

async fn reads(
    node: &mut Libp2pNode<ClassN>,
    profile: &Profile,
    signer: IntroSigner<'_>,
) -> Result<Vec<Vec<u8>>, TransportError> {
    node.read_own_intro(&OwnIntroQueue::of(profile), signer).await
}

async fn through_the_port<N: IntroNode>(
    node: &mut N,
    device: &RemoteDevice,
    permit: SendPermit<'_>,
) {
    let _ = node.send_intro(device, vec![0; 5000], permit).await;
}

fn main() {}
