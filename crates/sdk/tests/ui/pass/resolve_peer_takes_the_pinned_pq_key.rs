// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for `resolve_peer_with_held_records`: `resolve_peer` still
//! takes the pinned ML-DSA-65 key of the account, so the failure of that probe
//! cannot be the harness (card PS-921).
use pigeon_crypto::{account::AccountId, device::DeviceId, identity_pq::IdentityPqPublicKey};
use pigeon_sdk::{
    PeerPins, ResolvedPeer, directory::DirectoryClient, error::SdkError, port::DirectoryNode,
    resolve_peer,
};

async fn resolve_with_the_pinned_key<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account: &AccountId,
    device: DeviceId,
    pinned: &IdentityPqPublicKey,
    own: &AccountId,
) -> Result<ResolvedPeer, SdkError> {
    let pins = PeerPins {
        identity_pq: Some(pinned),
        ..PeerPins::default()
    };
    resolve_peer(directory, account, device, &pins, own).await
}

fn main() {}
