// SPDX-License-Identifier: AGPL-3.0-only
//! A send of a username without the `SendPermit` of the removed-state
//! refusal does not compile (ADR 0027 section 2.4).
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{directory::NetworkDirectory, port::DirectoryNode, profile::username::UsernameNode};

async fn probe<N: DirectoryNode>(directory: &mut NetworkDirectory<N>, network: &NetworkId) {
    let _ = directory
        .publish_handle(IndexKind::Name, network, [0; 32], b"record")
        .await;
}

fn main() {}
