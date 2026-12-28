// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::revoke_own_key_in_networks` needs the `UserAuthorization`
//! of the password confirmation: the call without it does
//! not compile (spec section 3.2, "Revoking a device").
use pigeon_sdk::{Profile, own_recheck::NetworkNodes, port::DirectoryConnector};

async fn probe<C: DirectoryConnector>(profile: &Profile, connector: &C, nodes: &[NetworkNodes]) {
    let _ = profile
        .revoke_own_key_in_networks::<C>(connector, nodes)
        .await;
}

fn main() {}
