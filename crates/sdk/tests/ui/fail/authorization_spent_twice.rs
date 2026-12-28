// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation serves one operation: a second
//! revocation of the own key with the same `UserAuthorization`
//! uses a moved value and does not compile.
use pigeon_sdk::{Profile, UserAuthorization, own_recheck::NetworkNodes, port::DirectoryConnector};

async fn probe<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    nodes: &[NetworkNodes],
    authorization: UserAuthorization,
) {
    let _ = profile
        .revoke_own_key_in_networks(authorization, connector, nodes)
        .await;
    let _ = profile
        .revoke_own_key_in_networks(authorization, connector, nodes)
        .await;
}

fn main() {}
