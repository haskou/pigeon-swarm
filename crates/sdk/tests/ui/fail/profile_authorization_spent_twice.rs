// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation serves one operation: a second
//! revocation of another device through the opened `Profile`
//! with the same `UserAuthorization` uses a moved value and
//! does not compile (spec section 3.2, "Revoking a device").
use pigeon_sdk::DeviceAuthPublicKey;
use pigeon_sdk::{Profile, UserAuthorization, own_recheck::NetworkNodes, port::DirectoryConnector};

async fn probe<C: DirectoryConnector>(
    profile: &Profile,
    connector: &C,
    nodes: &[NetworkNodes],
    authorization: UserAuthorization,
    key: &DeviceAuthPublicKey,
) {
    let _ = profile
        .revoke_device_in_networks(authorization, connector, nodes, key)
        .await;
    let _ = profile
        .revoke_device_in_networks(authorization, connector, nodes, key)
        .await;
}

fn main() {}
