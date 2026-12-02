// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation serves one operation: a second
//! revocation with the same `UserAuthorization`
//! uses a moved value and does not compile.
use pigeon_sdk::DeviceAuthPublicKey;
use pigeon_sdk::{
    DeviceIdentity, UserAuthorization, directory::DirectoryClient, port::DirectoryNode,
};

async fn probe<N: DirectoryNode>(
    identity: &DeviceIdentity,
    directory: &mut DirectoryClient<N>,
    authorization: UserAuthorization,
    key: &DeviceAuthPublicKey,
) {
    let _ = identity
        .publish_device_revocation(authorization, directory, key)
        .await;
    let _ = identity
        .publish_device_revocation(authorization, directory, key)
        .await;
}

fn main() {}
