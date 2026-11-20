// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation serves one operation: a second revocation of another device
//! through the opened `Profile` with the same `UserAuthorization` uses a moved
//! value and does not compile (spec section 3.2, "Revoking a device"; ruling
//! PS-809, gap A).
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_sdk::{Profile, UserAuthorization, directory::DirectoryClient, port::DirectoryNode};

async fn probe<N: DirectoryNode>(
    profile: &Profile,
    directory: &mut DirectoryClient<N>,
    authorization: UserAuthorization,
    key: &DeviceAuthPublicKey,
) {
    let _ = profile.publish_device_revocation(authorization, directory, key).await;
    let _ = profile.publish_device_revocation(authorization, directory, key).await;
}

fn main() {}
