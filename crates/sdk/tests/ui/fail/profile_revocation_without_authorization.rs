// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::publish_device_revocation` needs the `UserAuthorization`
//! of the password confirmation: the call without it does not compile
//! (spec section 3.2, "Revoking a device").
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_sdk::{Profile, directory::DirectoryClient, port::DirectoryNode};

async fn probe<N: DirectoryNode>(
    profile: &Profile,
    directory: &mut DirectoryClient<N>,
    key: &DeviceAuthPublicKey,
) {
    let _ = profile.publish_device_revocation(directory, key).await;
}

fn main() {}
