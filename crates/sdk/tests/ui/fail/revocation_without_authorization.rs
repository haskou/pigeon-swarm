// SPDX-License-Identifier: AGPL-3.0-only
//! `publish_device_revocation` needs the `UserAuthorization` of the password
//! confirmation: the call without it does not compile (card PS-401, spec
//! section 3.2, "Revoking a device"; card PS-816).
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_sdk::{DeviceIdentity, directory::DirectoryClient, port::DirectoryNode};

async fn probe<N: DirectoryNode>(
    identity: &DeviceIdentity,
    directory: &mut DirectoryClient<N>,
    key: &DeviceAuthPublicKey,
) {
    let _ = identity.publish_device_revocation(directory, key).await;
}

fn main() {}
