// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::seal_for_device` takes the handle, not a core account (E0308). The
//! probe names a core account on purpose.
use std::sync::Arc;

use pigeon_core::account::Account;
use pigeon_crypto::{account::AccountId, clock::Clock};
use pigeon_sdk::{
    DeviceId, NetworkId, Profile, SizeClass, directory::DirectoryClient, port::DirectoryNode,
};

async fn probe<N: DirectoryNode>(
    profile: &Profile,
    account: &Account,
    directory: &mut DirectoryClient<N>,
    (peer, device_id, network): (&AccountId, DeviceId, &NetworkId),
    clock: Arc<dyn Clock>,
) {
    let class = SizeClass::MailboxPut;
    let _ = profile
        .seal_for_device(account, directory, peer, device_id, b"hello", network, class, clock)
        .await;
}

fn main() {}
