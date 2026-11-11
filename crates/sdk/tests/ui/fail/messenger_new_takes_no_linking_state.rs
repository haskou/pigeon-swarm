// SPDX-License-Identifier: AGPL-3.0-only
//! `Messenger::new` takes no linking state: the profile's, or the messenger's
//! own, is used (rule A1, card PS-730).
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    DeviceAccount, Messenger, SharedVault,
    linking::OwnLinking,
    port::NodeConnector,
};

fn probe<C: NodeConnector>(
    connector: C,
    account: DeviceAccount,
    vault: SharedVault,
    clock: Arc<dyn Clock>,
    linking: OwnLinking,
) {
    let _ = Messenger::new(connector, account, vault, clock, linking);
}

fn main() {}
