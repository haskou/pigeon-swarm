// SPDX-License-Identifier: AGPL-3.0-only
//! `Messenger::new` takes the profile of the device, not a core account (E0308).
//! The probe names a core account on purpose.
use std::sync::Arc;

use pigeon_core::account::Account;
use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    Messenger,
    port::{DirectoryConnector, NodeConnector},
};

fn probe<C: NodeConnector + DirectoryConnector>(
    connector: C,
    account: Account,
    clock: Arc<dyn Clock>,
) {
    let _ = Messenger::new(connector, account, clock);
}

fn main() {}
