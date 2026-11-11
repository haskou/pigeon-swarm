// SPDX-License-Identifier: AGPL-3.0-only
//! `Messenger::with_monotonic_clock` takes the handle, not a core account
//! (E0308). The probe names a core account on purpose.
use std::sync::Arc;

use pigeon_core::account::Account;
use pigeon_crypto::clock::Clock;
use pigeon_platform::monotonic::MonotonicClock;
use pigeon_sdk::{Messenger, SharedVault, port::NodeConnector};

fn probe<C: NodeConnector>(
    connector: C,
    account: Account,
    vault: SharedVault,
    clock: Arc<dyn Clock>,
    monotonic: Arc<dyn MonotonicClock>,
) {
    let _ = Messenger::with_monotonic_clock(connector, account, vault, clock, monotonic);
}

fn main() {}
