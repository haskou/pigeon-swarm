// SPDX-License-Identifier: AGPL-3.0-only
//! A messenger is made over a `Profile` and nothing else, so a messenger has no
//! sessions table, no provenance byte and no linking state to send without
//! (E0308): the handle `DeviceAccount` of a device is not enough (card PS-438,
//! ADR 0011 section 2.6, rule CB1). The probe makes one from the handle on
//! purpose.
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    DeviceAccount, Messenger,
    port::{DirectoryConnector, NodeConnector},
};

fn probe<C: NodeConnector + DirectoryConnector>(
    connector: C,
    account: &DeviceAccount,
    clock: Arc<dyn Clock>,
) {
    let _ = Messenger::new(connector, account, clock);
}

fn main() {}
