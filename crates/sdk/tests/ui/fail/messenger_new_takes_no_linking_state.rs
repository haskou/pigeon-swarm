// SPDX-License-Identifier: AGPL-3.0-only
//! `Messenger::new` takes no linking state: the profile's is used (rule A1,
//! card PS-730).
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    Messenger, Profile,
    linking::OwnLinking,
    port::{DirectoryConnector, NodeConnector},
};

fn probe<C: NodeConnector + DirectoryConnector>(
    connector: C,
    profile: &Profile,
    clock: Arc<dyn Clock>,
    linking: OwnLinking,
) {
    let _ = Messenger::new(connector, profile, clock, linking);
}

fn main() {}
