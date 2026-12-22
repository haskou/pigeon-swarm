// SPDX-License-Identifier: AGPL-3.0-only
//! An `UnfinishedProfile` does not start a session: `Handle::spawn_confirmed` takes a
//! `ConfirmedProfile` only.
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    Handle, HandleLimits, UnfinishedProfile,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

async fn probe<C>(
    clock: Arc<dyn Clock>,
    connector: C,
    profile: UnfinishedProfile,
) where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    let _ = Handle::spawn_confirmed(HandleLimits::default(), clock, connector, profile).await;
}

fn main() {}
