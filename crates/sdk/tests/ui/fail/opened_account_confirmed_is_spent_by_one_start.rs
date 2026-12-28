// SPDX-License-Identifier: AGPL-3.0-only
//! A `ConfirmedProfile` starts one session: a second start with the same value does not compile.
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    ConfirmedProfile, Handle, HandleLimits,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

async fn probe<C>(clock: Arc<dyn Clock>, connector: C, other: C, profile: ConfirmedProfile)
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    let _ = Handle::spawn_confirmed(HandleLimits::default(), Arc::clone(&clock), connector, profile).await;
    let _ = Handle::spawn_confirmed(HandleLimits::default(), clock, other, profile).await;
}

fn main() {}
