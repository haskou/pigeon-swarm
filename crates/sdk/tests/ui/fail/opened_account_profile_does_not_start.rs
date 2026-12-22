// SPDX-License-Identifier: AGPL-3.0-only
//! A plain `Profile`, opened by the older call, does not start through `spawn_confirmed`: the
//! type of the open is the only way to it.
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    Handle, HandleLimits, Profile,
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

async fn probe<C>(clock: Arc<dyn Clock>, connector: C, profile: Profile)
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    let _ = Handle::spawn_confirmed(HandleLimits::default(), clock, connector, profile).await;
}

fn main() {}
