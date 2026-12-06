// SPDX-License-Identifier: AGPL-3.0-only
//! Control of the probes on the permits: with a real `Profile` the `Messenger` makes the permits
//! itself and sends over the libp2p connector, so the failures cannot be the harness. Nothing dials
//! when this file runs.
use std::sync::Arc;

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{ContactCard, Messenger, NetworkId, NodeRoles, Profile, error::SdkError};

async fn sends(
    profile: &Profile,
    connector: Libp2pConnector,
    roles: &NodeRoles,
    card: &ContactCard,
    network: &NetworkId,
) -> Result<(), SdkError> {
    let messenger = Messenger::new(connector, profile, Arc::new(SystemClock))?;
    let mut inbox = messenger.publish_inbox(network, roles).await?;
    messenger.send(&mut inbox, card, network, b"text").await?;
    Ok(())
}

fn main() {}
