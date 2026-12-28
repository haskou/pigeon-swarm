// SPDX-License-Identifier: AGPL-3.0-only
//! The one task that makes the pulls of the node (ADR 0009 section 2.10): it looks every second
//! for an order of the owner, over all networks, and makes one pull after the other.

use std::sync::{Arc, Mutex, PoisonError};

use pigeon_platform::{error_chain::chain_text, key_files::NodeInstanceName};
use tokio::time::MissedTickBehavior;

use super::{
    ObjectStore, ObjectStoreError, PullState, StoreCap, links::LinkSender, on_store, pull::Puller,
};
use crate::{nonce_source::NonceSource, records::members::LOOK_EVERY};

/// The swarm loops of the node, by the instance of their network.
#[derive(Clone, Default)]
pub(super) struct Links(Arc<Mutex<Vec<(NodeInstanceName, LinkSender)>>>);

impl Links {
    /// The pulls of `network` ask at `link` from now on.
    pub(super) fn add(&self, network: NodeInstanceName, link: LinkSender) {
        let mut links = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        links.push((network, link));
    }

    /// Where a new pull of `network` asks; `None` when that network does not run in this node.
    fn of_a_pull(
        &self,
        network: &NodeInstanceName,
        nonces: &Arc<dyn NonceSource>,
    ) -> Option<LinkSender> {
        let links = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let link = links.iter().find(|(name, _)| name == network);
        link.map(|(_, link)| link.of_a_pull(Arc::clone(nonces)))
    }
}

/// Makes the pulls that the owner orders in `store`, forever: spawn it and abort the task at
/// shutdown. A pull that is cut off goes on at the next start. Each draws the order in which it
/// asks other nodes for a path from `nonces`.
pub(super) async fn run(
    store: Arc<Mutex<ObjectStore>>,
    cap: StoreCap,
    links: Links,
    nonces: Arc<dyn NonceSource>,
) {
    let puller = Puller::new(Arc::clone(&store), cap);
    let mut looks = tokio::time::interval(LOOK_EVERY);
    looks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut is_failing = false;
    loop {
        looks.tick().await;
        let looked = look(&store, &puller, &links, &nonces).await;
        // One line for each time that the looks begin to fail, not one a second.
        if let Err(error) = &looked
            && !is_failing
        {
            tracing::warn!(
                error = %chain_text(error),
                "a look for the pulls of the owner failed: the node looks again"
            );
        }
        is_failing = looked.is_err();
    }
}

/// Makes the next pull, if there is one. An order of a network that does not run here ends as
/// failed like one whose nodes are all gone, so it does not hold back the orders behind it.
async fn look(
    store: &Arc<Mutex<ObjectStore>>,
    puller: &Puller,
    links: &Links,
    nonces: &Arc<dyn NonceSource>,
) -> Result<(), ObjectStoreError> {
    let Some(order) = on_store(store, ObjectStore::next_pull).await? else {
        return Ok(());
    };
    let network = order.network.as_str();
    tracing::info!(network, "a pull of an object begins");
    let link = links.of_a_pull(&order.network, nonces);
    let reach = || {
        let (link, peers) = (link.clone(), order.peers.as_slice().to_vec());
        async move {
            match link {
                Some(link) => link.reach(peers).await,
                None => Vec::new(),
            }
        }
    };
    report(network, puller.run_with(&order, reach).await?);
    Ok(())
}

/// Tells the owner how a pull ended. No line names the object.
fn report(network: &str, ended: Option<PullState>) {
    match ended {
        Some(PullState::Failed(reason)) => {
            tracing::warn!(network, %reason, "a pull of an object failed");
        }
        Some(PullState::Held { .. }) => tracing::info!(network, "a pulled object is held"),
        Some(PullState::Ordered | PullState::Pulling) | None => {
            tracing::info!(network, "the owner ended a pull of an object");
        }
    }
}

#[cfg(test)]
mod tests;
