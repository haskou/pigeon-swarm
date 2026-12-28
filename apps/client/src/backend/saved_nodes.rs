// SPDX-License-Identifier: AGPL-3.0-only
//! The check of the nodes the settings file names, before the unlock.
//!
//! A check runs on a thread and a runtime of its own, never on the thread of
//! the account: the unlock waits for no check, and no check waits for another.
//! It is the probe of the node step (`node::reach`): one connection with a
//! fresh key, the id its handshake gives, the time limit of the probe, and no
//! request. Only the word of the answer leaves this file.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use pigeon_sdk::node_address::KnownNode;
use pigeon_sdk::port::NodeProbe;
use tokio::sync::oneshot;

use super::connector;
use super::sdk_first_run::{Joined, node};
use crate::model::settings::Settings;
use crate::port::first_run::{NodeEntry, NodeRefusal, PortFuture, ReachedNode, SavedNode};
use crate::port::saved_nodes::{NodeAnswer, SavedNodes};

/// The name of the thread of a check.
const THREAD_NAME: &str = "saved-node-check";

/// A check that was started. Dropping it stops the check, then waits for its
/// thread: fields drop in this order.
struct Running {
    /// Dropped to stop the check.
    _stop: oneshot::Sender<()>,
    /// The thread of the check.
    _thread: Joined,
}

/// The nodes one settings file named when it was read.
pub struct SettingsNodes {
    profile_dir: PathBuf,
    nodes: Vec<SavedNode>,
    running: RefCell<Vec<Running>>,
}

impl SettingsNodes {
    /// The nodes that `settings`, read from `profile_dir`, names. No node is
    /// asked.
    #[must_use]
    pub(super) fn new(profile_dir: PathBuf, settings: &Settings) -> Self {
        let nodes = settings
            .node_addresses()
            .iter()
            // The settings hold only addresses that this parser took.
            .filter_map(|text| KnownNode::parse(text).ok())
            .map(|known| node::saved_of(&known))
            .collect();
        Self {
            profile_dir,
            nodes,
            running: RefCell::default(),
        }
    }

    /// Checks `node` with `probe` on a thread of its own.
    fn start<P: NodeProbe + 'static>(
        &self,
        probe: P,
        node: SavedNode,
    ) -> oneshot::Receiver<NodeAnswer> {
        let (reply, answer) = oneshot::channel();
        let (stop, stopped) = oneshot::channel::<()>();
        let profile_dir = self.profile_dir.clone();
        let thread = std::thread::Builder::new()
            .name(THREAD_NAME.to_owned())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = stopped => {}
                        word = ask(&probe, &profile_dir, &node) => {
                            // The window may be gone.
                            let _ = reply.send(word);
                        }
                    }
                });
                // A name lookup of the system may still run: nobody waits for it.
                runtime.shutdown_background();
            });
        if let Ok(thread) = thread {
            self.running.borrow_mut().push(Running {
                _stop: stop,
                _thread: Joined(Some(thread)),
            });
        }
        answer
    }
}

impl SavedNodes for SettingsNodes {
    fn nodes(&self) -> Vec<SavedNode> {
        self.nodes.clone()
    }

    fn check(&self, place: usize) -> PortFuture<NodeAnswer> {
        let answer = self
            .nodes
            .get(place)
            .map(|node| self.start(connector::probe(), node.clone()));
        Box::pin(async move {
            match answer {
                // A check with no thread, or one that ended early, reached no node.
                Some(answer) => answer.await.unwrap_or(NodeAnswer::Down),
                None => NodeAnswer::Down,
            }
        })
    }
}

/// Reaches `node` once with `probe` and says how it answered. The account is
/// closed, so no node of its record is named: every id is one of the plain file.
async fn ask<P: NodeProbe>(probe: &P, profile_dir: &Path, node: &SavedNode) -> NodeAnswer {
    let entry = NodeEntry::from(node.address());
    word_of(node, node::reach(probe, profile_dir, None, &entry).await)
}

/// The word for the outcome of reaching `node`: up only when the id that was
/// answered with is the whole saved id.
fn word_of(node: &SavedNode, outcome: Result<ReachedNode, NodeRefusal>) -> NodeAnswer {
    match outcome {
        Ok(reached) if reached.id() == node.id() => NodeAnswer::Up,
        Ok(_) | Err(NodeRefusal::DifferentNode(_) | NodeRefusal::IdChanged) => NodeAnswer::WrongId,
        Err(
            NodeRefusal::Malformed
            | NodeRefusal::NoPeerId
            | NodeRefusal::Name
            | NodeRefusal::Port
            | NodeRefusal::NoAddress
            | NodeRefusal::LookupFailed
            | NodeRefusal::DestinationRefused
            | NodeRefusal::ConnectionRefused
            | NodeRefusal::Refused
            | NodeRefusal::Unreachable
            | NodeRefusal::ListFull
            | NodeRefusal::NotSaved
            | NodeRefusal::AccountElsewhere
            | NodeRefusal::AccountNotChecked,
        ) => NodeAnswer::Down,
    }
}

#[cfg(test)]
mod tests;
