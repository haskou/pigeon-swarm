// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's `pigeon-node object` commands: `import`, `pull`, `list` and `remove` (ADR 0009
//! section 2.10).
//!
//! They work on the data directory alone and read no key file, so they take no lock of the node
//! and run beside a serving one. None makes the data directory, and only `import` and `pull` make
//! the store. A pull is made by the running node: the command writes the order and waits.

use std::{io, path::PathBuf, thread};

use pigeon_crypto::hex;
use pigeon_platform::{
    clock::SystemClock,
    data_dir::{self, DataDirError},
    key_files::NodeInstanceName,
};
use pigeon_proto::{identity_records::NetworkId, object_manifest::ObjectRoot};

use crate::{
    config::{Config, DataPlaneError, PeerAddr, PrivateNetworksError},
    health::{self, Unhealthy},
    objects::{
        ImportError, ImportOrder, ObjectStore, ObjectStoreError, PullFailure, PullOrder,
        PullOrderError, PullPeers, PullPeersError, PullState,
    },
    records::members::LOOK_EVERY,
    status::unix_now,
};

/// What the owner asked of the objects of one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectCommand {
    /// The private network; `None` for the public one.
    pub network: Option<NetworkId>,
    /// What to do.
    pub action: ObjectAction,
}

/// What to do with the objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectAction {
    /// Store a file.
    Import {
        /// The file, which holds ciphertext.
        file: PathBuf,
    },
    /// Show every object that the node holds.
    List,
    /// Order the running node to fetch an object from other nodes, and wait for the end.
    Pull {
        /// The root that names it.
        root: ObjectRoot,
        /// The nodes to ask, as the owner gave them.
        peers: Vec<PeerAddr>,
    },
    /// Remove an object and free its bytes.
    Remove {
        /// The root that names it.
        root: ObjectRoot,
    },
}

/// Why a command did not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum ObjectCliError {
    /// The owner set no cap, so the node stores no objects.
    #[error("this node stores no objects: --data-plane-store-cap is not set")]
    NoStoreCap,
    /// An option of the data plane is refused.
    #[error("an option of the data plane is refused")]
    DataPlane(#[from] DataPlaneError),
    /// `--network` names no private network of the node.
    #[error("the network of the command is refused")]
    Network(#[from] PrivateNetworksError),
    /// The data directory is refused or missing.
    #[error("the data directory is refused")]
    DataDir(#[from] DataDirError),
    /// The store failed.
    #[error("cannot use the objects of the node")]
    Store(#[from] ObjectStoreError),
    /// The file was not stored.
    #[error("the file was not stored")]
    Import(#[from] ImportError),
    /// The addresses of a pull are refused.
    #[error("the addresses of the pull are refused")]
    PullPeers(#[from] PullPeersError),
    /// A pull of a private network names a node that `--private-peer` does not list.
    #[error("a pull of a private network takes only nodes that --private-peer lists")]
    UnlistedPeer,
    /// No node runs on the data directory, so nobody would take the order.
    #[error("no node runs on this data directory")]
    NoNode(#[from] Unhealthy),
    /// The order was not written.
    #[error("the pull was not ordered")]
    Order(#[from] PullOrderError),
    /// The pull ended without the object.
    #[error("the object was not pulled")]
    Pull(#[from] PullFailure),
    /// The owner removed the object before its pull ended.
    #[error("the object was removed before its pull ended")]
    PullRemoved,
    /// The network does not hold the object.
    #[error("the network does not hold this object")]
    UnknownObject,
    /// The answer could not be written. What was asked is done.
    #[error("cannot write the answer")]
    Output(#[source] io::Error),
}

/// Runs `command` on the data directory of `config`, writing the answer to `out`: one line
/// `uploaded object=<root> bytes=<length>` for an import, one line
/// `object=<root> bytes=<length> stored=<stored bytes>` for each object of a list,
/// `pulled object=<root> bytes=<length>` for a pull, and `removed object=<root>` for a removal.
/// A pull that no node could finish writes the line `error=ObjectUnavailable` and is an error.
///
/// # Errors
/// [`ObjectCliError`]. An import or a pull without a cap makes and stores nothing.
pub fn run(
    command: &ObjectCommand,
    config: &Config,
    out: &mut dyn io::Write,
) -> Result<(), ObjectCliError> {
    let network = match &command.network {
        Some(id) => config.commanded_network(id)?.instance_name().clone(),
        None => NodeInstanceName::public(),
    };
    match &command.action {
        ObjectAction::Import { file } => {
            let limits = config.data_plane()?;
            let order = ImportOrder {
                network: &network,
                cap: limits.store_cap.ok_or(ObjectCliError::NoStoreCap)?,
                block_size: limits.block_size,
            };
            let directory = data_dir::check(&config.data_dir)?;
            let stored = ObjectStore::open(directory.path())?.import(&order, file)?;
            let root = hex::encode(stored.root.as_bytes());
            writeln!(out, "uploaded object={root} bytes={}", stored.object_len)
                .map_err(ObjectCliError::Output)
        }
        ObjectAction::List => {
            let held = match existing_store(config)? {
                Some(store) => store.list(&network)?,
                None => Vec::new(),
            };
            for object in held {
                let root = hex::encode(object.root.as_bytes());
                writeln!(
                    out,
                    "object={root} bytes={} stored={}",
                    object.object_len, object.stored_bytes
                )
                .map_err(ObjectCliError::Output)?;
            }
            Ok(())
        }
        ObjectAction::Pull { root, peers } => {
            config
                .data_plane()?
                .store_cap
                .ok_or(ObjectCliError::NoStoreCap)?;
            let mut peers = PullPeers::new(peers.clone())?;
            if let Some(id) = &command.network {
                peers = peers.without_relays()?;
                let listed = config.commanded_network(id)?;
                let is_listed =
                    |peer: &PeerAddr| listed.peers().iter().any(|one| one.peer_id == peer.peer_id);
                if !peers.as_slice().iter().all(is_listed) {
                    return Err(ObjectCliError::UnlistedPeer);
                }
            }
            let order = PullOrder {
                network,
                root: *root,
                peers,
            };
            pull(config, &order, out)
        }
        ObjectAction::Remove { root } => {
            let removed = match existing_store(config)? {
                Some(store) => store.remove(&network, root)?,
                None => false,
            };
            if !removed {
                return Err(ObjectCliError::UnknownObject);
            }
            let root = hex::encode(root.as_bytes());
            writeln!(out, "removed object={root}").map_err(ObjectCliError::Output)
        }
    }
}

/// Writes `order` for the node that runs on the data directory and waits for its end. The node
/// is looked for before the order and while the command waits: without one there is no end.
fn pull(config: &Config, order: &PullOrder, out: &mut dyn io::Write) -> Result<(), ObjectCliError> {
    let directory = data_dir::check(&config.data_dir)?;
    let look_for_node = || {
        health::check(
            directory.path(),
            unix_now(&SystemClock),
            config.status_max_age_secs,
        )
    };
    look_for_node()?;
    let store = ObjectStore::open(directory.path())?;
    store.order_pull(order)?;
    loop {
        match store.pull_state(&order.network, &order.root)? {
            Some(PullState::Held { object_len }) => {
                let root = hex::encode(order.root.as_bytes());
                return writeln!(out, "pulled object={root} bytes={object_len}")
                    .map_err(ObjectCliError::Output);
            }
            Some(PullState::Failed(failure)) => {
                if matches!(failure, PullFailure::Unavailable(_)) {
                    writeln!(out, "error=ObjectUnavailable").map_err(ObjectCliError::Output)?;
                }
                return Err(failure.into());
            }
            Some(PullState::Ordered | PullState::Pulling) => {}
            None => return Err(ObjectCliError::PullRemoved),
        }
        look_for_node()?;
        thread::sleep(LOOK_EVERY);
    }
}

/// The store of the node, or `None` when it never stored an object. Nothing is made.
fn existing_store(config: &Config) -> Result<Option<ObjectStore>, ObjectCliError> {
    let directory = data_dir::check(&config.data_dir)?;
    Ok(ObjectStore::open_existing(directory.path())?)
}

#[cfg(test)]
mod tests;
