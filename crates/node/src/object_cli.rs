// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's `pigeon-node object` commands: `import`, `list` and `remove` (ADR 0009 section
//! 2.10).
//!
//! They work on the data directory alone and read no key file, so they take no lock of the node
//! and run beside a serving one. None makes the data directory, and only `import` makes the store.

use std::{io, path::PathBuf};

use pigeon_crypto::hex;
use pigeon_platform::{
    data_dir::{self, DataDirError},
    key_files::NodeInstanceName,
};
use pigeon_proto::{identity_records::NetworkId, object_manifest::ObjectRoot};

use crate::{
    config::{Config, DataPlaneError, PrivateNetworksError},
    objects::{ImportError, ImportOrder, ObjectStore, ObjectStoreError},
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
    /// The network does not hold the object.
    #[error("the network does not hold this object")]
    UnknownObject,
    /// The answer could not be written. What was asked is done.
    #[error("cannot write the answer")]
    Output(#[source] io::Error),
}

/// Runs `command` on the data directory of `config`, writing the answer to `out`: one line
/// `uploaded object=<root> bytes=<length>` for an import, one line
/// `object=<root> bytes=<length> stored=<stored bytes>` for each object of a list, and
/// `removed object=<root>` for a removal.
///
/// # Errors
/// [`ObjectCliError`]. An import without a cap makes and stores nothing.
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

/// The store of the node, or `None` when it never stored an object. Nothing is made.
fn existing_store(config: &Config) -> Result<Option<ObjectStore>, ObjectCliError> {
    let directory = data_dir::check(&config.data_dir)?;
    Ok(ObjectStore::open_existing(directory.path())?)
}

#[cfg(test)]
mod tests;
