// SPDX-License-Identifier: AGPL-3.0-only
//! Opening the sets of stores beside the public one, at start (ADR 0038 section
//! 2.5). A private network whose files cannot be trusted is closed for the run; the
//! node and the other networks go on.

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
};

use pigeon_platform::error_chain::chain_text;

use super::{
    files::{self, EMPTY_SET_FOLDER, FolderError, FreshTables},
    health::SetHealth,
    sets::{ClientNetworks, NetworkSet},
    watched_store::WatchedStore,
};
use crate::{
    config::{Config, PrivateNetwork, SetLimits, SetLimitsError},
    directory::{DIRECTORY_DB_FILE, DirectoryOpenError, DirectoryStores},
    linking::LinkingMode,
    mailbox_v1::wiring::{MailboxPorts, MailboxV1WiringError, NodeShared, SetParts, build_set},
    store::{MAILBOX_DB_FILE, SqliteMailboxStore, StoreError},
};

/// Why the node cannot start with its networks.
#[derive(Debug, thiserror::Error)]
pub enum NetworksError {
    /// The folder of the sets is refused, or cannot be made or synced.
    #[error("the folder of the networks cannot be used")]
    Root(#[source] FolderError),
    /// The limits of a set are refused.
    #[error("invalid limits of a network")]
    Limits(#[from] SetLimitsError),
    /// The tables the files are compared with could not be made.
    #[error("cannot prepare the check of the stores")]
    Tables(#[source] FolderError),
    /// The empty set is not empty or cannot be opened: it could no longer answer
    /// for a network that is not there.
    #[error("the empty set of stores cannot be used")]
    EmptySet(#[source] SetError),
    /// The mailboxes a private network holds do not fit its share.
    #[error("the mailboxes of the private network {network} do not fit its share")]
    Mailboxes {
        /// The name of the network.
        network: String,
        /// The share that cannot be given.
        #[source]
        reason: StoreError,
    },
}

/// Why a set could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum SetError {
    /// The folder or a file in it is refused.
    #[error(transparent)]
    Folder(#[from] FolderError),
    /// The directory records could not be opened.
    #[error(transparent)]
    Directory(#[from] DirectoryOpenError),
    /// The mailboxes could not be opened.
    #[error(transparent)]
    Mailboxes(#[from] StoreError),
    /// The services could not be built.
    #[error(transparent)]
    Services(#[from] MailboxV1WiringError),
}

/// What every set of the node is opened with.
struct Opening<'node> {
    config: &'node Config,
    shared: &'node NodeShared,
    public: &'node DirectoryStores,
    root: &'node Path,
    tables: FreshTables,
}

/// Opens the empty set and the set of each of `networks`, the ones whose key files
/// opened. A network whose files are missing or damaged is left out, with one error
/// in the log that names the path.
///
/// # Errors
/// [`NetworksError`]: the empty set cannot be used, or a limit is refused.
pub fn open_networks(
    config: &Config,
    shared: &NodeShared,
    public: &DirectoryStores,
    networks: &[&PrivateNetwork],
) -> Result<ClientNetworks, NetworksError> {
    let root = files::root(&config.data_dir).map_err(NetworksError::Root)?;
    let opening = Opening {
        config,
        shared,
        public,
        root: &root,
        tables: FreshTables::make().map_err(NetworksError::Tables)?,
    };
    let empty = opening.empty_set(&config.empty_limits()?)?;
    let mut private = HashMap::new();
    for network in networks {
        let limits = config.private_limits(network)?;
        let name = network.instance_name().as_str();
        match opening.private_set(name, &limits) {
            Ok(set) => {
                private.insert(network.id().clone(), set);
            }
            Err(SetError::Mailboxes(reason @ StoreError::MailboxCap(_))) => {
                return Err(NetworksError::Mailboxes {
                    network: name.to_owned(),
                    reason,
                });
            }
            Err(error) => {
                tracing::error!(
                    network = name,
                    error = %chain_text(&error),
                    "a private network is closed for this run: its stores cannot be used"
                );
            }
        }
    }
    Ok(ClientNetworks { empty, private })
}

impl Opening<'_> {
    fn empty_set(&self, limits: &SetLimits) -> Result<NetworkSet, NetworksError> {
        self.tables
            .folder(self.root, EMPTY_SET_FOLDER, limits.blobs)
            .and_then(|folder| self.tables.require_empty(&folder).map(|()| folder))
            .map_err(SetError::from)
            .and_then(|folder| self.open(&folder, EMPTY_SET_FOLDER, limits))
            .map_err(NetworksError::EmptySet)
    }

    fn private_set(&self, name: &str, limits: &SetLimits) -> Result<NetworkSet, SetError> {
        let folder = self.tables.folder(self.root, name, limits.blobs)?;
        self.open(&folder, name, limits)
    }

    /// The set over the files of `folder`: the one function that opens every set.
    fn open(&self, folder: &Path, name: &str, limits: &SetLimits) -> Result<NetworkSet, SetError> {
        let peer = self.shared.node_peer_id();
        let health = SetHealth::of(name);
        let records = folder.join(DIRECTORY_DB_FILE);
        let directory = self
            .public
            .open_beside(&records, self.config, peer, limits, &health)?;
        let watch = directory
            .member_watch(&records)
            .map_err(DirectoryOpenError::from)?;
        let store = SqliteMailboxStore::open_unlisted(&folder.join(MAILBOX_DB_FILE), limits.blobs)?;
        let mailboxes = MailboxPorts::of(&Arc::new(WatchedStore::new(
            Arc::new(store),
            health.clone(),
        )));
        let opened = build_set(
            self.config,
            &self.shared.for_another_set(),
            &SetParts {
                folder,
                limits,
                linking: LinkingMode::Private,
                directory: &directory,
                mailboxes,
            },
        )?;
        Ok(NetworkSet {
            directory: directory.service().watched_by(health.clone()),
            mailbox: Arc::new(opened.service),
            intro: opened.intro,
            members: directory.members().cloned(),
            watch: watch.map(|watch| Arc::new(Mutex::new(watch))),
            health,
        })
    }
}

#[cfg(test)]
mod tests;
