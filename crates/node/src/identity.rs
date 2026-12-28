// SPDX-License-Identifier: AGPL-3.0-only
//! The persistent identity of the node, per network (ADR 0031 sections 5.2,
//! 5.3 and 5.5): the start order from the sealed key files to the libp2p key.
//!
//! [`open_identity`] runs steps 3 to 6 of ADR 0031 section 5.3 rule 2 for one
//! instance under the held lock of the data directory: it reads both files, applies
//! the state table of rule 8 (the one place of that rule), makes and seals what
//! is missing, opens both files in their slots and builds the key once from the
//! opened seed. A file that cannot be read, does not open, or lies in the wrong
//! slot refuses the start and nothing is made or overwritten.
//! [`NodeKeypair`] is the only holder of the libp2p key.
//! [`open_existing_node_secret`] opens the node secret alone, and
//! [`open_existing_identity`] the libp2p key alone, for a command that runs
//! beside a stopped node; neither ever makes a file. [`open_network_key_file`] opens the
//! `pnet` key of a private network, which the node never makes. `with_command_key_files` is the
//! one setup of such a command: the charter, the operator key and the key files.

use std::path::{Path, PathBuf};

use pigeon_crypto::node_keys::{
    NetworkKey, NodeInstance, NodeKeyFileError, NodeSecret, OperatorKey, open_identity_seed,
    open_network_key, open_node_secret, seal_new_identity_seed, seal_new_node_secret,
};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{
    clock::Clock,
    data_dir::DataDirLock,
    key_files::{
        CreateNodeKeyError, CreatedOrRead, InvalidNodeInstanceName, NewNodeKey, NodeInstanceName,
        NodeKeyFile, SealedFileError, create_node_key_or_read, read_sealed_node_file,
    },
};
use pigeon_proto::identity_records::NetworkId;

use crate::config::{
    Config,
    command_lock::CommandLock,
    operator_key::{self, OperatorKeyError},
};

#[cfg(test)]
pub(crate) mod fixture_a;
mod keypair;
pub mod proof;
#[cfg(test)]
mod tests;

pub use keypair::{KeypairError, NodeKeypair};
#[cfg(test)]
pub(crate) use keypair::{test_keypair, test_node_identity, test_node_keypair};

/// Why the identity of the node could not be opened or made. Every message
/// names the file; none holds a byte of a key.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// A sealed file could not be read (a link, a loose mode, a second name,
    /// a read error: never "absent").
    #[error(transparent)]
    Read(#[from] SealedFileError),
    /// A sealed file could not be created.
    #[error(transparent)]
    Create(#[from] CreateNodeKeyError),
    /// The identity file exists and the node secret does not: a node secret is
    /// never made beside an identity file (ADR 0031 section 5.3 rule 8).
    #[error(
        "node key file {} does not exist, but the identity file {} does: restore the node secret \
         from a backup; the node never makes one beside an identity",
        .node_secret.display(),
        .identity.display()
    )]
    NodeSecretMissing {
        /// The missing node secret file.
        node_secret: PathBuf,
        /// The identity file that is there.
        identity: PathBuf,
    },
    /// The data directory holds no node secret file of the instance: a command
    /// never makes one (only the first start of a node does).
    #[error(
        "node key file {} does not exist: start the node once on this data directory to make it",
        .node_secret.display()
    )]
    NoNodeSecret {
        /// The missing node secret file.
        node_secret: PathBuf,
    },
    /// The data directory holds no identity file of the instance: a command
    /// never makes one (only the first start of a node does).
    #[error(
        "node key file {} does not exist: start the node once on this data directory to make it",
        .identity.display()
    )]
    NoIdentity {
        /// The missing identity file.
        identity: PathBuf,
    },
    /// A sealed file does not open in its slot.
    #[error(
        "cannot open node key file {}; use the operator key file that sealed it, or restore the \
         file from a backup",
        .path.display()
    )]
    Open {
        /// The file.
        path: PathBuf,
        /// Why it was refused.
        #[source]
        source: NodeKeyFileError,
    },
    /// A new secret could not be sealed.
    #[error("cannot seal the new node key file {}", .path.display())]
    Seal {
        /// The file that would hold it.
        path: PathBuf,
        /// Why it could not be sealed.
        #[source]
        source: NodeKeyFileError,
    },
    /// The name of the instance is not a file name.
    #[error("the node instance has no valid file name")]
    Instance(#[from] InvalidNodeInstanceName),
    /// The opened seed is not a libp2p key.
    #[error("the identity seed of {} does not make a key", .path.display())]
    Keypair {
        /// The identity file.
        path: PathBuf,
        /// Why the key could not be built.
        #[source]
        source: KeypairError,
    },
}

/// What the start needs to open the key files of one data directory.
pub struct KeyFiles<'start> {
    /// Proof that the node itself asks (ADR 0004 section 3).
    pub charter: &'start NodeCharter,
    /// The operator key that seals every file.
    pub operator_key: &'start OperatorKey,
    /// The held lock of the data directory: no key file is read or made without it.
    pub lock: &'start mut DataDirLock,
    /// The resolved data directory, for the paths of the messages.
    pub directory: &'start Path,
    /// The clock of the process start that the hedged draws read.
    pub clock: &'start dyn Clock,
}

/// What the start opens for one instance: the libp2p key and the node secret
/// whose node hedge key hedges the challenge nonces (ADR 0013 rows 11 and 12).
pub struct OpenedIdentity {
    /// The holder of the libp2p key.
    pub keypair: NodeKeypair,
    /// The node secret of the instance, for the nonce source and nothing else.
    pub node_secret: NodeSecret,
}

/// The identity of `instance`: its node secret and identity seed opened (made
/// first when both are absent, or the seed alone when only the secret is
/// there), and the libp2p key built from the seed. The state table of ADR 0031
/// section 5.3 rule 8, in one place.
///
/// # Errors
///
/// [`IdentityError`]: a file cannot be read or created, does not open, or the
/// identity file is there without the node secret.
pub fn open_identity(
    files: &mut KeyFiles<'_>,
    instance: &NodeInstance,
) -> Result<OpenedIdentity, IdentityError> {
    let name = NodeInstanceName::new(&instance.locator())?;
    let secret_file = NodeKeyFile::NodeSecret(name.clone());
    let identity_file = NodeKeyFile::Identity(name.clone());
    // Both reads come first: an unreadable file refuses before anything is made.
    let secret = read_sealed_node_file(files.lock, &secret_file)?;
    let identity = read_sealed_node_file(files.lock, &identity_file)?;
    let secret = match (secret, identity.is_some()) {
        (Some(bytes), _) => bytes,
        (None, true) => {
            return Err(IdentityError::NodeSecretMissing {
                node_secret: files.path_of(&secret_file),
                identity: files.path_of(&identity_file),
            });
        }
        (None, false) => files.make_node_secret(instance, &name)?,
    };
    let node_secret = files.open_secret(instance, &secret_file, &secret)?;
    let identity = match identity {
        Some(bytes) => bytes,
        None => files.make_identity_seed(instance, &name, &node_secret)?,
    };
    let keypair = files.open_keypair(instance, &identity_file, &identity)?;
    Ok(OpenedIdentity {
        keypair,
        node_secret,
    })
}

/// The node secret of `instance` as an earlier start made it: the sealed file
/// is read and opened in its slot, and nothing is ever made or written. The
/// commands that need the node secret of a stopped node use it (ADR 0013 row
/// 45).
///
/// # Errors
///
/// [`IdentityError::NoNodeSecret`] when the data directory holds no node secret
/// file of the instance, [`IdentityError::Read`] for a file that cannot be read,
/// and [`IdentityError::Open`] for a file that does not open in its slot.
pub fn open_existing_node_secret(
    files: &mut KeyFiles<'_>,
    instance: &NodeInstance,
) -> Result<NodeSecret, IdentityError> {
    let name = NodeInstanceName::new(&instance.locator())?;
    let secret_file = NodeKeyFile::NodeSecret(name);
    let Some(bytes) = read_sealed_node_file(files.lock, &secret_file)? else {
        return Err(IdentityError::NoNodeSecret {
            node_secret: files.path_of(&secret_file),
        });
    };
    files.open_secret(instance, &secret_file, &bytes)
}

/// The libp2p key of `instance` as an earlier start made it: the sealed
/// identity file is read and opened in its slot, and nothing is ever made or
/// written. The commands that need the `PeerId` of a stopped node use it.
///
/// # Errors
///
/// [`IdentityError::NoIdentity`] when the data directory holds no identity
/// file of the instance, [`IdentityError::Read`] for a file that cannot be
/// read, [`IdentityError::Open`] for a file that does not open in its slot and
/// [`IdentityError::Keypair`] for a seed that is not a libp2p key.
pub fn open_existing_identity(
    files: &mut KeyFiles<'_>,
    instance: &NodeInstance,
) -> Result<NodeKeypair, IdentityError> {
    let name = NodeInstanceName::new(&instance.locator())?;
    let identity_file = NodeKeyFile::Identity(name);
    let Some(bytes) = read_sealed_node_file(files.lock, &identity_file)? else {
        return Err(IdentityError::NoIdentity {
            identity: files.path_of(&identity_file),
        });
    };
    files.open_keypair(instance, &identity_file, &bytes)
}

/// The `pnet` key file of a private network, as the start finds it.
pub enum NetworkKeyFile {
    /// There is no file at this path: the network does not run (ADR 0031
    /// section 5.3 rule 8).
    Absent(PathBuf),
    /// The file opened in the slot of the network.
    Opened(NetworkKey),
}

/// The `pnet` key of `network`: the sealed file is read and opened in its slot,
/// and nothing is ever made or written.
///
/// # Errors
///
/// [`IdentityError::Read`] for a file that cannot be read and
/// [`IdentityError::Open`] for a file that does not open: another operator key
/// sealed it, or it belongs to another network. Only a missing file is no error.
pub fn open_network_key_file(
    files: &mut KeyFiles<'_>,
    network: &NetworkId,
) -> Result<NetworkKeyFile, IdentityError> {
    let instance = NodeInstance::Private(network.clone());
    let file = NodeKeyFile::Pnet(NodeInstanceName::new(&instance.locator())?);
    let path = files.path_of(&file);
    let Some(bytes) = read_sealed_node_file(files.lock, &file)? else {
        return Ok(NetworkKeyFile::Absent(path));
    };
    open_network_key(files.charter, files.operator_key, network, &bytes)
        .map(NetworkKeyFile::Opened)
        .map_err(|source| IdentityError::Open { path, source })
}

/// What a command of the node (`invitation create`, `admission-token issue`) opens from the key
/// files of the data directory while it holds `lock`: the charter of the node is made, the
/// operator key of `config` is read under it, and `open` runs on the key files of that
/// directory (an `open_existing_*` function). Nothing is made here, so a data directory with
/// no key file is refused by `open`.
///
/// # Errors
/// [`OperatorKeyError`] when the operator key cannot be read and the [`IdentityError`] of `open`,
/// both as the `E` of the caller.
pub(crate) fn with_command_key_files<T, E>(
    config: &Config,
    lock: &mut CommandLock,
    clock: &dyn Clock,
    open: impl FnOnce(&mut KeyFiles<'_>) -> Result<T, IdentityError>,
) -> Result<T, E>
where
    E: From<OperatorKeyError> + From<IdentityError>,
{
    let charter = NodeCharter::mint();
    let operator_key = operator_key::load(config, &charter)?;
    let directory = lock.data_dir().path().to_owned();
    let mut files = KeyFiles {
        charter: &charter,
        operator_key: &operator_key,
        lock: lock.lock_mut(),
        directory: &directory,
        clock,
    };
    Ok(open(&mut files)?)
}

impl KeyFiles<'_> {
    fn path_of(&self, file: &NodeKeyFile) -> PathBuf {
        self.directory.join(file.file_name())
    }

    /// Seals a new node secret and creates its file; the bytes that are in the
    /// file afterwards (ours, or those of a lost create race).
    fn make_node_secret(
        &mut self,
        instance: &NodeInstance,
        name: &NodeInstanceName,
    ) -> Result<Vec<u8>, IdentityError> {
        let new_key = NewNodeKey::NodeSecret(name.clone());
        let sealed = seal_new_node_secret(self.charter, self.operator_key, instance, self.clock)
            .map_err(|source| self.seal_error(&new_key, source))?;
        self.create(&new_key, sealed.as_bytes())
    }

    /// As [`Self::make_node_secret`] for the identity seed, hedged by the node
    /// secret.
    fn make_identity_seed(
        &mut self,
        instance: &NodeInstance,
        name: &NodeInstanceName,
        node_secret: &NodeSecret,
    ) -> Result<Vec<u8>, IdentityError> {
        let new_key = NewNodeKey::Identity(name.clone());
        let sealed = seal_new_identity_seed(
            self.charter,
            self.operator_key,
            node_secret,
            instance,
            self.clock,
        )
        .map_err(|source| self.seal_error(&new_key, source))?;
        self.create(&new_key, sealed.as_bytes())
    }

    fn seal_error(&self, key: &NewNodeKey, source: NodeKeyFileError) -> IdentityError {
        IdentityError::Seal {
            path: self.path_of(&key.file()),
            source,
        }
    }

    /// The exclusive create; a file that was there already is read again and
    /// used, never replaced (ADR 0031 section 5.3 rule 5).
    fn create(&mut self, key: &NewNodeKey, sealed: &[u8]) -> Result<Vec<u8>, IdentityError> {
        Ok(match create_node_key_or_read(self.lock, key, sealed)? {
            CreatedOrRead::Created => sealed.to_vec(),
            CreatedOrRead::Existing(bytes) => bytes,
        })
    }

    fn open_secret(
        &self,
        instance: &NodeInstance,
        file: &NodeKeyFile,
        bytes: &[u8],
    ) -> Result<NodeSecret, IdentityError> {
        open_node_secret(self.charter, self.operator_key, instance, bytes).map_err(|source| {
            IdentityError::Open {
                path: self.path_of(file),
                source,
            }
        })
    }

    fn open_keypair(
        &self,
        instance: &NodeInstance,
        file: &NodeKeyFile,
        bytes: &[u8],
    ) -> Result<NodeKeypair, IdentityError> {
        let path = self.path_of(file);
        let seed = open_identity_seed(self.charter, self.operator_key, instance, bytes).map_err(
            |source| IdentityError::Open {
                path: path.clone(),
                source,
            },
        )?;
        NodeKeypair::from_identity_seed(seed)
            .map_err(|source| IdentityError::Keypair { path, source })
    }
}
