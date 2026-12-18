// SPDX-License-Identifier: AGPL-3.0-only
//! The files of the node keys inside the locked data directory (ADR 0031
//! sections 5.2 and 5.3): the closed set of their names, the targets that
//! create or replace them, and the grammar of the temporaries they leave.
//!
//! A name is built here and nowhere else, from a kind and a [`NodeInstanceName`]
//! (`public` or 64 lowercase hex digits, so no separator or `..` can occur):
//! `node-secret.<instance>.v1`, `identity.<instance>.v1`, `pnet.<instance>.v1`
//! and the clear proof file `node-proof.public.v1`. A [`NodeKeyTarget`] is
//! minted only from `&mut DataDirLock` ([`DataDirLock::create_target`],
//! [`DataDirLock::proof_target`]), names one file of that closed set, and
//! gives no path back: the create is [`super::create_new_atomically_at`] and
//! the replace is [`super::write_atomically_at`], with no second copy.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::data_dir::DataDirLock;

use super::{create_new_atomically_at, write_atomically_at};
#[cfg(target_os = "linux")]
mod sweep;
#[cfg(target_os = "linux")]
pub(crate) use sweep::sweep_node_key_temporaries;

/// The instance name that stands for the public network.
const PUBLIC_INSTANCE: &str = "public";
/// The length of the hex digits of a private network instance: SHA-256.
const HEX_INSTANCE_LEN: usize = 64;
/// The suffix of every sealed file and of the proof file.
const VERSION_SUFFIX: &str = ".v1";
/// The name of the proof file, in the clear (ADR 0031 section 5.3 rule 9).
const PROOF_FILE_NAME: &str = "node-proof.public.v1";
/// The exact length of the proof file.
pub const PROOF_LEN: usize = 9;

/// The refusal of a string that is not a node instance name.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error(
    "a node instance name is `public` or 64 lowercase hex digits; give the network id hash in lowercase hex"
)]
pub struct InvalidNodeInstanceName;

/// The instance a node key file belongs to: exactly `public` or 64 lowercase
/// hexadecimal digits (the SHA-256 of the network id), checked at construction,
/// so a file name built from it has no separator, no `..` and no other case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInstanceName {
    /// The validated text.
    text: String,
}

impl NodeInstanceName {
    /// The public network.
    #[must_use]
    pub fn public() -> Self {
        Self {
            text: PUBLIC_INSTANCE.to_owned(),
        }
    }

    /// The instance named by `text`.
    ///
    /// # Errors
    ///
    /// [`InvalidNodeInstanceName`] unless `text` is `public` or 64 lowercase
    /// hexadecimal digits.
    pub fn new(text: &str) -> Result<Self, InvalidNodeInstanceName> {
        let is_hex = text.len() == HEX_INSTANCE_LEN
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if text == PUBLIC_INSTANCE || is_hex {
            Ok(Self {
                text: text.to_owned(),
            })
        } else {
            Err(InvalidNodeInstanceName)
        }
    }

    /// The validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// A sealed node key file that the start reads
/// ([`super::read_sealed_node_file`]): one file per secret per network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKeyFile {
    /// `node-secret.<instance>.v1`.
    NodeSecret(NodeInstanceName),
    /// `identity.<instance>.v1`.
    Identity(NodeInstanceName),
    /// `pnet.<instance>.v1`, provisioned by the harness (ADR 0031 section 5.8).
    Pnet(NodeInstanceName),
}

/// A sealed node key file that the start may create: the node secret or the
/// identity key of one instance. The `pnet` file is never made by the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewNodeKey {
    /// `node-secret.<instance>.v1`.
    NodeSecret(NodeInstanceName),
    /// `identity.<instance>.v1`.
    Identity(NodeInstanceName),
}

impl NodeKeyFile {
    /// The file name: kind, instance and version, from the closed grammar.
    #[must_use]
    pub fn file_name(&self) -> String {
        match self {
            Self::NodeSecret(instance) => sealed_name("node-secret", instance),
            Self::Identity(instance) => sealed_name("identity", instance),
            Self::Pnet(instance) => sealed_name("pnet", instance),
        }
    }

    /// The file of `name` when `name` is exactly a sealed file name of the
    /// closed grammar, otherwise `None`.
    #[cfg(target_os = "linux")]
    pub(super) fn from_file_name(name: &str) -> Option<Self> {
        let stem = name.strip_suffix(VERSION_SUFFIX)?;
        let (kind, instance) = stem.split_once('.')?;
        let instance = NodeInstanceName::new(instance).ok()?;
        match kind {
            "node-secret" => Some(Self::NodeSecret(instance)),
            "identity" => Some(Self::Identity(instance)),
            "pnet" => Some(Self::Pnet(instance)),
            _ => None,
        }
    }
}

impl NewNodeKey {
    /// The sealed file this key is created as.
    #[must_use]
    pub fn file(&self) -> NodeKeyFile {
        match self {
            Self::NodeSecret(instance) => NodeKeyFile::NodeSecret(instance.clone()),
            Self::Identity(instance) => NodeKeyFile::Identity(instance.clone()),
        }
    }
}

fn sealed_name(kind: &str, instance: &NodeInstanceName) -> String {
    format!("{kind}.{}{VERSION_SUFFIX}", instance.as_str())
}

/// Which node key file a [`NodeKeyTarget`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKeyRole {
    /// A new node secret.
    NodeSecret,
    /// A new identity key.
    Identity,
    /// The replaced proof file `node-proof.public.v1`.
    Proof,
}

/// The file a node key write may change, bound to the held lock of the data
/// directory (see the module documentation). Consumed by the write it is given
/// to; no `Clone`, `Copy` or `Default`, no field outside this module, no path
/// getter, and `Debug` shows the role only.
pub struct NodeKeyTarget<'lock> {
    /// The exclusive borrow of the lock the target was minted from.
    _lock: &'lock mut DataDirLock,
    /// `<resolved data dir>/<file name>`.
    path: PathBuf,
    /// Which file of the closed set `path` is.
    role: NodeKeyRole,
}

/// Shows the role only, never the path.
impl fmt::Debug for NodeKeyTarget<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NodeKeyTarget")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl NodeKeyTarget<'_> {
    /// Which file this target names.
    #[must_use]
    pub fn role(&self) -> NodeKeyRole {
        self.role
    }
}

impl DataDirLock {
    /// `<resolved data directory>/<file_name>`: the one place a node key path is
    /// built.
    pub(super) fn file_path(&self, file_name: impl AsRef<Path>) -> PathBuf {
        self.directory().join(file_name)
    }

    /// The target for creating `key` in the locked data directory.
    #[must_use]
    pub fn create_target(&mut self, key: &NewNodeKey) -> NodeKeyTarget<'_> {
        let role = match key {
            NewNodeKey::NodeSecret(_) => NodeKeyRole::NodeSecret,
            NewNodeKey::Identity(_) => NodeKeyRole::Identity,
        };
        let path = self.file_path(key.file().file_name());
        NodeKeyTarget {
            _lock: self,
            path,
            role,
        }
    }

    /// `<resolved data directory>/node-proof.public.v1`: the path the proof reader
    /// opens, built here with the file name it shares with [`Self::proof_target`].
    pub(super) fn proof_path(&self) -> PathBuf {
        self.file_path(PROOF_FILE_NAME)
    }

    /// The target for replacing the proof file `node-proof.public.v1`.
    #[must_use]
    pub fn proof_target(&mut self) -> NodeKeyTarget<'_> {
        let path = self.proof_path();
        NodeKeyTarget {
            _lock: self,
            path,
            role: NodeKeyRole::Proof,
        }
    }
}

/// Creates the sealed file of `target` exclusively: the existing create path
/// (a temporary `<file>.tmp-<n>`, `O_CREAT | O_EXCL`, mode `0600`, synced,
/// linked without replacing, the temporary removed, the directory synced).
/// `bytes` are sealed bytes: nothing plain is written.
///
/// # Errors
///
/// [`io::ErrorKind::AlreadyExists`] when the file is there (the file is never
/// touched), [`io::ErrorKind::InvalidInput`] for the target of the proof file
/// (it is replaced, never created), or any I/O failure of the write or the
/// link; the file is then absent.
pub fn create_node_key_file(target: NodeKeyTarget<'_>, bytes: &[u8]) -> io::Result<()> {
    let NodeKeyTarget { path, role, .. } = target;
    match role {
        NodeKeyRole::NodeSecret | NodeKeyRole::Identity => create_new_atomically_at(&path, bytes),
        NodeKeyRole::Proof => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the proof file is replaced, never created",
        )),
    }
}

/// Replaces the proof file of `target` with `proof` atomically and durably:
/// the existing replacing write (an exclusive `<file>.tmp`, synced, renamed
/// over the file, the directory synced).
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for the target of a sealed file (those are
/// never replaced), or any I/O failure; the file is then unchanged.
pub fn replace_node_proof(target: NodeKeyTarget<'_>, proof: &[u8; PROOF_LEN]) -> io::Result<()> {
    let NodeKeyTarget { path, role, .. } = target;
    match role {
        NodeKeyRole::Proof => write_atomically_at(&path, proof),
        NodeKeyRole::NodeSecret | NodeKeyRole::Identity => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a sealed node key file is created once and never replaced",
        )),
    }
}

#[cfg(test)]
mod tests;
