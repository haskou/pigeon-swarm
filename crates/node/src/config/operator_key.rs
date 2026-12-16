// SPDX-License-Identifier: AGPL-3.0-only
//! The operator key of the node (ADR 0031 section 5.1): the setting that names
//! its file, the read of the file at start and the host command that makes it.
//!
//! The setting is a path and nothing else, and it is required: there is no
//! default, so the node never invents a place for a secret. The reader and the
//! exclusive create are `pigeon-platform` over `pigeon-fsio`; the key type, its
//! all-zero refusal and the draw are `pigeon-crypto`. This module only wires the
//! setting to them, and names the setting and the host command in its refusal.

use std::path::{Path, PathBuf};

use pigeon_crypto::node_keys::{NodeKeyFileError, OperatorKey, draw_operator_key};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{
    key_files::{
        OPERATOR_KEY_LEN, OperatorKeyFileError, create_operator_key_file, read_operator_key,
    },
    locked_memory::LockedBytes,
};

use super::Config;

/// Why the operator key could not be read or made. No message holds a byte of
/// the key.
#[derive(Debug, thiserror::Error)]
pub enum OperatorKeyError {
    /// The setting is not given.
    #[error(
        "no operator key file is set: pass --operator-key-file (or PIGEON_OPERATOR_KEY_FILE) with \
         the path of the key file; make it on the host with `pigeon-node operator-key create`"
    )]
    SettingMissing,
    /// The file is missing, loose, a link, inside the data directory or not 32
    /// bytes long, or could not be read or made.
    #[error(transparent)]
    File(#[from] OperatorKeyFileError),
    /// The file holds a block that is not a key.
    #[error("operator key file {} cannot be used as a key", .path.display())]
    NotAKey {
        /// The configured path.
        path: PathBuf,
        /// What is wrong with the block.
        #[source]
        source: NodeKeyFileError,
    },
}

/// The configured path of the operator key file.
fn setting(config: &Config) -> Result<&Path, OperatorKeyError> {
    config
        .operator_key_file
        .as_deref()
        .ok_or(OperatorKeyError::SettingMissing)
}

/// Reads the operator key file of `config` (ADR 0031 section 5.1 rule 4): the
/// checks come before the first byte is read, and the key is built from a
/// locked block that is wiped as it is copied.
///
/// # Errors
///
/// [`OperatorKeyError::SettingMissing`] without the setting,
/// [`OperatorKeyError::File`] for a file the rule refuses and
/// [`OperatorKeyError::NotAKey`] for an all-zero block.
pub fn load(config: &Config, charter: &NodeCharter) -> Result<OperatorKey, OperatorKeyError> {
    let path = setting(config)?;
    let block = read_operator_key(path, &config.data_dir)?;
    OperatorKey::from_file_block(charter, block).map_err(|source| OperatorKeyError::NotAKey {
        path: path.to_owned(),
        source,
    })
}

/// Makes the operator key file of `config` (ADR 0031 section 5.1 rule 3): 32
/// bytes from the aborting operating-system draw, written exclusively at mode
/// `0600` outside the data directory. Takes no lock of the data directory.
/// Returns the path it made.
///
/// # Errors
///
/// [`OperatorKeyError::SettingMissing`] without the setting and
/// [`OperatorKeyError::File`] when the place is refused, the path is taken or
/// the write fails.
pub fn create(config: &Config, charter: &NodeCharter) -> Result<PathBuf, OperatorKeyError> {
    let path = setting(config)?;
    let mut block = LockedBytes::<OPERATOR_KEY_LEN>::zeroed();
    draw_operator_key(charter, &mut block);
    create_operator_key_file(path, &config.data_dir, &block)?;
    Ok(path.to_owned())
}
