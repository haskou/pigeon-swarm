// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the key file tests share: wraps, key files, locators, paths and the file systems that fail on purpose.

mod file_systems;
mod fixtures;
mod keychain;
mod real_chain;

pub(crate) use file_systems::{CountingFiles, RecordingRemovals, SecondOpener};
pub(crate) use fixtures::{
    create, directory_listing, files_left, key_file, key_file_path, listed_names, locator,
    locator_path, sibling, symlink, wrap_of_kind,
};
pub(crate) use keychain::Keychain;
pub(crate) use real_chain::{
    PASSWORD_OF_THE_REAL_CHAIN, UnknownMemory, database_key, real_key_file_at,
};
