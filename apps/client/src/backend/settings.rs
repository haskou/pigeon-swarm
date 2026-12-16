// SPDX-License-Identifier: AGPL-3.0-only
//! The settings of a profile, checked with the account library: the form of
//! each node address, and the time budget of the derivation as the library
//! types it. The rules of the file are those of
//! [`crate::model::settings`].
//!
//! The file is read and rewritten only through the two functions of
//! `pigeon-platform` ([`load`], [`save_language`]); the client names no file
//! call itself.

use std::fmt;
use std::io;
use std::path::Path;
use std::time::Duration;

use pigeon_platform::key_files::{
    SettingsFileError, SettingsUpdateError, read_settings_file, update_settings_file,
};
use pigeon_sdk::{UnlockBudget, linking_code};

use crate::model::settings::{
    ConfigError, Key, Language, Settings, UNLOCK_BUDGET_MS, with_language,
};

/// Why the settings of a profile could not be loaded.
///
/// Written by hand, like the other errors of the client: it has no
/// `thiserror` dependency.
#[derive(Debug)]
pub enum LoadError {
    /// The file or its folder was refused.
    File(SettingsFileError),
    /// The file breaks a rule of the settings.
    Invalid(ConfigError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(_) => write!(formatter, "the settings file was refused"),
            Self::Invalid(_) => write!(formatter, "the settings file breaks a rule"),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::File(error) => Some(error),
            Self::Invalid(error) => Some(error),
        }
    }
}

/// Why the language could not be saved.
#[derive(Debug)]
pub enum SaveError {
    /// The file or its folder was refused.
    File(SettingsFileError),
    /// The current file breaks a rule of the settings.
    Invalid(ConfigError),
    /// The new file would be longer than the limit.
    TooLarge,
    /// The new file could not be written.
    Write(io::Error),
}

impl fmt::Display for SaveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(_) => write!(formatter, "the settings file was refused"),
            Self::Invalid(_) => write!(formatter, "the settings file breaks a rule"),
            Self::TooLarge => write!(formatter, "the new settings file would be too long"),
            Self::Write(_) => write!(formatter, "the settings file cannot be written"),
        }
    }
}

impl std::error::Error for SaveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::File(error) => Some(error),
            Self::Invalid(error) => Some(error),
            Self::TooLarge => None,
            Self::Write(error) => Some(error),
        }
    }
}

/// Loads the settings of the profile folder: every default when there is no
/// file, the validated file otherwise.
///
/// # Errors
///
/// [`LoadError`]: the platform refused the folder or the file, or the file
/// breaks a rule of the settings. Nothing is replaced by a default.
pub fn load(profile_dir: &Path) -> Result<Settings, LoadError> {
    match read_settings_file(profile_dir).map_err(LoadError::File)? {
        Some(bytes) => parse(&bytes).map_err(LoadError::Invalid),
        None => Ok(Settings::default()),
    }
}

/// Saves the language in the settings file of the profile folder and keeps
/// every other value. The one key the client writes.
///
/// # Errors
///
/// [`SaveError`]: the platform refused the folder or the current file, the
/// current file breaks a rule of the settings, or the write failed. The file
/// is unchanged then.
pub fn save_language(profile_dir: &Path, language: Language) -> Result<(), SaveError> {
    update_settings_file(profile_dir, |current| {
        with_language(current, language, node_address_ok)
    })
    .map_err(|error| match error {
        SettingsUpdateError::File(error) => SaveError::File(error),
        SettingsUpdateError::Compose(error) => SaveError::Invalid(error),
        SettingsUpdateError::TooLarge => SaveError::TooLarge,
        SettingsUpdateError::Write(error) => SaveError::Write(error),
    })
}

/// Reads the settings from the bytes of the file. Each node address must
/// have the form the account library accepts.
///
/// # Errors
///
/// The [`ConfigError`] of the first rule the file breaks.
pub fn parse(bytes: &[u8]) -> Result<Settings, ConfigError> {
    Settings::parse(bytes, node_address_ok)
}

/// Whether `address` has the form of a node address, as the account library
/// checks it: the one check of the form, for the reader and the writer.
fn node_address_ok(address: &str) -> bool {
    linking_code::check_node_address(address).is_ok()
}

/// The time budget of the derivation the settings name.
///
/// # Errors
///
/// [`ConfigError::OutOfRange`] when the library refuses the value; the
/// parser already holds the same range, so this happens only if the two part.
pub fn budget_from(settings: &Settings) -> Result<UnlockBudget, ConfigError> {
    let millis = u64::from(settings.unlock_budget_ms());
    UnlockBudget::new(Duration::from_millis(millis)).map_err(|_refused| ConfigError::OutOfRange {
        key: Key::UnlockBudgetMs,
        min: UNLOCK_BUDGET_MS.min,
        max: UNLOCK_BUDGET_MS.max,
    })
}

#[cfg(test)]
mod tests;
