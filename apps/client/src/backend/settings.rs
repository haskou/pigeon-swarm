// SPDX-License-Identifier: AGPL-3.0-only
//! The settings of a profile, checked with the account library: the form of
//! each node address, the ranges and defaults of the numbers (taken from the
//! library's own bounds, [`LIMITS`]), and the time budget of the derivation as
//! the library types it. The rules of the file are those of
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
use pigeon_sdk::error::KdfCause;
use pigeon_sdk::handle::{
    DEFAULT_HISTORY_PAGE_SIZE, HistoryPageSize, HistoryPageSizeError, MAX_HISTORY_PAGE_SIZE,
    MIN_HISTORY_PAGE_SIZE,
};
use pigeon_sdk::own_recheck::{
    DEFAULT_RECHECK_MAXIMUM, DEFAULT_RECHECK_MINIMUM, RECHECK_FLOOR, RecheckSettingsError,
};
use pigeon_sdk::{RecheckSettings, UnlockBudget, linking_code};

use crate::model::settings::{ConfigError, Language, Limits, Range, Settings, with_language};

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
        None => Ok(Settings::defaults(&LIMITS)),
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
        with_language(current, language, &LIMITS, node_address_ok)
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
    Settings::parse(bytes, &LIMITS, node_address_ok)
}

/// Whether `address` has the form of a node address, as the account library
/// checks it: the one check of the form, for the reader and the writer.
fn node_address_ok(address: &str) -> bool {
    linking_code::check_node_address(address).is_ok()
}

/// The ranges and defaults of the number keys, from the bounds of the account
/// library: the page size of the history, the floor and the defaults of the
/// re-check, and the unlock budget. Only the widest re-check wait is the
/// client's own ([`crate::model::settings::RECHECK_CEILING_MINUTES`]).
///
/// Built at compile time: a bound of the library that no longer fits the
/// numbers of the model stops the build.
pub const LIMITS: Limits = Limits::new(
    Range {
        min: fit(MIN_HISTORY_PAGE_SIZE as u128),
        max: fit(MAX_HISTORY_PAGE_SIZE as u128),
        default: fit(DEFAULT_HISTORY_PAGE_SIZE as u128),
    },
    minutes(RECHECK_FLOOR),
    (
        minutes(DEFAULT_RECHECK_MINIMUM),
        minutes(DEFAULT_RECHECK_MAXIMUM),
    ),
    Range {
        min: millis(UnlockBudget::MIN),
        max: millis(UnlockBudget::MAX),
        default: millis(UnlockBudget::DEFAULT.get()),
    },
);

/// The minutes of `wait`; a bound that is not whole minutes stops the build.
const fn minutes(wait: Duration) -> u32 {
    assert!(
        wait.as_secs().is_multiple_of(60) && wait.subsec_nanos() == 0,
        "a bound of the account library is not whole minutes"
    );
    fit((wait.as_secs() / 60) as u128)
}

/// The milliseconds of `wait`; a bound that is not whole milliseconds stops
/// the build.
const fn millis(wait: Duration) -> u32 {
    assert!(
        wait.subsec_nanos().is_multiple_of(1_000_000),
        "a bound of the account library is not whole milliseconds"
    );
    fit(wait.as_millis())
}

/// `value` as the `u32` of the model ranges: the one conversion of the
/// library's bounds. A bound that does not fit stops the build.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion below fails when the cast loses a bit"
)]
const fn fit(value: u128) -> u32 {
    let narrow = value as u32;
    assert!(
        narrow as u128 == value,
        "a bound of the account library does not fit the settings numbers"
    );
    narrow
}

/// The settings as the account library types them: what the client hands to
/// the library after the file was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LibrarySettings {
    /// The time budget of the derivation of the key.
    pub unlock_budget: UnlockBudget,
    /// The rows of one page of history.
    pub history_page: HistoryPageSize,
    /// The bounds of the wait of the re-check of the own device list.
    pub recheck: RecheckSettings,
}

/// Why the library refused a value the file passed. The parser holds the
/// library's ranges ([`LIMITS`]), so a file it accepted is never refused; a
/// refusal still ends the start, and no default replaces the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LibraryRefusal {
    /// The unlock budget.
    UnlockBudget(KdfCause),
    /// The page size of the history.
    HistoryPage(HistoryPageSizeError),
    /// The bounds of the re-check.
    Recheck(RecheckSettingsError),
}

impl fmt::Display for LibraryRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnlockBudget(_) => write!(formatter, "the library refused the unlock budget"),
            Self::HistoryPage(_) => write!(formatter, "the library refused the history page size"),
            Self::Recheck(_) => write!(formatter, "the library refused the re-check minutes"),
        }
    }
}

impl std::error::Error for LibraryRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnlockBudget(error) => Some(error),
            Self::HistoryPage(error) => Some(error),
            Self::Recheck(error) => Some(error),
        }
    }
}

impl LibrarySettings {
    /// The values of a profile with no settings file: every default of
    /// [`LIMITS`], each built by the library's own constructor.
    ///
    /// # Errors
    ///
    /// [`LibraryRefusal`] when the library refuses a default.
    pub fn defaults() -> Result<Self, LibraryRefusal> {
        Self::of(&Settings::defaults(&LIMITS))
    }

    /// The library types of `settings`, each built by the library's own
    /// constructor.
    ///
    /// # Errors
    ///
    /// [`LibraryRefusal`] when the library refuses a value.
    pub fn of(settings: &Settings) -> Result<Self, LibraryRefusal> {
        // A page size too wide for `usize` is refused by the library below.
        let rows = usize::try_from(settings.history_page_size()).unwrap_or(usize::MAX);
        let (shortest, longest) = settings.recheck_minutes();
        Ok(Self {
            unlock_budget: budget_from(settings).map_err(LibraryRefusal::UnlockBudget)?,
            history_page: HistoryPageSize::new(rows).map_err(LibraryRefusal::HistoryPage)?,
            recheck: RecheckSettings::new(
                Duration::from_mins(u64::from(shortest)),
                Duration::from_mins(u64::from(longest)),
            )
            .map_err(LibraryRefusal::Recheck)?,
        })
    }
}

/// The time budget of the derivation the settings name, checked by the
/// library's own constructor.
///
/// # Errors
///
/// [`KdfCause`] when the library refuses the value. The parser holds the
/// library's range ([`LIMITS`]), so settings it returned are never refused.
pub fn budget_from(settings: &Settings) -> Result<UnlockBudget, KdfCause> {
    UnlockBudget::new(Duration::from_millis(u64::from(
        settings.unlock_budget_ms(),
    )))
}

#[cfg(test)]
mod tests;
