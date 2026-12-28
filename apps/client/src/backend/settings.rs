// SPDX-License-Identifier: AGPL-3.0-only
//! The settings of a profile, checked with the account library: the form of
//! each node address (the stored form of a node, [`KnownNode`]), the ranges and
//! defaults of the numbers (taken from the
//! library's own bounds, [`LIMITS`]), and the time budget of the derivation as
//! the library types it. The rules of the file are those of
//! [`crate::model::settings`].
//!
//! The node list of the file is a start value for an account that keeps no
//! node, and a list of known nodes. It is not the home of the node of the
//! account: that is a record of the encrypted profile
//! (`super::sdk_first_run::node`).
//!
//! The file is read and rewritten only through the two functions of
//! `pigeon-platform` ([`load`], and `rewrite` for [`save_language`],
//! [`save_chat_previews`], [`save_sender_place`], [`save_node_addresses`] and
//! [`remove_node_address`]); the client names no file call itself.

use std::io;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use thiserror::Error;

use pigeon_platform::key_files::{
    SettingsFileError, SettingsUpdateError, read_settings_file, update_settings_file,
};
use pigeon_sdk::error::KdfCause;
use pigeon_sdk::handle::{
    DEFAULT_HISTORY_PAGE_SIZE, HistoryPageSize, HistoryPageSizeError, MAX_HISTORY_PAGE_SIZE,
    MIN_HISTORY_PAGE_SIZE,
};
use pigeon_sdk::node_address::KnownNode;
use pigeon_sdk::own_recheck::{
    DEFAULT_RECHECK_MAXIMUM, DEFAULT_RECHECK_MINIMUM, RECHECK_FLOOR, RecheckSettingsError,
};
use pigeon_sdk::{MIN_RETENTION_ROWS, RecheckSettings, UnlockBudget};

use crate::model::settings::{
    ConfigError, Language, Limits, NodeListError, Range, Settings, with_chat_previews,
    with_language, with_node_addresses, with_sender_place,
};
use crate::port::senders::SenderPlace;

/// Why the settings of a profile could not be loaded.
#[derive(Debug, Error)]
pub enum LoadError {
    /// The file or its folder was refused.
    #[error("the settings file was refused")]
    File(#[source] SettingsFileError),
    /// The file breaks a rule of the settings.
    #[error("the settings file breaks a rule")]
    Invalid(#[source] ConfigError),
}

/// Why a value could not be saved.
#[derive(Debug, Error)]
pub enum SaveError {
    /// The current file or its folder cannot be used: the reason that would
    /// have stopped a load of the same file.
    #[error(transparent)]
    Current(#[from] LoadError),
    /// The file already lists the most nodes it can, and none is dropped to
    /// make room for one more.
    #[error("the settings file already lists the most nodes")]
    FullList,
    /// The new list of nodes breaks another rule of the settings.
    #[error("the new list of nodes breaks a rule")]
    NewList(#[source] ConfigError),
    /// The new file would be longer than the limit.
    #[error("the new settings file would be too long")]
    TooLarge,
    /// The new file could not be written.
    #[error("the settings file cannot be written")]
    Write(#[source] io::Error),
}

/// Held from the read of the current file to the end of the write, by every
/// writer of this program: the settings pages and the nodes are saved on
/// different threads, and a writer that read the file before the other one
/// wrote it would lose that change. No other program writes the file: the lock
/// of the profile stops a second instance at its start.
static WRITER: Mutex<()> = Mutex::new(());

/// Replaces the settings file of `profile_dir` with the bytes that `compose`
/// makes of the current ones, one writer at a time. The one write of the file.
fn rewrite<E>(
    profile_dir: &Path,
    compose: impl FnOnce(Option<&[u8]>) -> Result<Vec<u8>, E>,
) -> Result<(), SettingsUpdateError<E>> {
    // The lock guards no value, so one that a panic left is as good.
    let _one_at_a_time = WRITER.lock().unwrap_or_else(PoisonError::into_inner);
    update_settings_file(profile_dir, compose)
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
/// every other value.
///
/// # Errors
///
/// [`SaveError`]: the platform refused the folder or the current file, the
/// current file breaks a rule of the settings, or the write failed. The file is
/// unchanged then, but for one case: when only the last sync failed, the new
/// file can be in place.
pub fn save_language(profile_dir: &Path, language: Language) -> Result<(), SaveError> {
    rewrite(profile_dir, |current| {
        with_language(current, language, &LIMITS, node_address_ok)
    })
    .map_err(|error| save_error(error, broken_file))
}

/// Saves whether the chat list shows the last message of a chat in the settings
/// file of the profile folder and keeps every other value.
///
/// # Errors
///
/// [`SaveError`], as [`save_language`].
pub fn save_chat_previews(profile_dir: &Path, shown: bool) -> Result<(), SaveError> {
    rewrite(profile_dir, |current| {
        with_chat_previews(current, shown, &LIMITS, node_address_ok)
    })
    .map_err(|error| save_error(error, broken_file))
}

/// Saves at which messages of a group a chat names the sender in the settings
/// file of the profile folder and keeps every other value.
///
/// # Errors
///
/// [`SaveError`], as [`save_language`].
pub fn save_sender_place(profile_dir: &Path, place: SenderPlace) -> Result<(), SaveError> {
    rewrite(profile_dir, |current| {
        with_sender_place(current, place, &LIMITS, node_address_ok)
    })
    .map_err(|error| save_error(error, broken_file))
}

/// The error of a save over a current file that breaks a rule.
const fn broken_file(error: ConfigError) -> SaveError {
    SaveError::Current(LoadError::Invalid(error))
}

/// Puts `node` first in the list of node addresses of the settings file of the
/// profile folder. An address already listed for the same
/// name and port, whatever its node id, is replaced by it, so a name never has
/// two ids; every other address and every other value is kept.
///
/// The caller passes the node a handshake proved, or a node the person
/// accepted by its id. Nothing else calls this function, so no other path
/// changes a pinned id.
///
/// # Errors
///
/// [`SaveError`]: the platform refused the folder or the current file, the
/// current file breaks a rule of the settings, the list would have more than
/// the most addresses ([`SaveError::FullList`]: none is dropped to make room),
/// the file would be longer than the limit, or the write failed. The file is
/// unchanged then, but for one case: when only the last sync failed, the new
/// file can be in place.
pub fn save_node_addresses(profile_dir: &Path, node: &KnownNode) -> Result<(), SaveError> {
    change_nodes(profile_dir, |listed| entry_first(listed, node))
}

/// Takes `node`, its whole address with the id, off the list of node addresses
/// of the settings file of the profile folder. Every other address and every
/// other value is kept. The list keeps at least one address: `account`, the
/// node of the account, takes the place of the last one that goes.
///
/// The caller has checked that `node` is not `account`.
///
/// # Errors
///
/// [`SaveError`], as [`save_node_addresses`] for the file and its folder. The
/// file is unchanged then, but for the same one case.
pub fn remove_node_address(
    profile_dir: &Path,
    node: &KnownNode,
    account: &KnownNode,
) -> Result<(), SaveError> {
    change_nodes(profile_dir, |listed| without(listed, node, account))
}

/// Writes the list of node addresses that `change` makes of the listed ones.
fn change_nodes(
    profile_dir: &Path,
    change: impl FnOnce(&[String]) -> Vec<String>,
) -> Result<(), SaveError> {
    rewrite(profile_dir, |current| {
        with_node_addresses(current, &LIMITS, node_address_ok, change)
    })
    .map_err(|error| save_error(error, node_list_error))
}

/// The listed addresses with `node` first, and no other address of the name
/// and port of `node`.
fn entry_first(listed: &[String], node: &KnownNode) -> Vec<String> {
    let others = listed.iter().filter(|text| {
        KnownNode::parse(text).is_ok_and(|known| known.endpoint() != node.endpoint())
    });
    std::iter::once(node.address())
        .chain(others.cloned())
        .collect()
}

/// The listed addresses but the one of `node`, or `account` alone when no other
/// is left.
fn without(listed: &[String], node: &KnownNode, account: &KnownNode) -> Vec<String> {
    let mut left: Vec<String> = listed
        .iter()
        .filter(|text| !KnownNode::parse(text).is_ok_and(|known| known.address() == node.address()))
        .cloned()
        .collect();
    if left.is_empty() {
        left.push(account.address());
    }
    left
}

/// The error of a save for a list of nodes that was not changed.
const fn node_list_error(error: NodeListError) -> SaveError {
    match error {
        NodeListError::Current(error) => broken_file(error),
        NodeListError::New(ConfigError::TooManyAddresses { .. }) => SaveError::FullList,
        NodeListError::New(error) => SaveError::NewList(error),
    }
}

/// The error of a save for the error of the platform update; `refused` names
/// the one for new bytes that were not made.
fn save_error<E>(error: SettingsUpdateError<E>, refused: impl FnOnce(E) -> SaveError) -> SaveError {
    match error {
        SettingsUpdateError::File(error) => SaveError::Current(LoadError::File(error)),
        SettingsUpdateError::Compose(error) => refused(error),
        SettingsUpdateError::TooLarge => SaveError::TooLarge,
        SettingsUpdateError::Write(error) => SaveError::Write(error),
    }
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

/// Whether `address` is the stored form of a node, as the account library
/// writes it: the one check of the form, for the reader and the writer.
fn node_address_ok(address: &str) -> bool {
    KnownNode::parse(address).is_ok()
}

/// The most messages of one page of a history: fewer than the smallest number a
/// retention can keep. The page of a chat that has exactly as many messages as
/// the page is always numbered from 0, so with a full chat its newest message
/// would keep its place for ever, and nothing would tell a new one from it.
const MAX_PAGE_ROWS: u32 = {
    let library = fit(MAX_HISTORY_PAGE_SIZE as u128);
    let kept = MIN_RETENTION_ROWS - 1;
    if library < kept { library } else { kept }
};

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
        max: MAX_PAGE_ROWS,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LibraryRefusal {
    /// The unlock budget.
    #[error("the library refused the unlock budget")]
    UnlockBudget(#[source] KdfCause),
    /// The page size of the history.
    #[error("the library refused the history page size")]
    HistoryPage(#[source] HistoryPageSizeError),
    /// The bounds of the re-check.
    #[error("the library refused the re-check minutes")]
    Recheck(#[source] RecheckSettingsError),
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
