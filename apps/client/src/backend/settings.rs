// SPDX-License-Identifier: AGPL-3.0-only
//! The settings of a profile, checked with the account library: the form of
//! each node address, and the time budget of the derivation as the library
//! types it. The rules of the file are those of
//! [`crate::model::settings`].
//!
//! Nothing here reads or writes the file.
// TODO(PS-1813): read and write the file through an owner-only reader and
// writer of the platform that follow no link and judge the open file.

use std::time::Duration;

use pigeon_sdk::{UnlockBudget, linking_code};

use crate::model::settings::{ConfigError, Key, Settings, UNLOCK_BUDGET_MS};

/// Reads the settings from the bytes of the file. Each node address must
/// have the form the account library accepts.
///
/// # Errors
///
/// The [`ConfigError`] of the first rule the file breaks.
pub fn parse(bytes: &[u8]) -> Result<Settings, ConfigError> {
    Settings::parse(bytes, |address| {
        linking_code::check_node_address(address).is_ok()
    })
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
