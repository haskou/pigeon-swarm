// SPDX-License-Identifier: AGPL-3.0-only
//! The settings file of a profile, from its bytes to typed values (open
//! decision 8, as the owner accepted it).
//!
//! The file is a flat TOML table of at most [`MAX_LEN`] bytes of UTF-8, with a
//! closed list of keys ([`Key`]). This module only reads bytes it is given: it
//! does no I/O, and it holds no secret, because no secret may ever be in the
//! file (no password, seed, key, derivation cost, protection level or switch).
//!
//! Rules of this module:
//!
//! - Every failure is a [`ConfigError`] that names the key and both ends of
//!   its range where it has them. No error carries text of the file, no
//!   position in it, and nothing the parser said: an error of the parser is
//!   [`ConfigError::Malformed`] and nothing more, so a repeated key is
//!   `Malformed` too (the parser does not report it in typed form).
//! - A bad value is refused, never clamped: it never yields the default. A
//!   key that is missing takes its default.
//! - A node address is kept as typed here; the backend checks its form with
//!   the account library, which this module does not name.

use std::ops::RangeInclusive;

/// The most bytes a settings file may have.
pub const MAX_LEN: usize = 16 * 1024;

/// The most node addresses the file may name.
pub const MAX_NODE_ADDRESSES: usize = 4;

/// The rows of one page of history: range and default.
pub const HISTORY_PAGE_SIZE: Range = Range::new(1, 100, 50);

/// The shortest wait of the re-check of the own device list, in minutes. The
/// floor is that of the protocol (ADR 0027 section 8); the upper end is the
/// widest interval ADR 0027 states, so a setting can only tighten it.
pub const RECHECK_MIN_MINUTES: Range = Range::new(5, 45, 15);

/// The longest wait of the re-check of the own device list, in minutes, on
/// the same range.
pub const RECHECK_MAX_MINUTES: Range = Range::new(5, 45, 45);

/// The time the derivation of the key may take after an unlock, in
/// milliseconds (ADR on the password derivation, section 2.5.1).
pub const UNLOCK_BUDGET_MS: Range = Range::new(250, 3000, 1000);

/// The range of a number the file may hold, and the value of a missing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// The smallest value.
    pub min: u32,
    /// The largest value.
    pub max: u32,
    /// The value of a missing key.
    pub default: u32,
}

impl Range {
    const fn new(min: u32, max: u32, default: u32) -> Self {
        Self { min, max, default }
    }

    const fn span(self) -> RangeInclusive<u32> {
        self.min..=self.max
    }
}

/// A key of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// `node_addresses`: the nodes the account was published on.
    NodeAddresses,
    /// `history_page_size`: the rows of one page of history.
    HistoryPageSize,
    /// `recheck_min_minutes`: the shortest wait of the re-check.
    RecheckMinMinutes,
    /// `recheck_max_minutes`: the longest wait of the re-check.
    RecheckMaxMinutes,
    /// `unlock_budget_ms`: the time budget of the derivation.
    UnlockBudgetMs,
}

impl Key {
    /// Every key, in the order of the documentation.
    pub const ALL: [Self; 5] = [
        Self::NodeAddresses,
        Self::HistoryPageSize,
        Self::RecheckMinMinutes,
        Self::RecheckMaxMinutes,
        Self::UnlockBudgetMs,
    ];

    /// The name of the key in the file.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NodeAddresses => "node_addresses",
            Self::HistoryPageSize => "history_page_size",
            Self::RecheckMinMinutes => "recheck_min_minutes",
            Self::RecheckMaxMinutes => "recheck_max_minutes",
            Self::UnlockBudgetMs => "unlock_budget_ms",
        }
    }

    /// The key of the name `name`, if it is one of the list.
    fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.name() == name)
    }
}

/// Why the settings file was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// The file has more than [`MAX_LEN`] bytes.
    TooLarge,
    /// The file is not UTF-8.
    NotUtf8,
    /// The file is no TOML table, or names a key twice.
    Malformed,
    /// The file has a key that is not in the list. Its name is not kept: it
    /// is text of the file.
    UnknownKey,
    /// The key holds a value of the wrong kind.
    WrongKind {
        /// The key.
        key: Key,
    },
    /// The number of the key is outside its range.
    OutOfRange {
        /// The key.
        key: Key,
        /// The smallest value.
        min: u32,
        /// The largest value.
        max: u32,
    },
    /// The shortest wait of the re-check is longer than the longest.
    RecheckOrder,
    /// The list of node addresses is empty.
    NoAddress,
    /// The list has more than [`MAX_NODE_ADDRESSES`] addresses.
    TooManyAddresses {
        /// The most it may have.
        max: usize,
    },
    /// The list names one address twice.
    DuplicateAddress,
    /// An address does not have the form of a node address.
    BadAddress,
}

/// The settings of a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    node_addresses: Vec<String>,
    history_page_size: u32,
    recheck_min_minutes: u32,
    recheck_max_minutes: u32,
    unlock_budget_ms: u32,
}

impl Default for Settings {
    /// The settings of a profile with no file: every default, and no node.
    fn default() -> Self {
        Self {
            node_addresses: Vec::new(),
            history_page_size: HISTORY_PAGE_SIZE.default,
            recheck_min_minutes: RECHECK_MIN_MINUTES.default,
            recheck_max_minutes: RECHECK_MAX_MINUTES.default,
            unlock_budget_ms: UNLOCK_BUDGET_MS.default,
        }
    }
}

impl Settings {
    /// The node addresses, as the file has them; empty when it names none.
    #[must_use]
    pub fn node_addresses(&self) -> &[String] {
        &self.node_addresses
    }

    /// The rows of one page of history.
    #[must_use]
    pub const fn history_page_size(&self) -> u32 {
        self.history_page_size
    }

    /// The shortest and the longest wait of the re-check, in minutes.
    #[must_use]
    pub const fn recheck_minutes(&self) -> (u32, u32) {
        (self.recheck_min_minutes, self.recheck_max_minutes)
    }

    /// The time budget of the derivation, in milliseconds.
    #[must_use]
    pub const fn unlock_budget_ms(&self) -> u32 {
        self.unlock_budget_ms
    }

    /// Reads the settings from the bytes of the file. `address_ok` says
    /// whether a text has the form of a node address.
    ///
    /// # Errors
    ///
    /// The [`ConfigError`] of the first rule the file breaks.
    pub fn parse(bytes: &[u8], address_ok: impl Fn(&str) -> bool) -> Result<Self, ConfigError> {
        if bytes.len() > MAX_LEN {
            return Err(ConfigError::TooLarge);
        }
        let text = std::str::from_utf8(bytes).map_err(|_not_utf8| ConfigError::NotUtf8)?;
        // The error of the parser prints the line it failed on: it is
        // dropped here, unread.
        let table: toml::Table = text.parse().map_err(|_unread| ConfigError::Malformed)?;
        let mut settings = Self::default();
        for (name, value) in &table {
            let key = Key::named(name).ok_or(ConfigError::UnknownKey)?;
            match key {
                Key::NodeAddresses => {
                    settings.node_addresses = addresses(value, &address_ok)?;
                }
                Key::HistoryPageSize => {
                    settings.history_page_size = number(key, value, HISTORY_PAGE_SIZE)?;
                }
                Key::RecheckMinMinutes => {
                    settings.recheck_min_minutes = number(key, value, RECHECK_MIN_MINUTES)?;
                }
                Key::RecheckMaxMinutes => {
                    settings.recheck_max_minutes = number(key, value, RECHECK_MAX_MINUTES)?;
                }
                Key::UnlockBudgetMs => {
                    settings.unlock_budget_ms = number(key, value, UNLOCK_BUDGET_MS)?;
                }
            }
        }
        if settings.recheck_min_minutes > settings.recheck_max_minutes {
            return Err(ConfigError::RecheckOrder);
        }
        Ok(settings)
    }
}

/// The number of `key`, in `range`.
fn number(key: Key, value: &toml::Value, range: Range) -> Result<u32, ConfigError> {
    let found = value.as_integer().ok_or(ConfigError::WrongKind { key })?;
    let out_of_range = ConfigError::OutOfRange {
        key,
        min: range.min,
        max: range.max,
    };
    let found = u32::try_from(found).map_err(|_negative_or_huge| out_of_range)?;
    if range.span().contains(&found) {
        Ok(found)
    } else {
        Err(out_of_range)
    }
}

/// The list of node addresses: one to [`MAX_NODE_ADDRESSES`] distinct
/// strings, each of the form of a node address.
fn addresses(
    value: &toml::Value,
    address_ok: impl Fn(&str) -> bool,
) -> Result<Vec<String>, ConfigError> {
    let wrong_kind = ConfigError::WrongKind {
        key: Key::NodeAddresses,
    };
    let list = value.as_array().ok_or(wrong_kind)?;
    if list.is_empty() {
        return Err(ConfigError::NoAddress);
    }
    if list.len() > MAX_NODE_ADDRESSES {
        return Err(ConfigError::TooManyAddresses {
            max: MAX_NODE_ADDRESSES,
        });
    }
    let mut found: Vec<String> = Vec::with_capacity(list.len());
    for entry in list {
        let text = entry.as_str().ok_or(wrong_kind)?;
        if !address_ok(text) {
            return Err(ConfigError::BadAddress);
        }
        if found.iter().any(|earlier| earlier == text) {
            return Err(ConfigError::DuplicateAddress);
        }
        found.push(text.to_owned());
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
