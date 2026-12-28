// SPDX-License-Identifier: AGPL-3.0-only
//! The settings file of a profile, from its bytes to typed values and back for
//! the four keys the client writes (`docs/security/desktop-client.md` section
//! 2.4).
//!
//! The file is a flat TOML table of at most [`MAX_LEN`] bytes of UTF-8, with a
//! closed list of keys ([`Key`]). This module only reads and renders bytes it
//! is given: it does no I/O, and it holds no secret, because no secret may ever
//! be in the file (no password, seed, key, derivation cost, protection level or
//! switch). The client writes `language` ([`with_language`]), `chat_previews`
//! ([`with_chat_previews`]), `sender_place` ([`with_sender_place`]) and
//! `node_addresses` ([`with_node_addresses`]); a rewrite keeps every other value
//! and drops the comments.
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
//! - A node address is kept as given here; the backend checks its form with
//!   the account library, which this module does not name.
//! - The ranges and defaults of the numbers are a [`Limits`] value the caller
//!   gives; the backend builds it from the bounds of the account library.

use std::ops::RangeInclusive;

use thiserror::Error;

use crate::port::senders::SenderPlace;

/// The most bytes a settings file may have: the limit of the platform reader
/// and writer.
pub const MAX_LEN: usize = pigeon_platform::key_files::SETTINGS_FILE_MAX_LEN;

/// The most node addresses the file may name.
pub const MAX_NODE_ADDRESSES: usize = 4;

/// The widest wait the client allows the re-check of the own device list, in
/// minutes: the widest interval ADR 0027 states, so a setting can only
/// tighten it. The client owns this number; the floor and the defaults come
/// from the account library.
pub const RECHECK_CEILING_MINUTES: u32 = 45;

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
    /// Whether the default is a value the range accepts.
    const fn holds_default(self) -> bool {
        self.min <= self.default && self.default <= self.max
    }

    const fn span(self) -> RangeInclusive<u32> {
        self.min..=self.max
    }
}

/// The ranges and defaults of the number keys.
///
/// The model names no account library: the backend builds this value from
/// the library's own bounds, so no number is copied here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The rows of one page of history.
    pub history_page_size: Range,
    /// The shortest wait of the re-check of the own device list, in minutes.
    pub recheck_min_minutes: Range,
    /// The longest wait of the re-check, in minutes.
    pub recheck_max_minutes: Range,
    /// The time the derivation of the key may take after an unlock, in
    /// milliseconds (ADR 0002 section 2.5).
    pub unlock_budget_ms: Range,
}

impl Limits {
    /// The limits for a page size range, a re-check `floor` (the protocol
    /// floor, ADR 0027 section 8) with its two default waits, and a budget
    /// range. Both re-check waits run from `floor` to
    /// [`RECHECK_CEILING_MINUTES`].
    ///
    /// # Panics
    ///
    /// When a default lies outside its range, or the default shortest wait is
    /// longer than the default longest. Called in a constant, this stops the
    /// build.
    #[must_use]
    pub const fn new(
        history_page_size: Range,
        recheck_floor_minutes: u32,
        recheck_default_minutes: (u32, u32),
        unlock_budget_ms: Range,
    ) -> Self {
        assert!(
            history_page_size.holds_default() && unlock_budget_ms.holds_default(),
            "a default lies outside its range"
        );
        assert!(
            recheck_floor_minutes <= recheck_default_minutes.0
                && recheck_default_minutes.0 <= recheck_default_minutes.1
                && recheck_default_minutes.1 <= RECHECK_CEILING_MINUTES,
            "the re-check defaults are not in order within floor and ceiling"
        );
        Self {
            history_page_size,
            recheck_min_minutes: Range {
                min: recheck_floor_minutes,
                max: RECHECK_CEILING_MINUTES,
                default: recheck_default_minutes.0,
            },
            recheck_max_minutes: Range {
                min: recheck_floor_minutes,
                max: RECHECK_CEILING_MINUTES,
                default: recheck_default_minutes.1,
            },
            unlock_budget_ms,
        }
    }
}

/// A key of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// `node_addresses`: known nodes. A start value for an account that keeps no
    /// node, and not the node of the account, which its encrypted profile holds.
    NodeAddresses,
    /// `history_page_size`: the rows of one page of history.
    HistoryPageSize,
    /// `recheck_min_minutes`: the shortest wait of the re-check.
    RecheckMinMinutes,
    /// `recheck_max_minutes`: the longest wait of the re-check.
    RecheckMaxMinutes,
    /// `unlock_budget_ms`: the time budget of the derivation.
    UnlockBudgetMs,
    /// `language`: the language the user chose.
    Language,
    /// `chat_previews`: whether the chat list shows the last message of a chat.
    ChatPreviews,
    /// `sender_place`: at which messages of a group a chat names the sender.
    SenderPlace,
}

impl Key {
    /// Every key, in the order of the documentation.
    pub const ALL: [Self; 8] = [
        Self::NodeAddresses,
        Self::HistoryPageSize,
        Self::RecheckMinMinutes,
        Self::RecheckMaxMinutes,
        Self::UnlockBudgetMs,
        Self::Language,
        Self::ChatPreviews,
        Self::SenderPlace,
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
            Self::Language => "language",
            Self::ChatPreviews => "chat_previews",
            Self::SenderPlace => "sender_place",
        }
    }

    /// The key of the name `name`, if it is one of the list.
    fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.name() == name)
    }
}

/// Why the settings file was refused. The texts name the rule and the key,
/// never text of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConfigError {
    /// The file has more than [`MAX_LEN`] bytes.
    #[error("the settings file is longer than {} bytes", MAX_LEN)]
    TooLarge,
    /// The file is not UTF-8.
    #[error("the settings file is not UTF-8 text")]
    NotUtf8,
    /// The file is no TOML table, or names a key twice, or a rewrite does not
    /// read back as the settings it was made from.
    #[error("the settings file is not a table of keys that each appear once")]
    Malformed,
    /// The file has a key that is not in the list. Its name is not kept: it
    /// is text of the file.
    #[error("the settings file has a key that is not a setting")]
    UnknownKey,
    /// The key holds a value of the wrong kind.
    #[error("the setting {} has a value of the wrong kind", .key.name())]
    WrongKind {
        /// The key.
        key: Key,
    },
    /// The number of the key is outside its range.
    #[error("the setting {} must be between {min} and {max}", .key.name())]
    OutOfRange {
        /// The key.
        key: Key,
        /// The smallest value.
        min: u32,
        /// The largest value.
        max: u32,
    },
    /// The shortest wait of the re-check is longer than the longest.
    #[error("{} is longer than {}", Key::RecheckMinMinutes.name(), Key::RecheckMaxMinutes.name())]
    RecheckOrder,
    /// The list of node addresses is empty.
    #[error("{} names no address", Key::NodeAddresses.name())]
    NoAddress,
    /// The list has more than [`MAX_NODE_ADDRESSES`] addresses.
    #[error("{} names more than {max} addresses", Key::NodeAddresses.name())]
    TooManyAddresses {
        /// The most it may have.
        max: usize,
    },
    /// The list names one address twice.
    #[error("{} names an address twice", Key::NodeAddresses.name())]
    DuplicateAddress,
    /// An address does not have the form of a node address.
    #[error("{} has an address that is not a node address", Key::NodeAddresses.name())]
    BadAddress,
    /// The language is none of the two the file may name.
    #[error("the setting {} must be \"{}\" or \"{}\"", .key.name(), .allowed[0], .allowed[1])]
    BadLanguage {
        /// The key.
        key: Key,
        /// The two values the key may hold.
        allowed: [&'static str; 2],
    },
    /// The place of the sender is none of the three the file may name.
    #[error(
        "the setting {} must be \"{}\", \"{}\" or \"{}\"",
        .key.name(), .allowed[0], .allowed[1], .allowed[2]
    )]
    BadSenderPlace {
        /// The key.
        key: Key,
        /// The three values the key may hold.
        allowed: [&'static str; 3],
    },
}

/// Why the list of node addresses was not changed: a rule that the file broke
/// before is told apart from one that only the new list breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NodeListError {
    /// The current file breaks a rule. No list of it was read.
    #[error("the settings file breaks a rule")]
    Current(#[source] ConfigError),
    /// The current file is good and the new one would break a rule.
    #[error("the new list of node addresses breaks a rule")]
    New(#[source] ConfigError),
}

/// A language the file may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// `"en"`.
    English,
    /// `"es"`.
    Spanish,
}

impl Language {
    /// Every language the file may name, in the order of the documentation.
    pub const ALL: [Self; 2] = [Self::English, Self::Spanish];

    /// The value in the file.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Spanish => "es",
        }
    }

    /// The language whose value in the file is exactly `text`: no trim, no
    /// case folding, no region.
    fn from_tag(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|language| language.tag() == text)
    }
}

/// The settings of a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    node_addresses: Vec<String>,
    history_page_size: u32,
    recheck_min_minutes: u32,
    recheck_max_minutes: u32,
    unlock_budget_ms: u32,
    language: Option<Language>,
    chat_previews: bool,
    sender_place: SenderPlace,
}

impl Settings {
    /// The settings of a profile with no file: every default of `limits`,
    /// and no node.
    #[must_use]
    pub fn defaults(limits: &Limits) -> Self {
        Self {
            node_addresses: Vec::new(),
            history_page_size: limits.history_page_size.default,
            recheck_min_minutes: limits.recheck_min_minutes.default,
            recheck_max_minutes: limits.recheck_max_minutes.default,
            unlock_budget_ms: limits.unlock_budget_ms.default,
            language: None,
            chat_previews: true,
            sender_place: SenderPlace::DEFAULT,
        }
    }

    /// The node addresses, as the file has them; empty when it names none. None
    /// of them is the node of the account by itself ([`Key::NodeAddresses`]).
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

    /// The language the file names; `None` when it names none.
    #[must_use]
    pub const fn language(&self) -> Option<Language> {
        self.language
    }

    /// Whether the chat list shows the last message of a chat and its time.
    #[must_use]
    pub const fn chat_previews(&self) -> bool {
        self.chat_previews
    }

    /// At which messages of a group a chat names the sender.
    #[must_use]
    pub const fn sender_place(&self) -> SenderPlace {
        self.sender_place
    }

    /// Reads the settings from the bytes of the file, each number within its
    /// range in `limits`. `address_ok` says whether a text has the form of a
    /// node address.
    ///
    /// # Errors
    ///
    /// The [`ConfigError`] of the first rule the file breaks.
    pub fn parse(
        bytes: &[u8],
        limits: &Limits,
        address_ok: impl Fn(&str) -> bool,
    ) -> Result<Self, ConfigError> {
        Self::from_table(&table_of(bytes)?, limits, address_ok)
    }

    /// The settings a table holds, each key validated into its type.
    fn from_table(
        table: &toml::Table,
        limits: &Limits,
        address_ok: impl Fn(&str) -> bool,
    ) -> Result<Self, ConfigError> {
        let mut settings = Self::defaults(limits);
        for (name, value) in table {
            let key = Key::named(name).ok_or(ConfigError::UnknownKey)?;
            match key {
                Key::NodeAddresses => {
                    settings.node_addresses = addresses(value, &address_ok)?;
                }
                Key::HistoryPageSize => {
                    settings.history_page_size = number(key, value, limits.history_page_size)?;
                }
                Key::RecheckMinMinutes => {
                    settings.recheck_min_minutes = number(key, value, limits.recheck_min_minutes)?;
                }
                Key::RecheckMaxMinutes => {
                    settings.recheck_max_minutes = number(key, value, limits.recheck_max_minutes)?;
                }
                Key::UnlockBudgetMs => {
                    settings.unlock_budget_ms = number(key, value, limits.unlock_budget_ms)?;
                }
                Key::Language => settings.language = Some(language(value)?),
                Key::ChatPreviews => {
                    settings.chat_previews =
                        value.as_bool().ok_or(ConfigError::WrongKind { key })?;
                }
                Key::SenderPlace => settings.sender_place = sender_place(value)?,
            }
        }
        if settings.recheck_min_minutes > settings.recheck_max_minutes {
            return Err(ConfigError::RecheckOrder);
        }
        Ok(settings)
    }
}

/// The table of the bytes of a file: the length, the encoding and the syntax.
fn table_of(bytes: &[u8]) -> Result<toml::Table, ConfigError> {
    if bytes.len() > MAX_LEN {
        return Err(ConfigError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_not_utf8| ConfigError::NotUtf8)?;
    // The error of the parser prints the line it failed on: it is dropped
    // here, unread.
    text.parse().map_err(|_unread| ConfigError::Malformed)
}

/// The bytes of the file `current` (`None`: no file) with the language set to
/// `language` and every other value as it was, all within `limits`.
///
/// # Errors
///
/// As `with_value`.
pub fn with_language(
    current: Option<&[u8]>,
    language: Language,
    limits: &Limits,
    address_ok: impl Fn(&str) -> bool,
) -> Result<Vec<u8>, ConfigError> {
    let value = toml::Value::String(language.tag().to_owned());
    with_value(current, Key::Language, value, limits, address_ok, |new| {
        new.language = Some(language);
    })
}

/// The bytes of the file `current` (`None`: no file) that says whether the chat
/// list shows the last message of a chat (`shown`), with every other value as it
/// was, all within `limits`.
///
/// # Errors
///
/// As `with_value`.
pub fn with_chat_previews(
    current: Option<&[u8]>,
    shown: bool,
    limits: &Limits,
    address_ok: impl Fn(&str) -> bool,
) -> Result<Vec<u8>, ConfigError> {
    let value = toml::Value::Boolean(shown);
    with_value(
        current,
        Key::ChatPreviews,
        value,
        limits,
        address_ok,
        |new| new.chat_previews = shown,
    )
}

/// The bytes of the file `current` (`None`: no file) that says at which messages
/// of a group a chat names the sender (`place`), with every other value as it
/// was, all within `limits`.
///
/// # Errors
///
/// As `with_value`.
pub fn with_sender_place(
    current: Option<&[u8]>,
    place: SenderPlace,
    limits: &Limits,
    address_ok: impl Fn(&str) -> bool,
) -> Result<Vec<u8>, ConfigError> {
    let value = toml::Value::String(place.tag().to_owned());
    with_value(
        current,
        Key::SenderPlace,
        value,
        limits,
        address_ok,
        |new| {
            new.sender_place = place;
        },
    )
}

/// The bytes of the file `current` with `key` set to `value`; `change` makes the
/// same change in the settings the file must read back as.
///
/// The current file is validated whole first; a file that breaks a rule is
/// refused, never repaired. The table is rendered again (its comments are
/// lost) and the result must read back as the changed settings.
///
/// # Errors
///
/// The [`ConfigError`] of the current file, or of the rendering when it does
/// not read back as intended.
fn with_value(
    current: Option<&[u8]>,
    key: Key,
    value: toml::Value,
    limits: &Limits,
    address_ok: impl Fn(&str) -> bool,
    change: impl FnOnce(&mut Settings),
) -> Result<Vec<u8>, ConfigError> {
    let mut table = current.map_or_else(|| Ok(toml::Table::new()), table_of)?;
    let mut expected = Settings::from_table(&table, limits, &address_ok)?;
    table.insert(key.name().to_owned(), value);
    change(&mut expected);
    verified(&table.to_string(), &expected, limits, address_ok)
}

/// The bytes of the file `current` (`None`: no file) with the node addresses
/// `change` makes of the ones the file names, and every other value as it was,
/// all within `limits`.
///
/// The current file is validated whole first; a file that breaks a rule is
/// refused, never repaired. `change` gets the addresses as the file has them
/// (none for a file without the key) and answers the new list. The new list
/// must be one to [`MAX_NODE_ADDRESSES`] distinct addresses of the form
/// `address_ok` accepts, and is never shortened to fit: a longer one is
/// refused. The table is rendered again (its comments are lost) and the
/// result must read back as the same settings with the new list.
///
/// # Errors
///
/// [`NodeListError`]: the current file breaks a rule, or the new list does, or
/// the rendering does not read back as intended.
pub fn with_node_addresses(
    current: Option<&[u8]>,
    limits: &Limits,
    address_ok: impl Fn(&str) -> bool,
    change: impl FnOnce(&[String]) -> Vec<String>,
) -> Result<Vec<u8>, NodeListError> {
    let mut table = current
        .map_or_else(|| Ok(toml::Table::new()), table_of)
        .map_err(NodeListError::Current)?;
    let mut expected =
        Settings::from_table(&table, limits, &address_ok).map_err(NodeListError::Current)?;
    let new = change(&expected.node_addresses);
    let list = toml::Value::Array(new.iter().cloned().map(toml::Value::String).collect());
    // The new list passes the one rule of the key before it is written.
    addresses(&list, &address_ok).map_err(NodeListError::New)?;
    table.insert(Key::NodeAddresses.name().to_owned(), list);
    expected.node_addresses = new;
    verified(&table.to_string(), &expected, limits, address_ok).map_err(NodeListError::New)
}

/// The rendered file, when it reads back as `expected`: within the limit and
/// equal in every value.
fn verified(
    rendered: &str,
    expected: &Settings,
    limits: &Limits,
    address_ok: impl Fn(&str) -> bool,
) -> Result<Vec<u8>, ConfigError> {
    let bytes = rendered.as_bytes();
    if Settings::parse(bytes, limits, address_ok)? != *expected {
        return Err(ConfigError::Malformed);
    }
    Ok(bytes.to_vec())
}

/// The language of `value`: exactly one of the two tags of the file.
fn language(value: &toml::Value) -> Result<Language, ConfigError> {
    let text = value
        .as_str()
        .ok_or(ConfigError::WrongKind { key: Key::Language })?;
    Language::from_tag(text).ok_or(ConfigError::BadLanguage {
        key: Key::Language,
        allowed: Language::ALL.map(Language::tag),
    })
}

/// The place of the sender of `value`: exactly one of the three tags of the file.
fn sender_place(value: &toml::Value) -> Result<SenderPlace, ConfigError> {
    let key = Key::SenderPlace;
    let text = value.as_str().ok_or(ConfigError::WrongKind { key })?;
    SenderPlace::from_tag(text).ok_or(ConfigError::BadSenderPlace {
        key,
        allowed: SenderPlace::ALL.map(SenderPlace::tag),
    })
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
