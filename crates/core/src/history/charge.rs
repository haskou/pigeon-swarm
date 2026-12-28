// SPDX-License-Identifier: AGPL-3.0-only
//! What a history row is charged, and whether a new row fits (ADR 0028 section 2.10).
//!
//! Two scopes hold rows: one conversation, and the whole profile. [`admit`] gives the verdict
//! for one new row from the usage of both and checks the conversation first, so a conversation
//! at its own bound is refused as [`Scope::Conversation`] even when the profile is full too.
//! Charges and sums use saturating arithmetic: an overflow is a value above any bound, so it is
//! [`Room::Full`] and never wraps.

use super::settings::HistorySettings;

/// What every row costs on top of its stored value: its record name, tag and record cell, and
/// the row scan at open. The checking cost fits about 3 ms per MiB of value and about 3 us per
/// row, and a bound on value bytes alone would let one-byte texts make millions of rows.
pub const ROW_OVERHEAD: u64 = 1024;

/// The fixed part of the pointer record of a sent row, in bytes: the format byte, the account,
/// the index of the row, the number of devices of the send and the number of copies listed.
pub const POINTER_FIXED_BYTES: u64 = 1 + 32 + 8 + 1 + 1;

/// What each copy listed in a pointer costs, in bytes: the device byte and the copy id.
pub const POINTER_ENTRY_BYTES: u64 = 1 + 16;

/// The most devices one send reaches: the device ids are 1 to 127.
pub const MAX_SEND_DEVICES: u64 = 127;

/// What a sent row adds to the value bytes of its scopes on top of its own value: the pointer
/// record that joins it to its copies, charged as a row of its own ([`ROW_OVERHEAD`]) and for
/// its value at the full size of the `devices` the send reaches, at the first copy, so a later
/// entry in the pointer adds nothing and a prune of the row gives back exactly this.
#[must_use]
pub const fn pointer_charge(devices: u64) -> u64 {
    ROW_OVERHEAD
        .saturating_add(POINTER_FIXED_BYTES)
        .saturating_add(POINTER_ENTRY_BYTES.saturating_mul(devices))
}

/// The value bytes a sent row of the stored length `row_len` adds to its scopes: its own value
/// and its pointer ([`pointer_charge`]) for a send to `devices` devices.
#[must_use]
pub const fn sent_row_bytes(row_len: u64, devices: u64) -> u64 {
    row_len.saturating_add(pointer_charge(devices))
}

/// The rows and the stored value bytes of one scope, before the overhead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    rows: u64,
    value_bytes: u64,
}

impl Usage {
    /// The usage of `rows` rows whose stored values add up to `value_bytes`.
    #[must_use]
    pub const fn new(rows: u64, value_bytes: u64) -> Self {
        Self { rows, value_bytes }
    }

    /// How many rows the scope holds.
    #[must_use]
    pub const fn rows(&self) -> u64 {
        self.rows
    }

    /// The sum of the stored value lengths of the rows.
    #[must_use]
    pub const fn value_bytes(&self) -> u64 {
        self.value_bytes
    }

    /// The charged bytes: the value bytes plus [`ROW_OVERHEAD`] per row.
    #[must_use]
    pub const fn charged(&self) -> u64 {
        self.value_bytes
            .saturating_add(self.rows.saturating_mul(ROW_OVERHEAD))
    }

    /// The usage after one more row whose stored value is `value_len` bytes; `None` when a
    /// count would pass `u64::MAX`.
    #[must_use]
    pub const fn with_row(&self, value_len: u64) -> Option<Self> {
        let (Some(rows), Some(value_bytes)) = (
            self.rows.checked_add(1),
            self.value_bytes.checked_add(value_len),
        ) else {
            return None;
        };
        Some(Self { rows, value_bytes })
    }
}

/// The charge of one row whose stored value is `value_len` bytes.
#[must_use]
pub const fn row_charge(value_len: u64) -> u64 {
    value_len.saturating_add(ROW_OVERHEAD)
}

/// The scope whose bound a row would pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The conversation with one contact.
    Conversation,
    /// The whole profile.
    Profile,
}

/// The verdict on one new row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// The row fits both bounds: a total equal to a bound is accepted.
    Fits,
    /// The row would pass the bound of this scope; nothing is stored.
    Full(Scope),
}

/// Whether a row whose stored value is `value_len` bytes fits the conversation that holds
/// `conversation` and the profile that holds `profile`. The conversation is checked first.
#[must_use]
pub fn admit(
    settings: &HistorySettings,
    conversation: Usage,
    profile: Usage,
    value_len: u64,
) -> Room {
    admit_rows(settings, conversation, profile, Usage::new(1, value_len))
}

/// Whether the rows `added` fit together, as [`admit`] asks it for one: the texts of a message
/// request that go into the history at once, with the reply that follows them.
#[must_use]
pub fn admit_rows(
    settings: &HistorySettings,
    conversation: Usage,
    profile: Usage,
    added: Usage,
) -> Room {
    let charge = added.charged();
    if conversation.charged().saturating_add(charge) > settings.conversation_bytes() {
        Room::Full(Scope::Conversation)
    } else if profile.charged().saturating_add(charge) > settings.profile_bytes() {
        Room::Full(Scope::Profile)
    } else {
        Room::Fits
    }
}
