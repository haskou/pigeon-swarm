// SPDX-License-Identifier: AGPL-3.0-only
//! The validated bounds of the history: each value, its default and its range in one place.
//! [`HistorySettings::new`] checks both ranges and the relation between the values, so no caller
//! holds a bound that was not checked; [`HistorySettings::default`] gives the defaults. A value
//! is never clamped and never derived from the other one (ADR 0028 section 2.10).

const MIB: u64 = 1024 * 1024;

/// The smallest profile bound.
pub const MIN_PROFILE_BYTES: u64 = 4 * MIB;

/// The largest profile bound, and the default: the size at which opening the profile still
/// checks every page within the unlock budget on the reference box.
pub const MAX_PROFILE_BYTES: u64 = 64 * MIB;

/// The smallest conversation bound.
pub const MIN_CONVERSATION_BYTES: u64 = MIB;

/// The largest conversation bound, and the default: half the largest profile bound.
pub const MAX_CONVERSATION_BYTES: u64 = 32 * MIB;

/// One value that [`HistorySettings::new`] checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryValue {
    /// The charged bytes of the whole profile.
    ProfileBytes,
    /// The charged bytes of one conversation.
    ConversationBytes,
}

/// Why a pair of bounds is refused. No variant carries a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HistorySettingsError {
    /// A value is outside its allowed range.
    #[error("a history bound is outside its allowed range")]
    OutOfRange(HistoryValue),
    /// Twice the conversation bound is above the profile bound: one contact could hold more
    /// than half of the history.
    #[error("twice the conversation bound is above the profile bound")]
    ConversationAboveHalfProfile,
}

/// The raw bounds, before [`HistorySettings::new`] checks them. `Default` holds the defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryValues {
    /// The charged bytes the whole history may hold. Default 64 MiB, allowed 4 MiB to 64 MiB.
    pub profile_bytes: u64,
    /// The charged bytes one conversation may hold. Default 32 MiB, allowed 1 MiB to 32 MiB and
    /// at most half the profile bound.
    pub conversation_bytes: u64,
}

impl Default for HistoryValues {
    fn default() -> Self {
        Self {
            profile_bytes: MAX_PROFILE_BYTES,
            conversation_bytes: MAX_CONVERSATION_BYTES,
        }
    }
}

/// The two bounds, each inside its range and related as the history needs. Built only by
/// [`HistorySettings::new`] or [`HistorySettings::default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HistorySettings {
    values: HistoryValues,
}

impl HistorySettings {
    /// The settings of `values`: the profile range first, then the conversation range, then the
    /// relation.
    ///
    /// # Errors
    /// [`HistorySettingsError::OutOfRange`] for the first value outside its range;
    /// [`HistorySettingsError::ConversationAboveHalfProfile`] when twice the conversation bound
    /// is above the profile bound.
    pub fn new(values: HistoryValues) -> Result<Self, HistorySettingsError> {
        if !(MIN_PROFILE_BYTES..=MAX_PROFILE_BYTES).contains(&values.profile_bytes) {
            return Err(HistorySettingsError::OutOfRange(HistoryValue::ProfileBytes));
        }
        if !(MIN_CONVERSATION_BYTES..=MAX_CONVERSATION_BYTES).contains(&values.conversation_bytes) {
            return Err(HistorySettingsError::OutOfRange(
                HistoryValue::ConversationBytes,
            ));
        }
        if values.conversation_bytes * 2 > values.profile_bytes {
            return Err(HistorySettingsError::ConversationAboveHalfProfile);
        }
        Ok(Self { values })
    }

    /// The most charged bytes the whole history holds.
    #[must_use]
    pub const fn profile_bytes(&self) -> u64 {
        self.values.profile_bytes
    }

    /// The most charged bytes one conversation holds.
    #[must_use]
    pub const fn conversation_bytes(&self) -> u64 {
        self.values.conversation_bytes
    }
}
