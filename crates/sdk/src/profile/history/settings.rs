// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds of the history that this profile holds: set at open, read by every send and
//! receive.

use pigeon_core::history::settings::HistorySettings;

use crate::profile::Profile;

impl Profile {
    /// The history bounds of this profile.
    pub(crate) fn history_settings(&self) -> HistorySettings {
        // A `Copy` value written in one assignment: a poisoned lock holds a whole value.
        *self
            .history_settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Sets the history bounds for the writes that follow. Held in memory, the default at every
    /// open.
    #[cfg(test)]
    pub(crate) fn set_history_settings(&self, settings: HistorySettings) {
        *self
            .history_settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = settings;
    }
}
