// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds of the history that this profile holds: set at open, read by every send and
//! receive.

use pigeon_core::history::settings::HistorySettings;

#[cfg(test)]
use crate::profile::write_setting;
use crate::profile::{Profile, read_setting};

impl Profile {
    /// The history bounds of this profile.
    pub(crate) fn history_settings(&self) -> HistorySettings {
        read_setting(&self.history_settings)
    }

    /// Sets the history bounds for the writes that follow. Held in memory, the default at every
    /// open.
    #[cfg(test)]
    pub(crate) fn set_history_settings(&self, settings: HistorySettings) {
        write_setting(&self.history_settings, settings);
    }
}
