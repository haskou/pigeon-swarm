// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds of the history that this profile holds: set at open, read by every send and
//! receive.

use pigeon_core::history::settings::HistorySettings;

use crate::profile::{Profile, read_setting};

impl Profile {
    /// The history bounds of this profile.
    pub(crate) fn history_settings(&self) -> HistorySettings {
        read_setting(&self.history_settings)
    }
}

/// The setter of the history bounds for tests, in a module the product-artifact check knows by
/// name, so a build without the `test-support` feature carries none of it.
#[cfg(any(test, feature = "test-support"))]
mod test_support {
    use pigeon_core::history::settings::HistorySettings;

    use crate::profile::{Profile, write_setting};

    impl Profile {
        /// Sets the history bounds for the writes that follow, for tests only: a test fills a
        /// history to its bound without writing tens of megabytes. Held in memory, the default at
        /// every open.
        pub fn set_history_bounds_for_test(&self, settings: HistorySettings) {
            write_setting(&self.history_settings, settings);
        }
    }
}
