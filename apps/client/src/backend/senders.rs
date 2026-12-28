// SPDX-License-Identifier: AGPL-3.0-only
//! At which messages of a group a chat names the sender, kept in the settings
//! file of the profile (`docs/security/desktop-client.md` section 2.4).
//!
//! It is read with the rest of the settings at the start and written only
//! through [`settings::save_sender_place`]. The value outlives a lock: the next
//! unlock of the same run draws what the person chose.

use std::cell::Cell;
use std::path::PathBuf;

use super::settings;
use crate::model::settings::Settings;
use crate::port::language::NotKept;
use crate::port::senders::{SenderPlace, SenderStore};

/// The settings file of one profile folder, as the place that keeps the choice.
#[derive(Debug)]
pub struct SettingsSenders {
    profile_dir: PathBuf,
    place: Cell<SenderPlace>,
}

impl SettingsSenders {
    /// The place for the profile in `profile_dir`, with the choice of
    /// `settings`, read from that folder.
    #[must_use]
    pub(super) const fn new(profile_dir: PathBuf, settings: &Settings) -> Self {
        Self {
            profile_dir,
            place: Cell::new(settings.sender_place()),
        }
    }
}

impl SenderStore for SettingsSenders {
    fn place(&self) -> SenderPlace {
        self.place.get()
    }

    fn keep(&self, place: SenderPlace) -> Result<(), NotKept> {
        settings::save_sender_place(&self.profile_dir, place).map_err(|_| NotKept)?;
        self.place.set(place);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
