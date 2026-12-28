// SPDX-License-Identifier: AGPL-3.0-only
//! A choice of the settings pages, kept in the settings file of the profile
//! (`docs/security/desktop-client.md` section 2.4).
//!
//! It is read with the rest of the settings at the start and written only
//! through the function of [`settings`] for its key. The value outlives a lock:
//! the next unlock of the same run takes what the person chose.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use super::settings::{self, SaveError};
use crate::model::settings::Settings;
use crate::port::choice::ChoiceStore;
use crate::port::language::NotKept;
use crate::port::senders::SenderPlace;

/// The settings file of one profile folder, as the place that keeps one choice.
pub struct SettingsChoice<T> {
    profile_dir: PathBuf,
    value: Cell<T>,
    /// Writes the key of this choice.
    save: fn(&Path, T) -> Result<(), SaveError>,
}

impl SettingsChoice<bool> {
    /// Whether the chat list shows the last message of a chat, for the profile
    /// in `profile_dir`, with the choice of `settings`, read from that folder.
    #[must_use]
    pub(super) const fn previews(profile_dir: PathBuf, settings: &Settings) -> Self {
        Self {
            profile_dir,
            value: Cell::new(settings.chat_previews()),
            save: settings::save_chat_previews,
        }
    }
}

impl SettingsChoice<SenderPlace> {
    /// At which messages of a group a chat names the sender, as
    /// [`SettingsChoice::previews`].
    #[must_use]
    pub(super) const fn senders(profile_dir: PathBuf, settings: &Settings) -> Self {
        Self {
            profile_dir,
            value: Cell::new(settings.sender_place()),
            save: settings::save_sender_place,
        }
    }
}

impl<T: Copy> ChoiceStore<T> for SettingsChoice<T> {
    fn value(&self) -> T {
        self.value.get()
    }

    fn keep(&self, value: T) -> Result<(), NotKept> {
        (self.save)(&self.profile_dir, value).map_err(|_| NotKept)?;
        self.value.set(value);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
