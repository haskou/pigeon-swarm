// SPDX-License-Identifier: AGPL-3.0-only
//! Whether the chat list shows the last message of a chat, kept in the settings
//! file of the profile (`docs/security/desktop-client.md` section 2.4).
//!
//! It is read with the rest of the settings at the start and written only
//! through [`settings::save_chat_previews`]. The value outlives a lock: the
//! next unlock of the same run shows what the person chose.

use std::cell::Cell;
use std::path::PathBuf;

use super::settings;
use crate::model::settings::Settings;
use crate::port::language::NotKept;
use crate::port::previews::PreviewStore;

/// The settings file of one profile folder, as the place that keeps the choice.
#[derive(Debug)]
pub struct SettingsPreviews {
    profile_dir: PathBuf,
    shown: Cell<bool>,
}

impl SettingsPreviews {
    /// The place for the profile in `profile_dir`, with the choice of
    /// `settings`, read from that folder.
    #[must_use]
    pub(super) const fn new(profile_dir: PathBuf, settings: &Settings) -> Self {
        Self {
            profile_dir,
            shown: Cell::new(settings.chat_previews()),
        }
    }
}

impl PreviewStore for SettingsPreviews {
    fn shown(&self) -> bool {
        self.shown.get()
    }

    fn keep(&self, shown: bool) -> Result<(), NotKept> {
        settings::save_chat_previews(&self.profile_dir, shown).map_err(|_| NotKept)?;
        self.shown.set(shown);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
