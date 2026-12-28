// SPDX-License-Identifier: AGPL-3.0-only
//! The choice of language kept in the settings file of the profile.
//!
//! The client writes two keys of that file, `language` and `node_addresses`
//! (`docs/security/desktop-client.md` section 2.4), one writer at a time. The
//! language is written only through [`settings::save_language`], and read with
//! the rest of the settings at the start.

use std::path::PathBuf;

use super::settings;
use crate::model::settings::{Language as Chosen, Settings};
use crate::port::language::{LanguageStore, NotKept};
use crate::text::Language;

/// The settings file of one profile folder, as the place that keeps the
/// choice of language.
#[derive(Debug, Clone)]
pub struct SettingsLanguage {
    profile_dir: PathBuf,
    saved: Option<Language>,
}

impl SettingsLanguage {
    /// The place for the profile in `profile_dir`, with the language that
    /// `settings` (read from that folder) names.
    #[must_use]
    pub(super) fn new(profile_dir: PathBuf, settings: &Settings) -> Self {
        Self {
            profile_dir,
            saved: settings
                .language()
                .and_then(|chosen| Language::from_tag(chosen.tag())),
        }
    }

    /// The language the file named when the profile was read; `None` when it
    /// names none.
    #[must_use]
    pub const fn saved(&self) -> Option<Language> {
        self.saved
    }
}

impl LanguageStore for SettingsLanguage {
    fn keep(&self, language: Language) -> Result<(), NotKept> {
        let chosen = Chosen::ALL
            .into_iter()
            .find(|candidate| candidate.tag() == language.tag())
            .ok_or(NotKept)?;
        settings::save_language(&self.profile_dir, chosen).map_err(|_| NotKept)
    }
}

#[cfg(test)]
mod tests;
