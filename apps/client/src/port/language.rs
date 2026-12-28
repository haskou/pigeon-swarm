// SPDX-License-Identifier: AGPL-3.0-only
//! The place the language choice is kept, said in types of the client.
//!
//! The choice is written before the app changes language, so what is on
//! screen is what the next start shows. A write that fails changes nothing.

use crate::text::Language;

/// A choice of the settings could not be kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotKept;

/// Where the choice of language is kept.
pub trait LanguageStore {
    /// Keeps `language` as the choice of this device.
    ///
    /// # Errors
    /// [`NotKept`] when the choice could not be written; nothing changed.
    fn keep(&self, language: Language) -> Result<(), NotKept>;
}

/// Keeps the choice for this run only: nothing is written, so the next start
/// takes the saved language or the language of the system again. The shell
/// falls back to it when the root context has no place that keeps the choice.
#[derive(Debug, Clone, Copy, Default)]
pub struct RunOnlyLanguage;

impl LanguageStore for RunOnlyLanguage {
    fn keep(&self, _language: Language) -> Result<(), NotKept> {
        Ok(())
    }
}
