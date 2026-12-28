// SPDX-License-Identifier: AGPL-3.0-only
//! The name a user gives a held contact, which only the user sees: the checked text of a call
//! of the handle that sets it.
//!
//! The rule (1 to 128 bytes, no control character: the display-name rule of ADR 0011 section
//! 2.6.4) is `pigeon_store::local_names::LocalName`; this type is its public face, checked when
//! the caller makes it, so a refused text never reaches the owner thread or the file.

use pigeon_store::local_names::{LocalName, LocalNameError as StoreRefusal};

/// The checked local name of a contact. It names a contact of the user, so it has no `Debug`,
/// `Display` or `Serialize` (ADR 0028 section 2.9). It is never published, signed or sent.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalContactName(LocalName);

/// Why a text is no [`LocalContactName`]. It carries no byte of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LocalContactNameError {
    /// The text has no byte; removing a name is `Handle::clear_contact_local_name`.
    #[error("the local name is empty")]
    Empty,
    /// The text is longer than 128 bytes, the cap of a display name.
    #[error("the local name is longer than 128 bytes")]
    TooLong,
    /// The text holds a control character (U+0000 to U+001F, U+007F to U+009F).
    #[error("the local name holds a control character")]
    ControlCharacter,
}

impl From<StoreRefusal> for LocalContactNameError {
    fn from(refusal: StoreRefusal) -> Self {
        match refusal {
            StoreRefusal::Empty => Self::Empty,
            StoreRefusal::TooLong => Self::TooLong,
            StoreRefusal::ControlCharacter => Self::ControlCharacter,
        }
    }
}

impl LocalContactName {
    /// The name `text`.
    ///
    /// # Errors
    /// [`LocalContactNameError::Empty`], [`LocalContactNameError::TooLong`] (checked before the
    /// characters are scanned) and [`LocalContactNameError::ControlCharacter`].
    pub fn new(text: &str) -> Result<Self, LocalContactNameError> {
        Ok(Self(LocalName::new(text)?))
    }

    /// The text of the name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The checked name of the store, for the write.
    pub(super) fn into_store(self) -> LocalName {
        self.0
    }

    /// The name that the store read back.
    pub(super) const fn of_store(name: LocalName) -> Self {
        Self(name)
    }
}

#[cfg(test)]
mod tests;
