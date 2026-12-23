// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of a person as the settings and the details show it: the
//! display name, the bio and the state of the two pictures.
//!
//! Client types only. A picture never enters the client: the backend reads
//! only whether a picture is there, and drops its bytes, so no picture byte
//! can reach the model or the page. A name and a bio are untrusted text: their
//! `Debug` prints lengths and never the text.

use std::fmt;

use crate::port::chat::{ContactName, drawn_name};
use crate::port::first_run::DisplayName;
use crate::text::names::first_visible;

/// The most a display name can hold, in UTF-8 bytes: one for each plain letter
/// or digit. The backend compares it with the account library when it compiles.
pub const MAX_NAME_BYTES: usize = 128;

/// The most characters a bio can hold. The backend compares it with the
/// account library when it compiles.
pub const MAX_BIO_CHARS: usize = 190;

/// What a profile holds of one picture. Never the picture itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureState {
    /// The profile has no such picture.
    Absent,
    /// The account library accepted a picture. The client does not decode or
    /// show it.
    Present,
    /// The picture failed the check of the account library and is not shown;
    /// the rest of the profile is.
    Dropped,
}

/// A display name read from a profile. Untrusted text: a screen draws it as a
/// text node only.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileName(String);

impl ProfileName {
    /// The name `text`, as the account library gave it.
    #[must_use]
    pub(crate) const fn new(text: String) -> Self {
        Self(text)
    }

    /// The name as text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// Whether the profile has no name: one that draws nothing is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        first_visible(&self.0).is_none()
    }
}

impl fmt::Debug for ProfileName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileName")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// A bio read from a profile. Untrusted text, which may hold line feeds.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileBio(String);

impl ProfileBio {
    /// The bio `text`, as the account library gave it.
    #[must_use]
    pub(crate) const fn new(text: String) -> Self {
        Self(text)
    }

    /// The bio as text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }

    /// Whether the profile has no bio.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for ProfileBio {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileBio")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// A profile that the account library verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileView {
    /// The display name; empty when the profile has none.
    pub name: ProfileName,
    /// The bio; empty when the profile has none.
    pub bio: ProfileBio,
    /// The avatar.
    pub avatar: PictureState,
    /// The banner.
    pub banner: PictureState,
    /// Whether a node holds exactly this version. Always `true` for a
    /// contact, whose profile came from a node.
    pub published: bool,
}

impl ProfileView {
    /// The name the user bar shows for the own profile, or `None` when the
    /// profile has no name or one that draws nothing.
    #[must_use]
    pub fn own_name(&self) -> Option<ContactName> {
        drawn_name(self.name.text())
    }
}

/// A bio as the person typed it. The account library checks its length and
/// its characters.
#[derive(Clone, PartialEq, Eq)]
pub struct BioText(String);

impl BioText {
    /// What the person typed in the bio field.
    #[must_use]
    pub const fn typed(text: String) -> Self {
        Self(text)
    }

    /// The typed text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BioText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BioText")
            .field("bytes", &self.0.len())
            .finish()
    }
}

/// What the person typed on the form that edits the own profile: the whole
/// next version of the name and the bio.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfileEntry {
    /// The display name.
    pub name: DisplayName,
    /// The bio.
    pub bio: BioText,
}

impl fmt::Debug for ProfileEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileEntry")
            .field("name_bytes", &self.name.text().len())
            .field("bio", &self.bio)
            .finish()
    }
}

/// Why a profile was not read or not published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileFault {
    /// The account library refused a text, a picture or a size: nothing was
    /// signed. It does not say which.
    Refused,
    /// A newer version of the profile exists, published from another device.
    Stale,
    /// The node did not answer.
    Unreachable,
    /// The node answered and refused, did not know the account, or served
    /// another version than the one sent.
    NodeRefused,
    /// The account removed this device.
    DeviceRemoved,
    /// The store could not read or write the profile.
    Store,
    /// The account is closed, or the runtime ended.
    Closed,
    /// The queue of the account is full.
    Busy,
    /// Anything else.
    Unclassified,
}

#[cfg(test)]
mod tests;
