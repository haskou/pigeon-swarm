// SPDX-License-Identifier: AGPL-3.0-only
//! Where the name and the avatar of a sender stand in a chat, said in types of
//! the client.

/// At which messages of a group the name and the avatar of the sender are
/// drawn. A group is messages in a row of one sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderPlace {
    /// At every message.
    Each,
    /// At the first message of the group.
    First,
    /// At the last message of the group.
    Last,
}

impl SenderPlace {
    /// The place while the person chose none.
    pub const DEFAULT: Self = Self::Last;

    /// Every place, in the order of the page.
    pub const ALL: [Self; 3] = [Self::Each, Self::First, Self::Last];

    /// The value in the settings file.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Each => "each",
            Self::First => "first",
            Self::Last => "last",
        }
    }

    /// The place whose value in the file is exactly `text`: no trim and no case
    /// folding.
    #[must_use]
    pub fn from_tag(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|place| place.tag() == text)
    }
}

impl Default for SenderPlace {
    fn default() -> Self {
        Self::DEFAULT
    }
}
