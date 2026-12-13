// SPDX-License-Identifier: AGPL-3.0-only
//! The languages the client ships, and the message files of each.

/// A language of the client. A closed list: a value that is not one of these
/// is not a language of the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// English: the first language and the one every other falls back to.
    English,
}

impl Language {
    /// The language of the client when nothing else chooses one.
    pub const DEFAULT: Self = Self::English;

    /// Every shipped language.
    pub const ALL: &'static [Self] = &[Self::English];

    /// The language tag: the `lang` of the page and the plural rules of the
    /// messages.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::English => "en",
        }
    }

    /// The message files of this language, compiled into the program. Each
    /// holds the messages of one part of the client.
    #[must_use]
    pub const fn files(self) -> &'static [&'static str] {
        match self {
            Self::English => &[
                include_str!("../../messages/en/common.ftl"),
                include_str!("../../messages/en/first-run.ftl"),
            ],
        }
    }
}
