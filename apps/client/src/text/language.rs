// SPDX-License-Identifier: AGPL-3.0-only
//! The languages the client ships, and the message files of each.

/// A language of the client: its tag and its message files.
///
/// Its fields and its constructor are private to the translation layer, so
/// the only values are the constants below; a value that is not one of them
/// is not a language of the client.
#[derive(Debug, Clone, Copy)]
pub struct Language {
    tag: &'static str,
    files: &'static [&'static str],
}

impl Language {
    /// English: the first language and the one every other falls back to.
    pub const ENGLISH: Self = Self::new(
        "en",
        &[
            include_str!("../../messages/en/common.ftl"),
            include_str!("../../messages/en/first-run.ftl"),
            include_str!("../../messages/en/shell.ftl"),
            include_str!("../../messages/en/history.ftl"),
        ],
    );

    /// The language of the client when nothing else chooses one.
    pub const DEFAULT: Self = Self::ENGLISH;

    /// Every shipped language.
    pub const ALL: &'static [Self] = &[Self::ENGLISH];

    /// A language with the tag `tag` and the message files `files`.
    pub(super) const fn new(tag: &'static str, files: &'static [&'static str]) -> Self {
        Self { tag, files }
    }

    /// The language tag: the `lang` of the page and the plural rules of the
    /// messages.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        self.tag
    }

    /// The message files of this language, compiled into the program. Each
    /// holds the messages of one part of the client.
    #[must_use]
    pub const fn files(self) -> &'static [&'static str] {
        self.files
    }
}

/// Two languages are the same when their tags are: the tag names the language,
/// and the files are not read to tell two apart.
impl PartialEq for Language {
    fn eq(&self, other: &Self) -> bool {
        self.tag == other.tag
    }
}

impl Eq for Language {}
