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
            include_str!("../../messages/en/profile.ftl"),
            include_str!("../../messages/en/start.ftl"),
            include_str!("../../messages/en/username.ftl"),
            include_str!("../../messages/en/notices.ftl"),
            include_str!("../../messages/en/removed.ftl"),
            include_str!("../../messages/en/requests.ftl"),
            include_str!("../../messages/en/security.ftl"),
            include_str!("../../messages/en/password.ftl"),
            include_str!("../../messages/en/signin-nodes.ftl"),
            include_str!("../../messages/en/node-account.ftl"),
        ],
    );

    /// Spanish, as written in Spain, in the informal second person.
    pub const SPANISH: Self = Self::new(
        "es",
        &[
            include_str!("../../messages/es/common.ftl"),
            include_str!("../../messages/es/first-run.ftl"),
            include_str!("../../messages/es/shell.ftl"),
            include_str!("../../messages/es/history.ftl"),
            include_str!("../../messages/es/profile.ftl"),
            include_str!("../../messages/es/start.ftl"),
            include_str!("../../messages/es/username.ftl"),
            include_str!("../../messages/es/notices.ftl"),
            include_str!("../../messages/es/removed.ftl"),
            include_str!("../../messages/es/requests.ftl"),
            include_str!("../../messages/es/security.ftl"),
            include_str!("../../messages/es/password.ftl"),
            include_str!("../../messages/es/signin-nodes.ftl"),
            include_str!("../../messages/es/node-account.ftl"),
        ],
    );

    /// The language of the client when nothing else chooses one.
    pub const DEFAULT: Self = Self::ENGLISH;

    /// Every shipped language.
    pub const ALL: &'static [Self] = &[Self::ENGLISH, Self::SPANISH];

    /// The language to start in, from the locale names the system gives, most
    /// specific first: the languages the person chose in the settings of macOS,
    /// or the environment (`LC_ALL`, `LC_MESSAGES`, `LANG`). The first one that
    /// is not empty decides, and only its language part counts (`es_MX.UTF-8` is
    /// Spanish). English, Spanish, and anything else is [`Self::DEFAULT`].
    #[must_use]
    pub fn from_locales<'a>(locales: impl IntoIterator<Item = &'a str>) -> Self {
        let Some(first) = locales.into_iter().find(|locale| !locale.is_empty()) else {
            return Self::DEFAULT;
        };
        let language = first.split(['_', '.', '@', '-']).next().unwrap_or_default();
        Self::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.tag.eq_ignore_ascii_case(language))
            .unwrap_or(Self::DEFAULT)
    }

    /// The shipped language whose tag is exactly `tag`.
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.tag == tag)
    }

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
