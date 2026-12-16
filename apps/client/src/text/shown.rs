// SPDX-License-Identifier: AGPL-3.0-only
//! The two kinds of text a component draws.
//!
//! A component takes no `String` and no `&str` for a text a person reads. It
//! takes one of two types, and the type says where the text comes from:
//!
//! - [`Message`] is a message of the client in the language of the person. Only
//!   [`Texts`](super::Texts) and the attribute functions of this layer make
//!   one, so a literal cannot be passed where a text is drawn: it does not
//!   compile.
//! - [`UserText`] is text that another person, a node or the person themselves
//!   wrote. Making one is the explicit act that marks the text as such; the
//!   screen draws it isolated ([`Untrusted`](crate::components::untrusted)).

use std::fmt;

/// A message of the client, formatted in the language of the person.
///
/// Its constructor is private to the translation layer. The type has no
/// `From<String>`, no `From<&str>` and no `Default`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message(String);

impl Message {
    /// A message made of `text`. Only the layer makes one.
    pub(in crate::text) const fn new(text: String) -> Self {
        Self(text)
    }

    /// A message made of any text, for a test of a component that has no key
    /// for the text it is given. Only test code can call it.
    #[cfg(test)]
    pub(crate) fn for_test(text: &str) -> Self {
        Self(text.to_owned())
    }

    /// A message with no text, as the second line of a card that has none.
    #[must_use]
    pub const fn empty() -> Self {
        Self(String::new())
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `true` when the message has no text, as the title of a notice that the
    /// design draws with none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for Message {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::ops::Deref for Message {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<String> for Message {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

impl PartialEq<str> for Message {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Message {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Text that comes from a person or a node: a name, a username, a message, the
/// address of a node. Making one marks the text; the screen draws it isolated
/// and never parses it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct UserText(String);

/// Prints the length of the text and never the text: a name or a message body
/// must not reach a log or a panic line through a `{:?}`.
impl fmt::Debug for UserText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UserText")
            .field("len", &self.0.len())
            .finish()
    }
}

impl UserText {
    /// The text of a person, as it came.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The text as it came.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for UserText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for UserText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for UserText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl From<Message> for UserText {
    /// A message of the client may be drawn where a person's text is: it only
    /// gets an isolate it does not need.
    fn from(message: Message) -> Self {
        Self(message.0)
    }
}
