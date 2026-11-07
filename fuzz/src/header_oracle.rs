// SPDX-License-Identifier: AGPL-3.0-only
//! Oracle O1: every string `zbus` hands out of a parsed frame is what its type promises.
//!
//! The parser builds header names and body strings from received bytes; a name type that holds bytes
//! its own checked constructor refuses, or a `&str` that is not UTF-8, is a broken invariant of the
//! parser (HIGH). Each header string field (path, interface, member, error name, destination, sender)
//! goes through its checked constructor and `from_utf8`; each object path of a directly typed reply
//! goes through `ObjectPath::try_from`; a string carried inside a `Variant` goes through `from_utf8`
//! only, because `zbus` does not check a path on that route (finding F2: a known gap, LOW, which the
//! adapter's own `call_method` refuses).

use zbus::message::Header;
use zbus::names::{BusName, ErrorName, InterfaceName, MemberName, UniqueName};
use zbus::{Message, ObjectPath, OwnedObjectPath};

use crate::breach::Breach;
use crate::reply_types;

const ORACLE: &str = "O1";

/// The header string fields, in the order the oracle checks them.
pub const HEADER_STRING_FIELDS: [&str; 6] = [
    "path",
    "interface",
    "member",
    "error name",
    "destination",
    "sender",
];

fn utf8(field: &str, text: &str) -> Result<(), Breach> {
    std::str::from_utf8(text.as_bytes())
        .map(|_| ())
        .map_err(|_| Breach::high(ORACLE, format!("{field} is not UTF-8")))
}

fn checked(field: &str, text: &str, accepted: bool) -> Result<(), Breach> {
    utf8(field, text)?;
    if accepted {
        Ok(())
    } else {
        Err(Breach::high(
            ORACLE,
            format!("{field} {text:?} fails its checked constructor"),
        ))
    }
}

fn object_path(field: &str, text: &str) -> Result<(), Breach> {
    utf8(field, text)?;
    ObjectPath::try_from(text)
        .map(|_| ())
        .map_err(|_| Breach::high(ORACLE, format!("{field} {text:?} is not an object path")))
}

/// One header string field of [`HEADER_STRING_FIELDS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderStringField {
    /// The object path.
    Path,
    /// The interface name.
    Interface,
    /// The member name.
    Member,
    /// The error name.
    ErrorName,
    /// The bus name of the destination.
    Destination,
    /// The unique name of the sender.
    Sender,
}

impl HeaderStringField {
    /// Every field, in the order of [`HEADER_STRING_FIELDS`].
    pub const ALL: [Self; 6] = [
        Self::Path,
        Self::Interface,
        Self::Member,
        Self::ErrorName,
        Self::Destination,
        Self::Sender,
    ];

    /// The name of the field in [`HEADER_STRING_FIELDS`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        HEADER_STRING_FIELDS[self as usize]
    }
}

/// Checks the text `zbus` handed out for one header string field: UTF-8, then the checked constructor
/// of the field's type.
///
/// `zbus` 6.2.1 refuses a frame whose header string fails its constructor before it builds the message
/// (`parser::parse`), and a message it built from an unchecked name panics in `zbus` when its header is
/// read; so no message can carry such a text to this oracle, and this function is where the oracle's
/// own refusal is proved (`tests/parser.rs`).
///
/// # Errors
///
/// The HIGH [`Breach`] of a text the field's type does not accept.
pub fn check_header_string(field: HeaderStringField, text: &str) -> Result<(), Breach> {
    let name = field.name();
    match field {
        HeaderStringField::Path => object_path(name, text),
        HeaderStringField::Interface => checked(name, text, InterfaceName::try_from(text).is_ok()),
        HeaderStringField::Member => checked(name, text, MemberName::try_from(text).is_ok()),
        HeaderStringField::ErrorName => checked(name, text, ErrorName::try_from(text).is_ok()),
        HeaderStringField::Destination => checked(name, text, BusName::try_from(text).is_ok()),
        HeaderStringField::Sender => checked(name, text, UniqueName::try_from(text).is_ok()),
    }
}

/// Checks every header string field of `header`; returns how many were present.
///
/// # Errors
///
/// The HIGH [`Breach`] of the first field that fails.
pub fn check_header_strings(header: &Header<'_>) -> Result<usize, Breach> {
    let fields = [
        (
            HeaderStringField::Path,
            header.path().map(ObjectPath::as_str),
        ),
        (
            HeaderStringField::Interface,
            header.interface().map(InterfaceName::as_str),
        ),
        (
            HeaderStringField::Member,
            header.member().map(MemberName::as_str),
        ),
        (
            HeaderStringField::ErrorName,
            header.error_name().map(ErrorName::as_str),
        ),
        (
            HeaderStringField::Destination,
            header.destination().map(BusName::as_str),
        ),
        (
            HeaderStringField::Sender,
            header.sender().map(UniqueName::as_str),
        ),
    ];
    let mut present = 0;
    for (field, text) in fields {
        if let Some(text) = text {
            check_header_string(field, text)?;
            present += 1;
        }
    }
    Ok(present)
}

fn typed_paths<'a>(
    field: &str,
    paths: impl IntoIterator<Item = &'a OwnedObjectPath>,
) -> Result<(), Breach> {
    paths
        .into_iter()
        .try_for_each(|path| object_path(field, path.as_str()))
}

fn variant_strings<'a>(
    field: &str,
    texts: impl IntoIterator<Item = &'a str>,
) -> Result<(), Breach> {
    texts.into_iter().try_for_each(|text| utf8(field, text))
}

/// Decodes the body of `message` with every reply type of the adapter and checks each string that a
/// decode yields; returns how many reply types decoded.
///
/// # Errors
///
/// The HIGH [`Breach`] of the first string that fails.
pub fn check_body_strings(message: &Message) -> Result<usize, Breach> {
    let mut decoded = 0;
    if let Some(name) = reply_types::hello(message) {
        checked(
            "hello name",
            name.as_str(),
            UniqueName::try_from(name.as_str()).is_ok(),
        )?;
        decoded += 1;
    }
    if let Some(session) = reply_types::open_session(message) {
        typed_paths("session path", [&session])?;
        decoded += 1;
    }
    if let Some(path) = reply_types::object_path(message) {
        typed_paths("reply path", [&path])?;
        decoded += 1;
    }
    if reply_types::locked(message).is_some() {
        decoded += 1;
    }
    if let Some(collections) = reply_types::collections(message) {
        variant_strings(
            "collection path",
            collections.iter().map(|path| path.as_str()),
        )?;
        decoded += 1;
    }
    if let Some((unlocked, locked)) = reply_types::search(message) {
        typed_paths("search path", unlocked.iter().chain(&locked))?;
        decoded += 1;
    }
    if let Some(attributes) = reply_types::attributes(message) {
        variant_strings(
            "attribute",
            attributes
                .iter()
                .flat_map(|(key, value)| [key.as_str(), value.as_str()]),
        )?;
        decoded += 1;
    }
    if let Some((item, prompt)) = reply_types::create_item(message) {
        typed_paths("create path", [&item, &prompt])?;
        decoded += 1;
    }
    if let Some((session, _, _, content_type)) = reply_types::secret(message) {
        typed_paths("secret session", [&session])?;
        utf8("content type", &content_type)?;
        decoded += 1;
    }
    if let Some(detail) = reply_types::error_detail(message) {
        utf8("error detail", &detail)?;
        decoded += 1;
    }
    Ok(decoded)
}

/// Both halves of the oracle on one parsed frame.
///
/// # Errors
///
/// The first HIGH [`Breach`].
pub fn check_frame(message: &Message) -> Result<(), Breach> {
    check_header_strings(&message.header())?;
    check_body_strings(message)?;
    Ok(())
}
