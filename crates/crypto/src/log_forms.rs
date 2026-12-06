// SPDX-License-Identifier: AGPL-3.0-only
//! The one check of the log-secret tests: a captured log is searched for every
//! printed form of each value that must never reach it (ADR 0001 section
//! 2.7.2 items 1 and 3, and the handbook "Security rules"). Every log-secret
//! test of every crate takes its forms from here, because a test that looks for
//! hex alone stays green when a `?value` field leaks the value.
//!
//! Compiled only with the `test-support` feature, like [`crate::mothers`]; it
//! holds no key and no hook that product code calls. [`Watched::bytes`],
//! [`Watched::text`], [`Watched::debug`], [`Watched::display`] and
//! [`Watched::given`] name the forms; the first and the last [`MATCH_PREFIX`]
//! bytes are each matched. Whitespace and the `\n`, `\r`, `\t` escapes are
//! removed from the log and every form before a substring search, so a test
//! watches long values with no uniform bytes. Capture is the test's. The forms
//! and how the log is read: ADR 0001 section 2.7.4, `log_forms.rs`.

use std::fmt::{Debug, Display, Write as _};

/// How many leading (and trailing) bytes of a value must match for it to count
/// as printed: long enough that two random values never collide, short enough
/// that a value cut short by a `Debug` implementation is still caught.
pub const MATCH_PREFIX: usize = 12;

/// The printed form in which a watched value was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Lowercase hexadecimal of the bytes.
    LowerHex,
    /// Uppercase hexadecimal of the bytes.
    UpperHex,
    /// The decimal byte list that `derive(Debug)` prints (`[1, 2, 3]`, also
    /// inside a newtype or a struct, and one number per line in `{:#?}`).
    DecimalList,
    /// The hexadecimal list that `{:x?}` and `{:02x?}` print, with or without the
    /// `0x` prefix of `{:#x?}` (`[c0, c5]`, `[0xc0, 0xc5]`).
    HexList,
    /// The escape of each byte as `\xNN`, and as `<[u8]>::escape_ascii` prints
    /// it (printable ASCII stays as it is, as in the `Debug` of `bytes::Bytes`).
    EscapedBytes,
    /// The bytes read as UTF-8 text, or the whole text of a text value.
    RawText,
    /// The text as the `Debug` of a `str` escapes it.
    EscapedText,
    /// The `{:?}` or `{:#?}` text of the value.
    DebugText,
    /// The `{}` text of the value.
    DisplayText,
    /// A text the test named itself.
    Given,
}

/// A value found in a log, and the form it was printed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leak {
    /// What the value is, as the test named it.
    pub label: String,
    /// The form that was found.
    pub form: Form,
}

/// A value that must not reach a log, with every form to search for.
pub struct Watched {
    label: String,
    forms: Vec<(Form, String)>,
}

/// `text` without any whitespace and without the escaped whitespace `\n`, `\r`
/// and `\t` that a `Debug`-printed `str` holds in place of a line break: the
/// shape both sides are compared in. A pretty `{:#?}` that was formatted into a
/// string field reaches the log with those escapes between the numbers.
fn squeezed(text: &str) -> String {
    let unbroken: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    ["\\n", "\\r", "\\t"]
        .iter()
        .fold(unbroken, |text, escape| text.replace(escape, ""))
}

/// The slices of `bytes` that stand for it: the first [`MATCH_PREFIX`] bytes
/// and, when the value is longer, the last [`MATCH_PREFIX`] bytes.
fn ends_of(bytes: &[u8]) -> Vec<&[u8]> {
    let mut ends = vec![&bytes[..bytes.len().min(MATCH_PREFIX)]];
    if bytes.len() > MATCH_PREFIX {
        ends.push(&bytes[bytes.len() - MATCH_PREFIX..]);
    }
    ends
}

/// Every printed form of the byte slice `part`; the `escape_ascii` print of it
/// is a form of kind `ascii_form` (the bytes of a text value escape like the
/// `Debug` of a `str`, so it is that kind there).
fn forms_of_bytes(part: &[u8], ascii_form: Form) -> Vec<(Form, String)> {
    let mut lower = String::new();
    let mut upper = String::new();
    let mut escaped = String::new();
    for byte in part {
        let _ = write!(lower, "{byte:02x}");
        let _ = write!(upper, "{byte:02X}");
        let _ = write!(escaped, "\\x{byte:02x}");
    }
    let decimal = part.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let list = |each: fn(&u8) -> String| part.iter().map(each).collect::<Vec<_>>().join(",");
    let mut forms = vec![
        (Form::LowerHex, lower),
        (Form::UpperHex, upper),
        (Form::DecimalList, decimal),
        (Form::HexList, list(|byte| format!("{byte:02x}"))),
        (Form::HexList, list(|byte| format!("{byte:x}"))),
        (Form::HexList, list(|byte| format!("0x{byte:02x}"))),
        (Form::HexList, list(|byte| format!("0x{byte:x}"))),
        (Form::EscapedBytes, escaped),
    ];
    let raw = std::str::from_utf8(part).map(squeezed);
    // Printable ASCII stays as it is in `escape_ascii`: when the whole slice is
    // printable that is the raw text, which has its own form.
    let ascii = squeezed(&part.escape_ascii().to_string());
    if raw.as_ref().map_or(true, |text| *text != ascii) {
        forms.push((ascii_form, ascii));
    }
    if let Ok(text) = raw {
        forms.push((Form::RawText, text));
    }
    forms
}

impl Watched {
    /// Watches the bytes of a value (see the module doc for the forms).
    ///
    /// # Panics
    ///
    /// When `bytes` is empty: the empty value is in every log.
    #[must_use]
    pub fn bytes(label: &str, bytes: &[u8]) -> Self {
        assert!(!bytes.is_empty(), "{label}: an empty value is in every log");
        let forms = ends_of(bytes)
            .into_iter()
            .flat_map(|part| forms_of_bytes(part, Form::EscapedBytes))
            .collect();
        Self::from_forms(label, forms)
    }

    /// Watches a text secret (a password): the forms of its bytes, the text as
    /// it is and the text as the `Debug` of a `str` escapes it.
    ///
    /// # Panics
    ///
    /// When `text` is empty.
    #[must_use]
    pub fn text(label: &str, text: &str) -> Self {
        assert!(!text.is_empty(), "{label}: an empty value is in every log");
        let mut forms: Vec<(Form, String)> = ends_of(text.as_bytes())
            .into_iter()
            .flat_map(|part| forms_of_bytes(part, Form::EscapedText))
            .collect();
        let raw = squeezed(text);
        let escaped = squeezed(&text.escape_debug().to_string());
        // A text with nothing to escape prints the same either way: one form.
        if escaped != raw {
            forms.push((Form::EscapedText, escaped));
        }
        forms.push((Form::RawText, raw));
        Self::from_forms(label, forms)
    }

    /// Watches texts the test names itself, each as one form.
    ///
    /// # Panics
    ///
    /// When `texts` is empty or one of them is empty.
    #[must_use]
    pub fn given(label: &str, texts: &[&str]) -> Self {
        assert!(!texts.is_empty(), "{label}: no text to watch");
        let forms = texts
            .iter()
            .map(|text| {
                assert!(!text.is_empty(), "{label}: an empty text is in every log");
                (Form::Given, squeezed(text))
            })
            .collect();
        Self::from_forms(label, forms)
    }

    /// Adds the `{:?}` and the `{:#?}` text of `value`, which is not always its
    /// bytes (a newtype prints `AccountId([1, 2, ..])`).
    #[must_use]
    pub fn debug(mut self, value: &dyn Debug) -> Self {
        self.forms
            .push((Form::DebugText, squeezed(&format!("{value:?}"))));
        self.forms
            .push((Form::DebugText, squeezed(&format!("{value:#?}"))));
        self
    }

    /// Adds the `{}` text of `value`.
    #[must_use]
    pub fn display(mut self, value: &dyn Display) -> Self {
        self.forms
            .push((Form::DisplayText, squeezed(&value.to_string())));
        self
    }

    fn from_forms(label: &str, forms: Vec<(Form, String)>) -> Self {
        Self {
            label: label.to_owned(),
            forms: forms
                .into_iter()
                .filter(|(_, form)| !form.is_empty())
                .collect(),
        }
    }
}

/// Every watched value that `log` prints, once per form found.
#[must_use]
pub fn leaks(log: &str, watched: &[Watched]) -> Vec<Leak> {
    let log = squeezed(log);
    let mut found: Vec<Leak> = Vec::new();
    for value in watched {
        for (form, text) in &value.forms {
            let leak = Leak {
                label: value.label.clone(),
                form: *form,
            };
            if log.contains(text.as_str()) && !found.contains(&leak) {
                found.push(leak);
            }
        }
    }
    found
}

/// The `Display`, the `Debug` and the pretty `Debug` text of `value`, one after
/// the other: every print a log call can make of an error or of a secret type.
/// A test hands it to [`assert_no_leaks`] as the log, so a later `derive(Debug)`
/// that prints input bytes turns the test red.
#[must_use]
pub fn every_print_of(value: &(impl Debug + Display + ?Sized)) -> String {
    format!("{value}\n{value:?}\n{value:#?}")
}

/// Fails the test when `log` prints any watched value. The message names the
/// value and the form, never the log.
///
/// # Panics
///
/// When [`leaks`] finds a value.
pub fn assert_no_leaks(log: &str, watched: &[Watched]) {
    let found = leaks(log, watched);
    assert!(
        found.is_empty(),
        "the log prints what must never be logged: {found:?}"
    );
}

#[cfg(test)]
mod tests;
