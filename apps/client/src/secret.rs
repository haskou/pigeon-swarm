// SPDX-License-Identifier: AGPL-3.0-only
//! The text of a secret the person typed, and the checks that read it.
//!
//! A secret here is a password, the seed group the person retypes or the whole
//! recovery seed of a restore or of the check of the paper copy. Its text comes
//! out of the submit event of its form once, goes into a [`SecretText`] at once
//! and from there to the account backend. Nothing else holds it: no model type,
//! no signal, no prop.
//!
//! [`SecretText`] implements no `Debug`, `Display`, `Clone`, `PartialEq` and no
//! `Default`, on purpose: a type that has it as a field cannot derive them, so
//! a model type (which derives `Debug` and `Clone`) cannot hold one. Its text
//! is wiped when it is dropped.
//!
//! The checks of this module answer with a verdict that holds no character and
//! no length, so a verdict can go into the model. The most it says is the place
//! of a character that a new password cannot hold.
//!
//! The copies before the text arrives here: the form data of the event gives
//! its values as a copy, so the text a [`SecretText`] wipes is that copy; the
//! form data of the UI runtime copy wipes its own when it is dropped, and the
//! global allocator of the binary zeroes every other block that the Rust code
//! frees.
//! Not wiped: the text in the page script and in the helper processes of the
//! webview, which this process cannot reach, and, on Linux, the blocks that
//! other code (`WebKitGTK`, `GLib`) frees in this process (the residual of the
//! security rules of the client).

use zeroize::Zeroizing;

use crate::port::password::{BrokenRule, PasswordRules};

/// A password, a seed group or a recovery seed as typed. Wiped when dropped.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Takes the value of a form field and wipes it when it is dropped. No
    /// further copy is made here. `value` is itself a copy: the event of the
    /// UI runtime keeps its own text of the field, which its form data wipes
    /// when it is dropped (see the module note).
    #[must_use]
    pub fn from_field(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The bytes of the text, for the entries of the account library that take
    /// a password. Called by the backend only.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The text, for the seed confirmation and the seed parser of the account
    /// library. Called by the backend only.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Whether nothing was typed. It says nothing else of the text.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The wiping text itself, lent for one call: the clear of a pasted seed
    /// (`backend/pasted_seed.rs`), which gives it to the platform call.
    /// [`Zeroizing`] can be printed and cloned, so the loan goes nowhere else.
    #[must_use]
    pub(crate) const fn wiping_text(&self) -> &Zeroizing<String> {
        &self.0
    }

    /// The text, copied out for a test double that proves where a planted
    /// secret went. It exists in test builds only.
    #[cfg(test)]
    pub(crate) fn planted(&self) -> String {
        self.0.as_str().to_owned()
    }
}

/// The two fields of a new password, as submitted: those of the protect step and
/// of the change of the password.
pub struct PasswordEntry {
    /// The password.
    password: SecretText,
    /// The password typed again.
    repeat: SecretText,
}

impl PasswordEntry {
    /// The two fields of one submit.
    #[must_use]
    pub const fn new(password: SecretText, repeat: SecretText) -> Self {
        Self { password, repeat }
    }
}

/// The two passwords of a change of the password, on their way to the backend.
/// The repeated copy of the new one was compared and dropped before.
pub struct ChangeEntry {
    /// The password that opens the account now.
    pub(crate) current: SecretText,
    /// The password that is to open it.
    pub(crate) new: SecretText,
}

impl ChangeEntry {
    /// The change from the password `current` to `new`.
    #[must_use]
    pub fn new(current: SecretText, new: SecretText) -> Self {
        Self { current, new }
    }
}

/// What the two password fields look like. It holds no character and no
/// length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVerdict {
    /// The two fields are the same, the password breaks no rule and neither end
    /// is a space.
    Ready,
    /// The two fields are the same, and the password breaks this rule of the
    /// account library.
    Breaks(BrokenRule),
    /// The two fields are the same, and the password starts or ends with a
    /// space. Spaces are kept as typed, so the person is told once.
    EdgeSpace,
    /// The two fields are different.
    Mismatch,
}

impl PasswordVerdict {
    /// Why the password is not handed on; `None` when it is. The person is told
    /// of a space at an end once: with `space_told` it is taken as typed.
    #[must_use]
    pub const fn refusal(self, space_told: bool) -> Option<PasswordRefusal> {
        match self {
            Self::Mismatch => Some(PasswordRefusal::Mismatch),
            Self::Breaks(rule) => Some(PasswordRefusal::Breaks(rule)),
            Self::EdgeSpace if !space_told => Some(PasswordRefusal::EdgeSpace),
            Self::EdgeSpace | Self::Ready => None,
        }
    }
}

/// Why a new password was not handed on. What was typed stays in its fields, to
/// be corrected; only the first space at an end empties the repeated one. It
/// holds no character and no length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordRefusal {
    /// The two fields are different.
    Mismatch,
    /// The password starts or ends with a space. Told once.
    EdgeSpace,
    /// The password breaks this rule.
    Breaks(BrokenRule),
}

impl PasswordRefusal {
    /// The field to correct, which takes the focus: `new` or `repeat`, as the
    /// form names its two fields.
    #[must_use]
    pub const fn to_correct<F: Copy>(self, new: F, repeat: F) -> F {
        match self {
            Self::Mismatch => repeat,
            Self::EdgeSpace | Self::Breaks(_) => new,
        }
    }
}

/// Compares the two fields, asks `rules` for a rule that the password breaks and
/// looks at its two ends, in this order: a password that is typed in two ways
/// has no one text to judge, and a space matters only in one that can be used.
///
/// The client has no rule of its own: `rules` asks the account library, which
/// judges the password again when it is set.
#[must_use]
pub fn judge(entry: &PasswordEntry, rules: &dyn PasswordRules) -> PasswordVerdict {
    let password = entry.password.as_str();
    if password != entry.repeat.as_str() {
        return PasswordVerdict::Mismatch;
    }
    if let Some(rule) = rules.broken_rule(&entry.password) {
        return PasswordVerdict::Breaks(rule);
    }
    let starts = password.chars().next().is_some_and(char::is_whitespace);
    let ends = password
        .chars()
        .next_back()
        .is_some_and(char::is_whitespace);
    if starts || ends {
        PasswordVerdict::EdgeSpace
    } else {
        PasswordVerdict::Ready
    }
}

/// The password of an entry. The repeated copy is dropped, and wiped, here.
#[must_use]
pub fn accept(entry: PasswordEntry) -> SecretText {
    entry.password
}

/// The characters of a seed group, without its check letter. The one source
/// of the number: the seed sheet of the port reads its groups by it, and tests
/// hold the pattern of the field and the words of the screens to it.
pub const GROUP_CHARACTERS: usize = 4;

/// The characters of a seed group with the check letter that follows them
/// (ADR 0001 section 2.5.1).
pub const GROUP_WITH_CHECK_LETTER: usize = GROUP_CHARACTERS + 1;

/// The shape of a typed seed group. It says nothing about the seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerShape {
    /// Four letters or digits, or five: the group with or without its check
    /// letter. Which of the two it was is not said.
    WholeGroup,
    /// Anything else: another count, a space, a sign.
    Malformed,
}

/// Looks at the length and the character class of a typed group, never at the
/// seed. A malformed answer is not sent for the check: the check discards the
/// seed on a wrong answer, and one slip of the finger must not cost a seed.
///
/// The two forms are those the account library takes (ADR 0001 section 2.5.1).
/// This rule is stricter than the library and never looser: the library also
/// skips spaces and dashes (section 2.1.2 there), and here an answer that has
/// one is not sent. Whether a check letter fits is not looked at here: a wrong
/// one has the right shape, is sent, and counts as a wrong answer.
#[must_use]
pub fn answer_shape(answer: &SecretText) -> AnswerShape {
    let text = answer.as_str();
    let whole = (GROUP_CHARACTERS..=GROUP_WITH_CHECK_LETTER).contains(&text.len());
    if whole && text.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        AnswerShape::WholeGroup
    } else {
        AnswerShape::Malformed
    }
}

#[cfg(test)]
mod tests;
