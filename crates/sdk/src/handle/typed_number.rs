// SPDX-License-Identifier: AGPL-3.0-only
//! The safety number a user typed, on its way to `verify_contact` and `reconfirm_contact`.

use zeroize::Zeroizing;

/// The text a user typed from the safety number the other party shows. It is not checked here: the
/// owner thread compares it with the number of the held contact through
/// `SafetyNumber::matches_typed`, which ignores the separators and gives a plain yes or no, so a
/// refusal never carries a digit.
///
/// It crosses the channel as a `wire_secret` type: no `Debug`, `Display`, `Clone` or `Serialize`,
/// so no log line prints the digits, and its buffer is wiped on drop.
pub struct TypedSafetyNumber(Zeroizing<String>);

impl TypedSafetyNumber {
    /// The number `typed`, copied as typed into a buffer of its exact size.
    #[must_use]
    pub fn new(typed: &str) -> Self {
        let mut text = Zeroizing::new(String::with_capacity(typed.len()));
        text.push_str(typed);
        Self(text)
    }

    /// The text, as it was typed.
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    /// The size of the buffer, to test that no spare room holds a copy.
    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.0.capacity()
    }
}
