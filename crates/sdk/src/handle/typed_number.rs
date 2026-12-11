// SPDX-License-Identifier: AGPL-3.0-only
//! The safety number a user typed, on its way to `verify_contact` and `reconfirm_contact`.

use zeroize::Zeroizing;

use super::typed_text::bounded_wiping_copy;

/// The text a user typed from the safety number the other party shows. It is not checked here: the
/// owner thread compares it with the number of the held contact through
/// `SafetyNumber::matches_typed`, which ignores the separators and gives a plain yes or no, so a
/// refusal never carries a digit.
///
/// It crosses the channel as a `wire_secret` type: no `Debug`, `Display`, `Clone` or `Serialize`,
/// so no log line prints the digits, and its buffer is wiped on drop.
pub struct TypedSafetyNumber(Zeroizing<String>);

/// Why a [`TypedSafetyNumber`] was refused. It carries no digit of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TypedSafetyNumberError {
    /// The text is longer than `MAX_CODE_INPUT_BYTES` of `linking_code`.
    #[error("the text is longer than any typed safety number")]
    TooLong,
}

impl TypedSafetyNumber {
    /// The number `typed`, copied as typed into a buffer of its exact size.
    ///
    /// # Errors
    /// [`TypedSafetyNumberError::TooLong`] above `MAX_CODE_INPUT_BYTES` (1 024 bytes); nothing is
    /// copied then.
    pub fn new(typed: &str) -> Result<Self, TypedSafetyNumberError> {
        bounded_wiping_copy(typed)
            .map(Self)
            .ok_or(TypedSafetyNumberError::TooLong)
    }

    /// The text, as it was typed.
    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}
