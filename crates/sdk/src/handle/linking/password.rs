// SPDX-License-Identifier: AGPL-3.0-only
//! The current password, asked again before a linking sends the account (spec section 3.2, step 2),
//! before the password is changed (ADR 0008 section 2.10) and before the profile of this device is
//! deleted (ADR 0027 section 2.4).

use pigeon_crypto::{error::PasswordError, password::Password};
use zeroize::Zeroizing;

/// The password typed at the gate, wiped on drop. It is not [`Password`]: that type never crosses
/// the channel, because the crypto type is never classed for the queue (ADR 0028 section 2.9).
/// This one is spent by one `LinkSend`, one `ChangePassword` or one deletion of the profile, which
/// passes its bytes on as they are and drops it on every path out. It has no
/// `Debug`, `Display`, `Clone` or `Serialize`.
pub struct GatePassword(Zeroizing<Vec<u8>>);

/// Why a [`GatePassword`] was refused: the rules of an unlock password, which it does not copy.
/// It carries no character of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GatePasswordError {
    /// The password is empty.
    #[error("the password is empty")]
    Empty,
    /// The password is longer than a password can be.
    #[error("the password is too long")]
    TooLong,
    /// Any other refusal of the rules of an unlock password.
    #[error("the password cannot be used")]
    Unusable,
}

impl GatePassword {
    /// The password `typed`, checked by the rules of an unlock ([`Password::for_unlock`]); the
    /// bytes are kept as typed in a buffer of their exact size, because the gate normalizes them
    /// itself.
    ///
    /// # Errors
    /// [`GatePasswordError::Empty`] and [`GatePasswordError::TooLong`], as crypto gives them.
    pub fn new(typed: &str) -> Result<Self, GatePasswordError> {
        // The checked form drops (and is wiped) at the end of this statement.
        Password::for_unlock(typed).map_err(|error| match error {
            PasswordError::Empty => GatePasswordError::Empty,
            PasswordError::TooLong => GatePasswordError::TooLong,
            PasswordError::UnassignedCodePoint | PasswordError::TooShort => {
                GatePasswordError::Unusable
            }
        })?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(typed.len()));
        bytes.extend_from_slice(typed.as_bytes());
        Ok(Self(bytes))
    }

    /// The size of the buffer, to test that no spare room holds a copy.
    #[cfg(test)]
    pub(in crate::handle) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// The bytes the gate reads, as they were typed.
    pub(in crate::handle) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
