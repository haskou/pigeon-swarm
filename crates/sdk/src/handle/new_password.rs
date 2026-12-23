// SPDX-License-Identifier: AGPL-3.0-only
//! The new password of a password change, on its way to the owner thread (ADR 0002 section 2.2.1).

use pigeon_crypto::password::Password;
use zeroize::Zeroizing;

use super::HandleError;
use crate::ProfileError;

/// A new password, checked by the rules for setting one and wiped on drop. Like
/// [`GatePassword`](super::GatePassword) it is not the crypto type, which never crosses the
/// channel. It is spent by one `ChangePassword` and has no `Debug`, `Display`, `Clone` or
/// `Serialize`.
pub struct NewPassword(Zeroizing<Vec<u8>>);

impl NewPassword {
    /// The password `typed`, checked by the rules of a new password ([`Password::for_set`]); the
    /// bytes are kept as typed in a buffer of their exact size, because the change normalizes them
    /// itself.
    ///
    /// # Errors
    /// [`HandleError::PasswordUnchanged`] with a `Password` error, which names the rule and, for a
    /// character that a password cannot hold, its place
    /// ([`ProfileError::refused_character_position`]). Nothing was queued.
    pub fn new(typed: &str) -> Result<Self, HandleError> {
        // The checked form drops (and is wiped) at the end of this statement.
        Password::for_set(typed).map_err(|error| {
            HandleError::PasswordUnchanged(
                ProfileError::from(error).naming_the_refused_character(typed.as_bytes()),
            )
        })?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(typed.len()));
        bytes.extend_from_slice(typed.as_bytes());
        Ok(Self(bytes))
    }

    /// The size of the buffer, to test that no spare room holds a copy.
    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// The bytes the change reads, as they were typed.
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
