// SPDX-License-Identifier: AGPL-3.0-only
//! The password as the caller types it: bytes that must be UTF-8 text before
//! `pigeon-crypto` normalizes and checks them (ADR 0002 section 2.2).

use crate::error::KeyProtectionError;

/// The typed password `bytes` as text: the one decoding of every operation
/// that takes a password as bytes. The text borrows the bytes and is not
/// copied.
///
/// # Errors
/// [`KeyProtectionError::PasswordEncoding`] for bytes that are not UTF-8.
pub fn password_text(bytes: &[u8]) -> Result<&str, KeyProtectionError> {
    std::str::from_utf8(bytes).map_err(|_| KeyProtectionError::PasswordEncoding)
}

#[cfg(test)]
mod tests {
    use super::{KeyProtectionError, password_text};

    #[test]
    fn utf8_bytes_are_the_same_text() {
        assert_eq!(password_text("pässword".as_bytes()).unwrap(), "pässword");
    }

    #[test]
    fn bytes_that_are_not_utf8_are_the_encoding_error() {
        let refused = password_text(&[0x70, 0xff, 0x71]);

        assert!(
            matches!(refused, Err(KeyProtectionError::PasswordEncoding)),
            "{refused:?}"
        );
    }
}
