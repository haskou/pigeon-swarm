// SPDX-License-Identifier: AGPL-3.0-only
//! The keychain calls of the T1 store (ADR 0004 section 15; ADR 0008 section 2.7): the typed
//! answers of the calls, and on macOS the calls themselves (`Keychain`, `turn_interaction_off`,
//! `interaction_allowed`).
//!
//! The leaf decides nothing: it returns the status of each call as it came (`CallError`), the
//! state bits of a keychain, the account names a search found and the stored value of one item.
//! A search returns attributes only, never the value (the query cannot ask for data), so the
//! value leaves the framework only through `Keychain::read_value`: its length is compared with
//! the expected one before any copy, it is copied once into a zeroizing buffer, and the
//! framework's buffer is wiped before it is freed (`take_value`).

use zeroize::Zeroizing;

/// A status code of the Security framework (`OSStatus`), as the call returned it. Not a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsStatus(i32);

impl OsStatus {
    /// The status `code`.
    #[must_use]
    pub const fn new(code: i32) -> Self {
        Self(code)
    }

    /// The numeric code (`errSec...`), for the caller's tables.
    #[must_use]
    pub const fn code(self) -> i32 {
        self.0
    }
}

/// Why a keychain call gave no answer. Carries no stored byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallError {
    /// The call returned this status.
    Status(OsStatus),
    /// The call cannot be made or its answer cannot be read: an argument that does not fit the
    /// call (a NUL byte, a length above `u32::MAX`), or an answer of another shape than the
    /// call promises (a missing reference, an attribute that is not a string).
    Malformed,
}

/// The state bits of a keychain (`SecKeychainGetStatus`). Bits outside the three below are
/// ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeychainState {
    unlocked: bool,
    readable: bool,
    writable: bool,
}

impl KeychainState {
    /// `kSecUnlockStateStatus`.
    const UNLOCKED: u32 = 1;
    /// `kSecReadPermStatus`.
    const READABLE: u32 = 2;
    /// `kSecWritePermStatus`.
    const WRITABLE: u32 = 4;

    /// The state of the status word `bits`.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self {
            unlocked: bits & Self::UNLOCKED != 0,
            readable: bits & Self::READABLE != 0,
            writable: bits & Self::WRITABLE != 0,
        }
    }

    /// Whether the keychain is unlocked.
    #[must_use]
    pub const fn is_unlocked(self) -> bool {
        self.unlocked
    }

    /// Whether the keychain may be read.
    #[must_use]
    pub const fn is_readable(self) -> bool {
        self.readable
    }

    /// Whether the keychain may be written.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        self.writable
    }
}

/// The attributes of one generic password the caller creates. The caller owns the values; none
/// of them is a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemAttributes<'a> {
    /// The service (`kSecServiceItemAttr`).
    pub service: &'a str,
    /// The account (`kSecAccountItemAttr`).
    pub account: &'a str,
    /// The label (`kSecLabelItemAttr`).
    pub label: &'a str,
}

/// An attribute search over the generic passwords of one keychain: the service, the account
/// when given, and at most `limit` answers. It returns the account of each match and never the
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Search<'a> {
    /// The service the matches have.
    pub service: &'a str,
    /// The account the matches have, or any account.
    pub account: Option<&'a str>,
    /// The most matches returned.
    pub limit: core::num::NonZeroU8,
}

/// What a read of one stored value found. No `Debug`, `Display` or `Clone`: it may hold the
/// value.
pub enum StoredValue {
    /// The value, exactly as long as the caller expected, in a buffer wiped on drop.
    Value(Zeroizing<Vec<u8>>),
    /// The stored value has this length, not the expected one: nothing was copied.
    WrongLength(usize),
}

/// Takes a stored value out of `framework`, the buffer the Security framework returned, and
/// wipes `framework` whole whatever its length: one copy into a zeroizing buffer when its length
/// is `expected_length`, none otherwise. The caller frees `framework` only after this returns.
#[cfg(any(test, target_os = "macos"))]
pub(crate) fn take_value(framework: &mut [u8], expected_length: usize) -> StoredValue {
    use zeroize::Zeroize as _;

    let taken = if framework.len() == expected_length {
        let mut value = Zeroizing::new(Vec::with_capacity(expected_length));
        value.extend_from_slice(framework);
        StoredValue::Value(value)
    } else {
        StoredValue::WrongLength(framework.len())
    };
    framework.zeroize();
    taken
}

#[cfg(target_os = "macos")]
pub use crate::sys::keychain::{Keychain, interaction_allowed, turn_interaction_off};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_keeps_its_code() {
        assert_eq!(OsStatus::new(-25300).code(), -25300);
        assert_eq!(OsStatus::new(0).code(), 0);
    }

    #[test]
    fn each_state_bit_is_read_alone() {
        let rows = [
            (0, (false, false, false)),
            (1, (true, false, false)),
            (2, (false, true, false)),
            (4, (false, false, true)),
            (7, (true, true, true)),
            (!1, (false, true, true)),
            (8, (false, false, false)),
        ];
        for (bits, (unlocked, readable, writable)) in rows {
            let state = KeychainState::from_bits(bits);
            assert_eq!(
                (
                    state.is_unlocked(),
                    state.is_readable(),
                    state.is_writable()
                ),
                (unlocked, readable, writable),
                "{bits:#x}"
            );
        }
    }

    #[test]
    fn a_value_of_the_expected_length_is_copied_once_and_the_framework_buffer_is_wiped() {
        let mut framework = vec![0x5a_u8; 32];
        let StoredValue::Value(value) = take_value(&mut framework, 32) else {
            panic!("a value of the expected length is taken");
        };
        assert_eq!(value.as_slice(), &[0x5a_u8; 32]);
        assert_eq!(value.capacity(), 32, "one allocation of the exact length");
        assert_eq!(framework, vec![0_u8; 32]);
    }

    #[test]
    fn a_value_of_another_length_is_not_copied_and_the_framework_buffer_is_wiped() {
        for length in [0, 31, 33, 4096] {
            let mut framework = vec![0xa5_u8; length];
            let StoredValue::WrongLength(found) = take_value(&mut framework, 32) else {
                panic!("a value of length {length} is refused");
            };
            assert_eq!(found, length);
            assert!(framework.iter().all(|byte| *byte == 0), "length {length}");
        }
    }
}
