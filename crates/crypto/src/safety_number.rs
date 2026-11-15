// SPDX-License-Identifier: AGPL-3.0-only
//! The safety number of two accounts: 60 digits that two users compare to confirm they hold the
//! same identity keys (ADR 0001 section 2.11, spec flow F09).
//!
//! ```text
//! SafetyNumber = libsignal Fingerprint over (AccountId, identity key) of each side's AccountKeys,
//!                5200 iterations, shown as 60 digits in 12 groups of 5
//! ```
//!
//! The only constructor is [`SafetyNumber::between`]. It takes the [`AccountKeys`] of each side,
//! which exist only from a verified `IdentityDoc` or the account's own seed, and whose
//! `AccountId` commits to both identity keys (spec section 3.13.7). So the identifier hashed with
//! each classical key is the account of that key and its ML-DSA-87 key: two accounts that share a
//! classical key and differ in their PQ key have two numbers, and no function takes bytes, a lone
//! key or an identifier. The keys inside an [`AccountKeys`] passed their canonical-form checks
//! when it was made, so one pair of accounts has exactly one number.
//!
//! The number is the same from both sides: libsignal writes the smaller of the two 30-digit
//! halves first. It is public data (derived from two public keys) and is not a secret type: it
//! may be printed. It has no `PartialEq`, `Eq` or `Hash`, like [`crate::device_fingerprint`]: code
//! compares keys, and a person compares the number with [`SafetyNumber::matches_typed`].
//!
//! # Cost
//!
//! One number is 2 x 5200 rounds of SHA-512, about a million bytes hashed; the two `AccountId`
//! values come with the keys and are not hashed again. Compute it only on a user action (add a contact, show the number, verify it), never per
//! received message or record.
//!
//! # Randomness
//!
//! None: the libsignal `Fingerprint` is a pure function (ADR 0013 section 3.5).

use std::fmt;

use crate::account::ACCOUNT_ID_LEN;
use crate::error::{CryptoError, internal};
use crate::identity_records::AccountKeys;
use crate::keys::PUBLIC_KEY_LEN;
use crate::keys::fingerprint::{self, Participant};

/// The `version` argument of libsignal's `Fingerprint::new`. It is passed through only because
/// that function requires a value: it is not hashed into the 60 digits (libsignal
/// `rust/protocol/src/fingerprint.rs` l.170 hashes a fixed `0x0000` prefix) and reaches only the
/// scannable form, which this crate does not build. Value as in libsignal's
/// `fingerprint_test_v2` (l.313); ADR 0001 section 2.11.
const FINGERPRINT_VERSION: u32 = 2;

/// The `iterations` argument of libsignal's `Fingerprint::new`: SHA-512 rounds per side. The value
/// libsignal's display known-answer tests use (`fingerprint_test_v1` l.262 and
/// `fingerprint_test_v2` l.314); the tree has no default for callers. ADR 0001 section 2.11.
const FINGERPRINT_ITERATIONS: usize = 5200;

/// Digits of one number: 30 per side, five per chunk of five bytes (libsignal
/// `get_encoded_string`, l.42-64).
const DIGIT_COUNT: usize = 60;

/// Digits of one account's half of the number.
#[cfg(test)]
const HALF_DIGIT_COUNT: usize = DIGIT_COUNT / 2;

/// Digits in one displayed group.
const GROUP_LEN: usize = 5;

/// Separator between two displayed groups, and the only character that
/// [`SafetyNumber::matches_typed`] ignores.
const GROUP_SEPARATOR: char = ' ';

/// Bytes that the first SHA-512 round of one side hashes: the 2-byte `0x0000` prefix, the key, the
/// 32-byte identifier and the key again (libsignal l.177-180).
const FIRST_ROUND_BYTES: usize = 2 + PUBLIC_KEY_LEN + ACCOUNT_ID_LEN + PUBLIC_KEY_LEN;

/// Bytes that each later SHA-512 round hashes: the 64-byte previous digest and the key (libsignal
/// l.183-189).
const LATER_ROUND_BYTES: usize = 64 + PUBLIC_KEY_LEN;

/// Bytes the two fingerprint loops of one number hash, both sides. The exact-count tests of
/// `work_count` record it, and nothing else is hashed for a number. The
/// assertion pins the value, so a change of the iteration count or of the loop shape is a compile
/// error here and not a silent change of the cost.
const FINGERPRINT_HASHED_BYTES: usize =
    2 * (FIRST_ROUND_BYTES + (FINGERPRINT_ITERATIONS - 1) * LATER_ROUND_BYTES);

const _: () = assert!(FINGERPRINT_HASHED_BYTES == 1_008_806);

/// The safety number of two accounts. Public data; display it with [`fmt::Display`], 12 groups of
/// 5 digits separated by a space.
///
/// Holds exactly 60 ASCII digits, checked when it is made.
#[derive(Clone, Debug)]
pub struct SafetyNumber(String);

impl SafetyNumber {
    /// The number of the accounts of `local` and `remote`: the same from both sides.
    ///
    /// Each side is its classical identity key with its `AccountId`, both from the
    /// [`AccountKeys`] of the account, so the number covers the ML-DSA-87 key through the
    /// identifier. Cost: see the module documentation; call it on a user action only.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses the fixed values or returns a form that is
    /// not 60 ASCII digits; neither happens for validated keys.
    pub fn between(local: &AccountKeys, remote: &AccountKeys) -> Result<Self, CryptoError> {
        // One-line hook: `tools/dev/product-artifact-check.sh` reads only a single-line gated
        // `work_count` call. It sits before the work it counts and changes no result.
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(FINGERPRINT_HASHED_BYTES);
        let display = fingerprint::display_string(
            FINGERPRINT_VERSION,
            u32::try_from(FINGERPRINT_ITERATIONS).map_err(internal)?,
            &Participant {
                key: local.identity_public_key().curve_key(),
                account_id: local.account_id().as_bytes(),
            },
            &Participant {
                key: remote.identity_public_key().curve_key(),
                account_id: remote.account_id().as_bytes(),
            },
        )?;
        checked_digits(display).map(Self)
    }

    /// The 60 digits with no separator.
    #[must_use]
    pub fn digits(&self) -> &str {
        &self.0
    }

    /// Whether `typed` is this number: after removing the space character (U+0020, and no other
    /// character), exactly 60 ASCII digits equal to it.
    ///
    /// A tab, a no-break space, a letter, a digit of another script, a missing or an extra digit
    /// all fail. The answer is a plain `bool`, so a refusal carries none of the input.
    #[must_use]
    pub fn matches_typed(&self, typed: &str) -> bool {
        let mut expected = self.0.chars();
        let every_digit_equal = typed
            .chars()
            .filter(|&character| character != GROUP_SEPARATOR)
            .all(|character| expected.next() == Some(character));
        every_digit_equal && expected.next().is_none()
    }
}

impl fmt::Display for SafetyNumber {
    /// 12 groups of 5 digits, separated by a space.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, digit) in self.0.chars().enumerate() {
            if index > 0 && index % GROUP_LEN == 0 {
                fmt::Write::write_char(formatter, GROUP_SEPARATOR)?;
            }
            fmt::Write::write_char(formatter, digit)?;
        }
        Ok(())
    }
}

/// `display` if it is exactly 60 ASCII digits, so the invariant of [`SafetyNumber`] holds by
/// construction and not by trust in libsignal's output.
fn checked_digits(display: String) -> Result<String, CryptoError> {
    if display.len() == DIGIT_COUNT && display.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(display)
    } else {
        Err(CryptoError::Internal)
    }
}

#[cfg(test)]
mod tests;
