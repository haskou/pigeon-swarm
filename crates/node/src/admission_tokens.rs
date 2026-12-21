// SPDX-License-Identifier: AGPL-3.0-only
//! What the node owner sees of an admission token (ADR 0021 section 2.3.1): the
//! lifetime it is issued with, the id `list` shows and `revoke` takes, and the
//! outcomes of issuing and revoking.
//!
//! A token is stored only as its hash with its expiry, so the id is the first 8
//! bytes of the hash: it names a row and says nothing of the token. The file
//! that holds the rows is `store::AdmissionTokenFile`; the commands are in
//! [`crate::admission_cli`].

use std::{fmt, time::Duration};

use pigeon_crypto::admission_token::AdmissionTokenHash;
use pigeon_proto::mailbox_v1::limits::MAX_ADMISSION_TOKEN_LIFETIME_SECONDS;

use crate::store::StoreError;

/// The least `--ttl` of an issued token: one hour.
pub const MIN_TTL_SECS: u64 = 3_600;
/// The greatest `--ttl`: 30 days, the lifetime the public invitation also
/// allows for its expiry.
pub const MAX_TTL_SECS: u64 = MAX_ADMISSION_TOKEN_LIFETIME_SECONDS;
/// The `--ttl` of a token issued without one: 7 days.
pub const DEFAULT_TTL_SECS: u64 = 7 * 24 * 3_600;

/// Bytes of the hash that name a token to its owner.
pub const TOKEN_ID_BYTES: usize = 8;
/// Digits of a printed [`TokenId`].
pub const TOKEN_ID_DIGITS: usize = 2 * TOKEN_ID_BYTES;

/// Why a lifetime or an id is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenOptionError {
    /// The lifetime is not 1 hour to 30 days.
    #[error("--ttl must be {MIN_TTL_SECS} to {MAX_TTL_SECS} seconds (1 hour to 30 days)")]
    TtlOutOfRange,
    /// The lifetime is not written as a number of seconds, minutes, hours or days.
    #[error("--ttl is a whole number with the unit s, m, h or d, for example 7d")]
    TtlForm,
    /// The id is not 16 lower-case hexadecimal digits.
    #[error("a token id is {TOKEN_ID_DIGITS} lower-case hexadecimal digits")]
    IdForm,
}

/// How long an issued token stays good: 1 hour to 30 days, 7 days by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenTtl(Duration);

impl TokenTtl {
    /// The default, 7 days.
    pub const DEFAULT: Self = Self(Duration::from_secs(DEFAULT_TTL_SECS));

    /// A lifetime of `ttl`.
    ///
    /// # Errors
    /// [`TokenOptionError::TtlOutOfRange`] outside 1 hour to 30 days.
    pub fn new(ttl: Duration) -> Result<Self, TokenOptionError> {
        if (MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl.as_secs()) && ttl.subsec_nanos() == 0 {
            Ok(Self(ttl))
        } else {
            Err(TokenOptionError::TtlOutOfRange)
        }
    }

    /// A lifetime written as `<number><unit>`, the unit `s`, `m`, `h` or `d`.
    ///
    /// # Errors
    /// [`TokenOptionError::TtlForm`] for any other text,
    /// [`TokenOptionError::TtlOutOfRange`] outside 1 hour to 30 days.
    pub fn parse(text: &str) -> Result<Self, TokenOptionError> {
        let unit_at = text.len().saturating_sub(1);
        let (digits, unit) = text
            .split_at_checked(unit_at)
            .ok_or(TokenOptionError::TtlForm)?;
        let seconds_per_unit: u64 = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3_600,
            "d" => 86_400,
            _ => return Err(TokenOptionError::TtlForm),
        };
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(TokenOptionError::TtlForm);
        }
        let count: u64 = digits
            .parse()
            .map_err(|_| TokenOptionError::TtlOutOfRange)?;
        let seconds = count
            .checked_mul(seconds_per_unit)
            .ok_or(TokenOptionError::TtlOutOfRange)?;
        Self::new(Duration::from_secs(seconds))
    }

    /// The lifetime in milliseconds.
    #[must_use]
    pub fn millis(self) -> u64 {
        u64::try_from(self.0.as_millis()).unwrap_or(u64::MAX)
    }
}

impl Default for TokenTtl {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The id of a token: the first 8 bytes of its hash, which `list` shows and
/// `revoke` takes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenId([u8; TOKEN_ID_BYTES]);

impl TokenId {
    /// The id of the token with this hash.
    #[must_use]
    pub fn of(hash: &AdmissionTokenHash) -> Self {
        let mut id = [0; TOKEN_ID_BYTES];
        id.copy_from_slice(&hash.as_bytes()[..TOKEN_ID_BYTES]);
        Self(id)
    }

    /// An id from the stored bytes of a hash: its first 8 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; TOKEN_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// The 8 bytes, the prefix a stored hash starts with.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; TOKEN_ID_BYTES] {
        &self.0
    }

    /// Reads the printed form: exactly 16 lower-case hexadecimal digits.
    ///
    /// # Errors
    /// [`TokenOptionError::IdForm`] for any other text.
    pub fn parse(text: &str) -> Result<Self, TokenOptionError> {
        if text.len() != TOKEN_ID_DIGITS {
            return Err(TokenOptionError::IdForm);
        }
        let mut id = [0; TOKEN_ID_BYTES];
        let (pairs, _) = text.as_bytes().as_chunks::<2>();
        for (byte, &[high, low]) in id.iter_mut().zip(pairs) {
            let digit = |digit: u8| match digit {
                b'0'..=b'9' => Some(digit - b'0'),
                b'a'..=b'f' => Some(digit - b'a' + 10),
                _ => None,
            };
            let (Some(high), Some(low)) = (digit(high), digit(low)) else {
                return Err(TokenOptionError::IdForm);
            };
            *byte = (high << 4) + low;
        }
        Ok(Self(id))
    }
}

impl fmt::Display for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenId({self})")
    }
}

/// One unspent token as `list` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenEntry {
    /// The id to give `revoke`.
    pub id: TokenId,
    /// When the token stops being good, milliseconds since the Unix epoch.
    pub expires_at_ms: u64,
}

/// Why `issue` made no token.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// The file already holds `max_mailboxes` unexpired unspent tokens: more
    /// tokens than mailboxes the node keeps could never all be spent.
    #[error("the node already holds as many unspent admission tokens as it keeps mailboxes")]
    TooManyTokens,
    /// The registry file failed.
    #[error("cannot record the admission token")]
    Store(#[from] StoreError),
}

/// What `revoke` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// The one token with this id is gone.
    Revoked,
    /// No token has this id.
    Unknown,
    /// More than one token starts with this id; nothing was removed.
    Ambiguous,
}

#[cfg(test)]
mod tests;
