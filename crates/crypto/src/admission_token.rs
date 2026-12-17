// SPDX-License-Identifier: AGPL-3.0-only
//! The single-use admission token of a node (ADR 0021 section 2.3.1): 32
//! random bytes that the node owner hands to one person, who sends them in the
//! first `Register` of a mailbox on that node.
//!
//! The token is a bearer secret. [`AdmissionToken`] holds it in one wiped
//! field with no `Debug`, `Display`, `Serialize`, `Clone` or `PartialEq`, and
//! has three exits: [`AdmissionToken::hash`] (what a node stores and looks
//! up), [`AdmissionToken::to_wire`] (the only way into a `Register`) and
//! [`AdmissionToken::to_printed`] (what the issuing command shows once). The
//! draw is ADR 0013 row 45: hedged with the node hedge key of the network's
//! node secret, which this module derives and never hands out, callable only
//! with a node charter. The stored form is
//! `SHA-256("pigeon.admission-token.v1" || token)`; the token is never stored.

use std::fmt;

use pigeon_node_charter::NodeCharter;
use pigeon_proto::mailbox_v1::{AdmissionTokenBytes, limits::ADMISSION_TOKEN_BYTES};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    clock::Clock,
    error::CryptoError,
    hex,
    node_keys::{NodeHedgeKey, NodeSecret},
    random::process_context::{Counted, PROCESS, ProcessState},
};

/// Hash prefix of the stored form: 25 ASCII bytes, no NUL, no length prefix
/// (ADR 0021 section 2.9.1, registered in ADR 0001 section 2.3.1).
const ADMISSION_TOKEN_PREFIX: &[u8] = b"pigeon.admission-token.v1";

const _: () = assert!(ADMISSION_TOKEN_PREFIX.len() == 25);
const _: () = assert!(ADMISSION_TOKEN_BYTES == 32);

/// Digits of the printed form: two lower-case hexadecimal digits a byte.
pub const ADMISSION_TOKEN_PRINTED_LEN: usize = 2 * ADMISSION_TOKEN_BYTES;

/// Bytes of a stored hash.
pub const ADMISSION_TOKEN_HASH_LEN: usize = 32;

/// Why a text or a stored value is not an admission token form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdmissionTokenError {
    /// The printed token is not 64 characters long.
    #[error("an admission token is 64 hexadecimal digits")]
    PrintedLength,
    /// The printed token has a character that is not a lower-case hexadecimal
    /// digit.
    #[error("an admission token has lower-case hexadecimal digits only")]
    PrintedDigit,
    /// A stored hash is not 32 bytes long.
    #[error("a stored admission token hash is 32 bytes")]
    HashLength,
}

/// An admission token: the secret itself.
///
/// The field is wiped on drop (the derive, not a hand impl). The type has no
/// `Debug`, `Display`, `Serialize`, `Clone` or `PartialEq`, so the bytes cannot
/// be printed, copied or compared by accident.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AdmissionToken([u8; ADMISSION_TOKEN_BYTES]);

impl AdmissionToken {
    /// A fresh token (ADR 0013 row 45): 32 bytes hedged with the node hedge key
    /// of `node_secret` over the process context (the start time read from
    /// `clock` once and a counter of this row), from a fresh `R` of the
    /// aborting draw path (a generator failure aborts the process). The node
    /// hedge key is derived here and dropped here. Only a crate that can mint a
    /// [`NodeCharter`] can call it.
    ///
    /// # Errors
    ///
    /// [`CryptoError::ClockBeforeEpoch`] when the clock reads before 1970 on the
    /// first value of the process, [`CryptoError::Internal`] when the start time
    /// does not fit 64 bits. No token is made, and nothing falls back to the
    /// generator alone.
    pub fn draw(
        charter: &NodeCharter,
        node_secret: &NodeSecret,
        clock: &dyn Clock,
    ) -> Result<Self, CryptoError> {
        Self::draw_in(&PROCESS, charter, node_secret, clock)
    }

    /// [`AdmissionToken::draw`] over the given process state: the one place
    /// that takes the context of row 45 and derives with it.
    fn draw_in(
        state: &ProcessState,
        charter: &NodeCharter,
        node_secret: &NodeSecret,
        clock: &dyn Clock,
    ) -> Result<Self, CryptoError> {
        let context = state.next_context(Counted::AdmissionToken, clock)?;
        let hedge_key = NodeHedgeKey::derive(charter, node_secret);
        let mut token = Self([0; ADMISSION_TOKEN_BYTES]);
        hedge_key.admission_token_into(&context.to_bytes(), &mut token.0);
        Ok(token)
    }

    /// What a node stores and looks a token up by:
    /// `SHA-256("pigeon.admission-token.v1" || token)`. The one place it is
    /// computed.
    #[must_use]
    pub fn hash(&self) -> AdmissionTokenHash {
        // One-line hook: `tools/dev/product-artifact-check.sh` reads only a
        // single-line gated `work_count` call.
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(ADMISSION_TOKEN_PREFIX.len() + self.0.len());
        let mut hasher = Sha256::new();
        hasher.update(ADMISSION_TOKEN_PREFIX);
        hasher.update(self.0.as_slice());
        AdmissionTokenHash(hasher.finalize().into())
    }

    /// The token as a `Register` carries it, the only way into one.
    #[must_use]
    pub fn to_wire(&self) -> AdmissionTokenBytes {
        AdmissionTokenBytes::from_array(&self.0)
    }

    /// The token of a decoded `Register`; `pigeon-proto` has checked the
    /// length. The copy is wiped on drop, as the wire value is.
    #[must_use]
    pub fn from_wire(bytes: &AdmissionTokenBytes) -> Self {
        Self(*bytes.as_wire_bytes())
    }

    /// The form the issuing command prints once: 64 lower-case hexadecimal
    /// digits. The text is wiped when it drops.
    #[must_use]
    pub fn to_printed(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(ADMISSION_TOKEN_PRINTED_LEN));
        for byte in &self.0 {
            text.push(char::from(hex::digit(byte >> 4, hex::LOWER_CASE)));
            text.push(char::from(hex::digit(byte & 0x0f, hex::LOWER_CASE)));
        }
        text
    }

    /// Reads the printed form back: exactly 64 lower-case hexadecimal digits,
    /// so one token has one text.
    ///
    /// # Errors
    /// [`AdmissionTokenError::PrintedLength`] for any other length,
    /// [`AdmissionTokenError::PrintedDigit`] for a character that is not
    /// `0-9a-f` (upper case included).
    pub fn from_printed(text: &str) -> Result<Self, AdmissionTokenError> {
        let digits = text.as_bytes();
        if digits.len() != ADMISSION_TOKEN_PRINTED_LEN {
            return Err(AdmissionTokenError::PrintedLength);
        }
        let mut token = Self([0; ADMISSION_TOKEN_BYTES]);
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, &[high, low]) in token.0.iter_mut().zip(pairs) {
            *byte = (digit_value(high)? << 4) + digit_value(low)?;
        }
        Ok(token)
    }
}

/// The stored form of a token: the `SHA-256` of its prefix and its bytes.
///
/// Not a secret (it cannot be turned back into the token), but a lookup key
/// of one, so its `Debug` names no byte; a node shows an operator the first 8
/// bytes of it as the id of a token.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdmissionTokenHash([u8; ADMISSION_TOKEN_HASH_LEN]);

impl AdmissionTokenHash {
    /// The 32 bytes a node stores.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ADMISSION_TOKEN_HASH_LEN] {
        &self.0
    }

    /// A stored hash read back: exactly 32 bytes.
    ///
    /// # Errors
    /// [`AdmissionTokenError::HashLength`] for any other length.
    pub fn from_stored(bytes: &[u8]) -> Result<Self, AdmissionTokenError> {
        <[u8; ADMISSION_TOKEN_HASH_LEN]>::try_from(bytes)
            .map(Self)
            .map_err(|_| AdmissionTokenError::HashLength)
    }
}

impl fmt::Debug for AdmissionTokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdmissionTokenHash").finish_non_exhaustive()
    }
}

/// The value of one lower-case hexadecimal digit.
const fn digit_value(digit: u8) -> Result<u8, AdmissionTokenError> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => Err(AdmissionTokenError::PrintedDigit),
    }
}

#[cfg(test)]
mod tests;
