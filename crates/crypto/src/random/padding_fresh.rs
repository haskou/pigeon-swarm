// SPDX-License-Identifier: AGPL-3.0-only
//! The fresh bytes of a plain ratchet padded plaintext (ADR 0013 row 31; ADR
//! 0011 section 2.6, padding version 2).
//!
//! The pinned libsignal encrypts a message body with AES-256-CBC under a key
//! and an IV that both come from the message key; no IV is drawn per message.
//! A profile put back to an older copy (ADR 0002 section 2.10, risk R7) sends
//! again under a message key it already used, so two equal leading plaintext
//! blocks would give two equal ciphertext blocks. `pigeon-core` writes these
//! bytes into the first 16-byte block of every plain ratchet padded plaintext,
//! after the version and the length: the first cipher block then differs
//! between two such sends, and CBC chaining makes every later block differ too.
//!
//! The draw is the operating system's generator through the aborting draw path
//! (ADR 0013 sections 3.6 and 3.8 rule 1), with no hedge: the value only stops
//! block equality under a reused message key, and those message keys are
//! themselves drawn from the operating system unhedged (ADR 0013 row 14 and
//! section 3.4), so a hedge here would protect nothing a weak generator had
//! not already given away.

use super::fill;

/// The number of fresh bytes in a plain ratchet padded plaintext: the 16-byte
/// AES block minus the version byte and the 4-byte length before them (ADR
/// 0011 section 2.6, padding version 2).
pub const PADDING_FRESH_BYTES: usize = 11;

/// Eleven bytes just drawn from the operating system's generator, for the
/// fresh field of one plain ratchet padded plaintext and nothing else; any
/// other use is a new row of ADR 0013.
///
/// Not a secret: the bytes reveal neither the payload nor a key (they play
/// the part of a random first block), and the copy that matters lives in the
/// caller's wiped padded buffer. Still no `Clone`, `Copy`, `Default`, `Debug`
/// or serialization, so one draw fills one plaintext and no test can build a
/// fixed value through this type.
pub struct PaddingFreshBytes([u8; PADDING_FRESH_BYTES]);

impl PaddingFreshBytes {
    /// The drawn bytes, to be copied into the fresh field of one padded
    /// plaintext.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PADDING_FRESH_BYTES] {
        &self.0
    }
}

/// Draws the fresh bytes of one plain ratchet padded plaintext (ADR 0013 row
/// 31). One draw per call: never cached, never reused.
///
/// A generator failure aborts the process (ADR 0013 section 3.6), so the call
/// always returns fresh bytes.
#[must_use]
pub fn padding_fresh_bytes() -> PaddingFreshBytes {
    let mut bytes = [0_u8; PADDING_FRESH_BYTES];
    fill(&mut bytes);
    PaddingFreshBytes(bytes)
}

#[cfg(test)]
mod tests;
