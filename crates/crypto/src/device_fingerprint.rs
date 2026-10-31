// SPDX-License-Identifier: AGPL-3.0-only
//! The short fingerprint of a device key (ADR 0001 section 2.10, card PS-811).
//!
//! ```text
//! DeviceFingerprint = first 10 bytes of SHA-256("pigeon.device-fingerprint.v1" || device_auth_public_key (33))
//! text              = 16 Crockford base32 symbols, written XXXX-XXXX-XXXX-XXXX
//! ```
//!
//! Every own-device notice names the key it is about by its device id and this
//! fingerprint, and every row of the Devices list shows the fingerprint of its
//! key (ADR 0027 section 2.4), so the user finds the device a notice names by
//! reading that device's own row. 80 bits make a rogue key that shows the
//! fingerprint of a chosen honest device a second preimage of about 2^80 work
//! (ADR 0001 section 2.10 rule 3).
//!
//! The only input is a validated [`DeviceAuthPublicKey`] (ADR 0001 section 2.9
//! point 4): a second encoding of a point is refused by
//! [`DeviceAuthPublicKey::from_serialized`] before it can be hashed, so one
//! device key has one fingerprint. The text is display only; code compares
//! keys, never fingerprints.

use std::fmt;
use std::fmt::Write as _;

use sha2::{Digest as _, Sha256};

use crate::device_auth::DeviceAuthPublicKey;

/// Hash prefix of the fingerprint: 28 ASCII bytes, no NUL, no length prefix
/// (ADR 0001 section 2.10 rule 2, registered in section 2.3 \[A4\]).
const DEVICE_FINGERPRINT_PREFIX: &[u8] = b"pigeon.device-fingerprint.v1";

const _: () = assert!(DEVICE_FINGERPRINT_PREFIX.len() == 28);

/// Length of a fingerprint: the first 10 bytes (80 bits) of the SHA-256 output
/// (ADR 0001 section 2.10 rule 3).
pub const DEVICE_FINGERPRINT_LEN: usize = 10;

/// Symbols in the text of a fingerprint: 80 bits at 5 bits per symbol, with no
/// padding (ADR 0001 section 2.10 rule 4).
pub const DEVICE_FINGERPRINT_SYMBOLS: usize = 16;

/// Crockford's base32 alphabet in value order: no `I`, `L`, `O`, `U` (the
/// alphabet of the handle suffix, spec section 3.6.4).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Bits carried by one symbol.
const BITS_PER_SYMBOL: usize = 5;

/// Mask of the low five bits: the value of one symbol.
const SYMBOL_MASK: u8 = 0x1f;

/// Bits in one byte.
const BITS_PER_BYTE: usize = 8;

/// Symbols in one written group, as the handle suffix is written (spec
/// section 3.6.4).
const SYMBOLS_PER_GROUP: usize = 4;

/// Separator between two groups of the text.
const GROUP_SEPARATOR: char = '-';

// The symbols cover the bytes exactly, so no symbol carries padding bits.
const _: () =
    assert!(DEVICE_FINGERPRINT_LEN * BITS_PER_BYTE == DEVICE_FINGERPRINT_SYMBOLS * BITS_PER_SYMBOL);

/// The short fingerprint of one device key. Public data; display it with
/// [`fmt::Display`] (`XXXX-XXXX-XXXX-XXXX`), always all 16 symbols.
///
/// Display only, held by the type (ADR 0001 section 2.10 rule 4): it has no
/// `PartialEq`, `Eq` or `Hash` and no byte accessor, so no caller can match,
/// deduplicate or index devices by 80 bits; code compares the 33-byte
/// [`DeviceAuthPublicKey`] instead.
#[derive(Clone, Copy, Debug)]
pub struct DeviceFingerprint([u8; DEVICE_FINGERPRINT_LEN]);

impl DeviceFingerprint {
    /// The fingerprint of `device_key`: the first 10 bytes of
    /// `SHA-256("pigeon.device-fingerprint.v1" || device_key.serialize())`.
    ///
    /// The one place it is computed. The key is canonical by construction, so
    /// the 61-byte hash input has one encoding per key. Cannot fail.
    #[must_use]
    pub fn of(device_key: &DeviceAuthPublicKey) -> Self {
        // One-line hook: `tools/dev/product-artifact-check.sh` reads only a
        // single-line gated `work_count` call.
        let key_bytes = device_key.serialize();
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(DEVICE_FINGERPRINT_PREFIX.len() + key_bytes.len());
        let mut hasher = Sha256::new();
        hasher.update(DEVICE_FINGERPRINT_PREFIX);
        hasher.update(key_bytes);
        let digest: [u8; 32] = hasher.finalize().into();
        let mut fingerprint = [0_u8; DEVICE_FINGERPRINT_LEN];
        fingerprint.copy_from_slice(&digest[..DEVICE_FINGERPRINT_LEN]);
        Self(fingerprint)
    }

    /// The 16 symbols: the bytes read as one big-endian 80-bit string, five
    /// bits per symbol, most significant first.
    fn symbols(&self) -> [char; DEVICE_FINGERPRINT_SYMBOLS] {
        let bits = self.0.iter().fold(0_u128, |bits, &byte| {
            (bits << BITS_PER_BYTE) | u128::from(byte)
        });
        std::array::from_fn(|position| {
            let shift = (DEVICE_FINGERPRINT_SYMBOLS - 1 - position) * BITS_PER_SYMBOL;
            let [low_byte, ..] = (bits >> shift).to_le_bytes();
            char::from(ALPHABET[usize::from(low_byte & SYMBOL_MASK)])
        })
    }
}

impl fmt::Display for DeviceFingerprint {
    /// Four groups of four upper-case symbols separated by `-` (ADR 0001
    /// section 2.10 rule 4).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (position, symbol) in self.symbols().into_iter().enumerate() {
            if position > 0 && position % SYMBOLS_PER_GROUP == 0 {
                formatter.write_char(GROUP_SEPARATOR)?;
            }
            formatter.write_char(symbol)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
