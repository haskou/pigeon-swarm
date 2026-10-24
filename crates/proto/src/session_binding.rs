// SPDX-License-Identifier: AGPL-3.0-only
//! The CB1 session binding statement (ADR 0011 §2.6, rules S1 and S2; card
//! PS-488, implemented by PS-481): the 190 bytes that the initiating device
//! signs with its authentication key, and the signing domain that starts them.
//!
//! The initiator signs, the responder rebuilds the same bytes from values it
//! already holds and verifies; the bytes never travel and are never parsed, so
//! a statement has one encoding by construction. Every field has a fixed
//! length, in this order, with no separators:
//!
//! | Offset | Field | Bytes |
//! |---|---|---|
//! | 0 | domain [`SESSION_BINDING_DOMAIN`] | 25 |
//! | 25 | `initiator_account_id` | 32 |
//! | 57 | `initiator_device_id` (`1..=127`) | 1 |
//! | 58 | `initiator_device_key` | 33 |
//! | 91 | `responder_account_id` | 32 |
//! | 123 | `responder_device_id` (`1..=127`) | 1 |
//! | 124 | `responder_device_key` | 33 |
//! | 157 | `base_key`, the PQXDH base public key of the session state | 33 |
//!
//! No cryptography here (ADR 0004): that the keys are canonical points, who
//! the active holder of a device id is and the signature itself are
//! `pigeon-crypto`'s (`pigeon_crypto::session`). The frozen vectors are
//! `docs/adr/vectors/0011-session-binding-v1.json`.

use thiserror::Error;

use crate::identity_records::{ACCOUNT_ID_BYTES, DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_DEVICE_ID};

/// Signing domain of the CB1 session binding, signed by the device
/// authentication key of the session's initiator (ADR 0011 §2.6, S2; ADR 0001
/// §2.3 \[A4\], \[A20\]). ASCII, no NUL, no length.
pub const SESSION_BINDING_DOMAIN: &[u8] = b"pigeon.session-binding.v1";

/// Length of a PQXDH base public key in libsignal's serialization, `0x05`
/// followed by the 32-byte coordinate.
pub const BASE_KEY_BYTES: usize = 33;

/// Length of the signed statement: 25 + 32 + 1 + 33 + 32 + 1 + 33 + 33.
pub const SESSION_BINDING_SIGNED_BYTES: usize = 190;

/// Why a statement could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SessionBindingEncodingError {
    /// A device id outside `1..=127` (ADR 0001 §2.9): refused before any byte
    /// is written, so no id of 0 or past 127 is ever signed or rebuilt.
    #[error("a device id must be in 1..=127")]
    DeviceIdOutOfRange,
}

/// The values the statement is built from (ADR 0011 §2.6, S2), in the order of
/// the layout.
#[derive(Debug, Clone, Copy)]
pub struct SessionBindingFields<'a> {
    /// `AccountId` of the initiator.
    pub initiator_account_id: &'a [u8; ACCOUNT_ID_BYTES],
    /// Device id of the initiator.
    pub initiator_device_id: u8,
    /// Device authentication public key of the initiator, `0x05 || 32`.
    pub initiator_device_key: &'a [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES],
    /// `AccountId` of the responder.
    pub responder_account_id: &'a [u8; ACCOUNT_ID_BYTES],
    /// Device id of the responder.
    pub responder_device_id: u8,
    /// Device authentication public key of the responder, `0x05 || 32`.
    pub responder_device_key: &'a [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES],
    /// PQXDH base public key of the session state, `0x05 || 32`.
    pub base_key: &'a [u8; BASE_KEY_BYTES],
}

/// The 190 bytes a device signs (and a responder rebuilds) for `fields`.
///
/// # Errors
///
/// [`SessionBindingEncodingError::DeviceIdOutOfRange`] if either device id is
/// outside `1..=127`.
pub fn session_binding_signed_bytes(
    fields: &SessionBindingFields<'_>,
) -> Result<[u8; SESSION_BINDING_SIGNED_BYTES], SessionBindingEncodingError> {
    for id in [fields.initiator_device_id, fields.responder_device_id] {
        if !(1..=MAX_DEVICE_ID).contains(&id) {
            return Err(SessionBindingEncodingError::DeviceIdOutOfRange);
        }
    }
    // Every part has a fixed length that adds up to the array, so the chain
    // yields exactly `SESSION_BINDING_SIGNED_BYTES` bytes
    // (`every_field_sits_at_its_offset_of_the_adr_layout`).
    let initiator_device_id = [fields.initiator_device_id];
    let responder_device_id = [fields.responder_device_id];
    let mut parts = SESSION_BINDING_DOMAIN
        .iter()
        .chain(fields.initiator_account_id)
        .chain(&initiator_device_id)
        .chain(fields.initiator_device_key)
        .chain(fields.responder_account_id)
        .chain(&responder_device_id)
        .chain(fields.responder_device_key)
        .chain(fields.base_key);
    Ok(core::array::from_fn(|_| parts.next().copied().unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT_A: [u8; 32] = [0xa1; 32];
    const ACCOUNT_B: [u8; 32] = [0xb2; 32];
    const KEY_A: [u8; 33] = [0x05; 33];
    const KEY_B: [u8; 33] = [0x06; 33];
    const BASE: [u8; 33] = [0x07; 33];

    fn fields<'a>(initiator_device_id: u8, responder_device_id: u8) -> SessionBindingFields<'a> {
        SessionBindingFields {
            initiator_account_id: &ACCOUNT_A,
            initiator_device_id,
            initiator_device_key: &KEY_A,
            responder_account_id: &ACCOUNT_B,
            responder_device_id,
            responder_device_key: &KEY_B,
            base_key: &BASE,
        }
    }

    #[test]
    fn the_domain_is_25_ascii_bytes_and_the_statement_190() {
        assert_eq!(SESSION_BINDING_DOMAIN.len(), 25);
        assert!(SESSION_BINDING_DOMAIN.is_ascii());
        assert_eq!(SESSION_BINDING_SIGNED_BYTES, 190);
        assert_eq!(
            25 + 32 + 1 + 33 + 32 + 1 + 33 + 33,
            SESSION_BINDING_SIGNED_BYTES
        );
    }

    #[test]
    fn every_field_sits_at_its_offset_of_the_adr_layout() {
        let bytes = session_binding_signed_bytes(&fields(1, 2)).unwrap();
        assert_eq!(&bytes[..25], SESSION_BINDING_DOMAIN);
        assert_eq!(&bytes[25..57], &ACCOUNT_A);
        assert_eq!(bytes[57], 1);
        assert_eq!(&bytes[58..91], &KEY_A);
        assert_eq!(&bytes[91..123], &ACCOUNT_B);
        assert_eq!(bytes[123], 2);
        assert_eq!(&bytes[124..157], &KEY_B);
        assert_eq!(&bytes[157..190], &BASE);
    }

    #[test]
    fn the_highest_device_ids_are_accepted() {
        let bytes = session_binding_signed_bytes(&fields(127, 127)).unwrap();
        assert_eq!((bytes[57], bytes[123]), (127, 127));
    }

    #[test]
    fn a_device_id_of_zero_or_past_127_is_refused_on_either_side() {
        for bad in [0, 128, 255] {
            for (initiator, responder) in [(bad, 1), (1, bad)] {
                assert_eq!(
                    session_binding_signed_bytes(&fields(initiator, responder)),
                    Err(SessionBindingEncodingError::DeviceIdOutOfRange),
                    "initiator {initiator}, responder {responder}"
                );
            }
        }
    }
}
