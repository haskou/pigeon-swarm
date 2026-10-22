// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal address of a peer device (crate-private).
//!
//! libsignal names a remote party with a string and a device number. Here the
//! string is the lower-case hex of the 32-byte [`AccountId`], so an address is
//! derived from the identity only and two accounts can never share one.

use std::fmt::Write as _;

use libsignal_protocol::ProtocolAddress;

use crate::account::AccountId;
use crate::device::DeviceId;
use crate::error::CryptoError;
use crate::identity::IdentityPublicKey;

/// Lower-case hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The libsignal address of device `device` of account `account`.
pub(crate) fn protocol_address(
    account: &AccountId,
    device: DeviceId,
) -> Result<ProtocolAddress, CryptoError> {
    Ok(ProtocolAddress::new(
        hex(account.as_bytes()),
        device.to_libsignal()?,
    ))
}

/// Whether `address` is the address of `identity`, i.e. its name is the hex of
/// the `AccountId` of that key. An identity key that claims a different
/// account's address is a forgery; the identity store refuses it.
pub(crate) fn names_identity(address: &ProtocolAddress, identity: &IdentityPublicKey) -> bool {
    address.name() == hex(AccountId::of(identity).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityPublicKey;

    #[test]
    fn hex_is_two_lower_case_digits_per_byte() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn the_address_name_is_the_account_id_in_hex_and_the_device_number() {
        let key = IdentityPublicKey::from_serialized(&[
            0x05, 0x1d, 0x68, 0x5f, 0xce, 0xea, 0x58, 0xd3, 0xca, 0x53, 0xd9, 0x4d, 0x3f, 0xb8,
            0x9e, 0x45, 0xf4, 0x97, 0x03, 0x12, 0x3e, 0x21, 0x25, 0x1e, 0x7a, 0x04, 0x9c, 0x61,
            0xf2, 0xd9, 0x54, 0x76, 0x62,
        ])
        .expect("vector 1 public key");
        let account = AccountId::of(&key);
        let address = protocol_address(&account, DeviceId::new(3).expect("valid")).expect("ok");
        assert_eq!(
            address.name(),
            "a0343cf19f1838335aa15e6f1830ff97c30c56bdfa0f86024c1c05508b497c0c"
        );
        assert_eq!(u32::from(address.device_id()), 3);
        assert!(names_identity(&address, &key));
    }

    #[test]
    fn an_address_does_not_name_a_different_identity() {
        let address = ProtocolAddress::new(
            hex(&[0_u8; 32]),
            DeviceId::new(1).expect("valid").to_libsignal().expect("ok"),
        );
        let key = IdentityPublicKey::from_serialized(&[
            0x05, 0x1d, 0x68, 0x5f, 0xce, 0xea, 0x58, 0xd3, 0xca, 0x53, 0xd9, 0x4d, 0x3f, 0xb8,
            0x9e, 0x45, 0xf4, 0x97, 0x03, 0x12, 0x3e, 0x21, 0x25, 0x1e, 0x7a, 0x04, 0x9c, 0x61,
            0xf2, 0xd9, 0x54, 0x76, 0x62,
        ])
        .expect("vector 1 public key");
        assert!(!names_identity(&address, &key));
    }
}
