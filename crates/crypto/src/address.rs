// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal address of a peer device (crate-private).
//!
//! libsignal names a remote party with a string and a device number, and finds
//! a session by that pair alone; before it encrypts it checks only the remote
//! identity key, which every device of an account shares
//! (`message_encrypt`, `rust/protocol/src/session_management.rs` at
//! `b2a5c30`). Two forms:
//!
//! - [`device_address`] (decision S2, ADR 0011 section 2.6): the name is
//!   `hex(AccountId) "." hex(SHA-256("pigeon.device-address.v1" ||
//!   device_auth_public_key))`. A device id reused by a new device key is a new
//!   address, so a session opened with the revoked holder of the id can never
//!   be found for the new one: id reuse is safe by construction.
//! - [`protocol_address`]: the name is `hex(AccountId)` only. No session
//!   constructor of the product names a remote device this way (ADR 0011
//!   section 2.6, "Bypass paths"); it names the local side of a
//!   session and the provisional sender of a first message before its device
//!   is known. It must not be used where device ids are reused.
//!
//! The linking temporary identity has its own id type, and each form has a
//! separately named entry for it ([`temporary_device_address`],
//! [`temporary_protocol_address`]); both entries share one body per form over
//! the 32 id bytes, so a temporary id never converts into an `AccountId`.
//!
//! An address names an account; it never decides trust. Under `AccountId` v2
//! one classical key belongs to many accounts, so the identity store
//! (`keys::store`) trusts a key at an address only when it is the key that
//! verified state put there.
//!
//! The names are not libsignal service ids, so libsignal leaves the addresses
//! out of the message MAC (`SignalMessage::serialize_addresses`,
//! `rust/protocol/src/protocol.rs`): an address only selects the session.

use std::fmt::Write as _;

use libsignal_protocol::ProtocolAddress;
use sha2::{Digest, Sha256};

use crate::account::{ACCOUNT_ID_LEN, AccountId};
use crate::device::DeviceId;
use crate::device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey};
use crate::error::CryptoError;
use crate::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;

/// Hash prefix of the device part of a [`device_address`] name: 24 ASCII
/// bytes, no NUL, no length prefix (ADR 0001 section 2.3 [A4], A13; ADR 0011
/// section 2.6, S2). The hash input is this prefix and the 33-byte canonical
/// device key, which has one encoding (ADR 0001 section 2.9 point 4).
const DEVICE_ADDRESS_PREFIX: &[u8] = b"pigeon.device-address.v1";

/// Separator between the account part and the device part of a name; never a
/// hex digit, so the account part ends exactly there.
const NAME_SEPARATOR: char = '.';

/// Length of the hex of a SHA-256 output.
const SHA256_HEX_LEN: usize = 64;

/// Lower-case hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The libsignal address of device `device` of account `account`, in the
/// account-only form (module documentation).
pub(crate) fn protocol_address(
    account: &AccountId,
    device: DeviceId,
) -> Result<ProtocolAddress, CryptoError> {
    account_only_address(account.as_bytes(), device)
}

/// The account-only address of device `device` of the linking temporary
/// identity `temporary`: the local address of the temporary device. A
/// separately named entry, so a temporary id never passes for an account.
pub(crate) fn temporary_protocol_address(
    temporary: &LinkingTemporaryId,
    device: DeviceId,
) -> Result<ProtocolAddress, CryptoError> {
    account_only_address(temporary.as_bytes(), device)
}

/// The one body of the account-only form over the 32 id bytes.
fn account_only_address(
    id: &[u8; ACCOUNT_ID_LEN],
    device: DeviceId,
) -> Result<ProtocolAddress, CryptoError> {
    Ok(ProtocolAddress::new(hex(id), device.to_libsignal()?))
}

/// `SHA-256("pigeon.device-address.v1" || device_key)`, the device part of a
/// [`device_address`] name (ADR 0011 section 2.6, S2) and the
/// `sender_device_key_hash` of a provisioning entry (ADR 0025 section 2.8.2).
///
/// The one place this hash is computed. It takes only a
/// [`DeviceAuthPublicKey`], which exists only after the canonical-form check
/// of ADR 0001 section 2.9 (`DeviceAuthPublicKey::from_serialized`, or the
/// validated public half of a `DeviceAuthKey`), so one device key has one
/// hash: a second encoding of the same point never reaches the hasher.
pub(crate) fn device_key_hash(device_key: &DeviceAuthPublicKey) -> [u8; DEVICE_ADDRESS_HASH_LEN] {
    let device_key_bytes = device_key.serialize();
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(DEVICE_ADDRESS_PREFIX.len() + device_key_bytes.len());
    let mut hasher = Sha256::new();
    hasher.update(DEVICE_ADDRESS_PREFIX);
    hasher.update(device_key_bytes);
    hasher.finalize().into()
}

/// The libsignal address of the device that holds `device` of `account` with
/// `device_key` (decision S2): a new key under the same id is a new address.
pub(crate) fn device_address(
    account: &AccountId,
    device_key: &DeviceAuthPublicKey,
    device: DeviceId,
) -> Result<ProtocolAddress, CryptoError> {
    device_address_of(account.as_bytes(), device_key, device)
}

/// The device address of the temporary device that holds `device` of the
/// linking temporary identity `temporary` with `device_key` (ADR 0025 section
/// 2.8.1): the same form as [`device_address`] under its own name, so a
/// temporary id never passes for an account.
pub(crate) fn temporary_device_address(
    temporary: &LinkingTemporaryId,
    device_key: &DeviceAuthPublicKey,
    device: DeviceId,
) -> Result<ProtocolAddress, CryptoError> {
    device_address_of(temporary.as_bytes(), device_key, device)
}

/// The one body of the device form over the 32 id bytes.
fn device_address_of(
    id: &[u8; ACCOUNT_ID_LEN],
    device_key: &DeviceAuthPublicKey,
    device: DeviceId,
) -> Result<ProtocolAddress, CryptoError> {
    let name = format!(
        "{}{NAME_SEPARATOR}{}",
        hex(id),
        hex(&device_key_hash(device_key))
    );
    Ok(ProtocolAddress::new(name, device.to_libsignal()?))
}

/// The account part of `address` when its name has one of the two forms: the
/// 64-digit lower-case hex of an id, alone or followed by the separator and a
/// 64-digit lower-case hex device part. Structure only: it says nothing about
/// which key may be trusted there (`keys::store` decides that from verified
/// state).
fn account_part(address: &ProtocolAddress) -> Option<&str> {
    let name = address.name();
    let (account, device_part) = match name.split_once(NAME_SEPARATOR) {
        Some((account, device_part)) => (account, Some(device_part)),
        None => (name, None),
    };
    let well_formed = is_sha256_hex(account) && device_part.is_none_or(is_sha256_hex);
    well_formed.then_some(account)
}

/// Whether `text` is exactly 64 lower-case hex digits.
fn is_sha256_hex(text: &str) -> bool {
    text.len() == SHA256_HEX_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `first` and `second` are two well-formed addresses of one account
/// (or of one linking temporary identity): the account parts of both names are
/// equal. The identity store moves a verified key only between such addresses.
pub(crate) fn same_account(first: &ProtocolAddress, second: &ProtocolAddress) -> bool {
    account_part(first).is_some_and(|account| account_part(second) == Some(account))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::IdentityKeyError;
    use crate::identity::IdentityPublicKey;
    use crate::mothers;

    /// ADR 0001 section 2.4 vector 1 public key.
    fn vector_1_key() -> IdentityPublicKey {
        IdentityPublicKey::from_serialized(&[
            0x05, 0x1d, 0x68, 0x5f, 0xce, 0xea, 0x58, 0xd3, 0xca, 0x53, 0xd9, 0x4d, 0x3f, 0xb8,
            0x9e, 0x45, 0xf4, 0x97, 0x03, 0x12, 0x3e, 0x21, 0x25, 0x1e, 0x7a, 0x04, 0x9c, 0x61,
            0xf2, 0xd9, 0x54, 0x76, 0x62,
        ])
        .expect("vector 1 public key")
    }

    /// The account of test mother A (vector 1 seed): oracle row
    /// `vector1.account_id` of `tests/vectors/account_id_v2.txt`.
    const VECTOR_1_ACCOUNT_HEX: &str =
        "6db3fbae3505b94f3bdf3b918903b22553dc7a04de2e8daa9273a18de667aaef";

    /// The linking temporary id of the vector 1 key: oracle row
    /// `vector1.temporary_id`.
    const VECTOR_1_TEMPORARY_HEX: &str =
        "a0343cf19f1838335aa15e6f1830ff97c30c56bdfa0f86024c1c05508b497c0c";

    fn account_a() -> AccountId {
        *mothers::account_keys_a().expect("keys").account_id()
    }

    fn account_b() -> AccountId {
        *mothers::account_keys_b().expect("keys").account_id()
    }

    /// A canonical device key (the vector 2 identity public key).
    fn device_key() -> DeviceAuthPublicKey {
        DeviceAuthPublicKey::from_serialized(&[
            0x05, 0xf8, 0x93, 0xc8, 0x50, 0x03, 0x96, 0x83, 0x18, 0x7d, 0xcd, 0x3b, 0x07, 0x69,
            0x3a, 0xb5, 0x8a, 0x15, 0x7a, 0x53, 0x78, 0x57, 0xba, 0xca, 0xb5, 0xfc, 0x38, 0xb2,
            0xbe, 0xb4, 0xeb, 0x1f, 0x6d,
        ])
        .expect("vector 2 public key")
    }

    /// SHA-256("pigeon.device-address.v1" || vector 2 public key), computed
    /// independently with `shasum -a 256` and `openssl dgst -sha256` over
    /// `printf 'pigeon.device-address.v1'` followed by the 33 key bytes.
    const DEVICE_ADDRESS_KAT: &str =
        "3b311b944c19a945c895cc2771a323e926e9e53b64c6b6f7dba87aaf3438679c";

    fn device(id: u8) -> DeviceId {
        DeviceId::new(id).expect("valid")
    }

    #[test]
    fn the_device_address_name_is_the_account_hex_a_dot_and_the_prefixed_key_hash() {
        let address = device_address(&account_a(), &device_key(), device(3)).expect("ok");
        assert_eq!(
            address.name(),
            format!("{VECTOR_1_ACCOUNT_HEX}.{DEVICE_ADDRESS_KAT}")
        );
        assert_eq!(u32::from(address.device_id()), 3);
        assert_eq!(DEVICE_ADDRESS_PREFIX.len(), 24);
    }

    #[test]
    fn the_temporary_device_address_is_the_same_form_over_the_temporary_id() {
        let temporary = LinkingTemporaryId::of(&vector_1_key());
        let address = temporary_device_address(&temporary, &device_key(), device(1)).expect("ok");
        assert_eq!(
            address.name(),
            format!("{VECTOR_1_TEMPORARY_HEX}.{DEVICE_ADDRESS_KAT}")
        );
        let local = temporary_protocol_address(&temporary, device(1)).expect("ok");
        assert_eq!(local.name(), VECTOR_1_TEMPORARY_HEX);
        assert!(same_account(&address, &local));
        // The account of the same seed is another address.
        let account = device_address(&account_a(), &device_key(), device(1)).expect("ok");
        assert_ne!(account, address);
        assert!(!same_account(&account, &address));
    }

    #[test]
    fn the_device_key_hash_is_the_known_answer_of_the_prefixed_canonical_key() {
        assert_eq!(hex(&device_key_hash(&device_key())), DEVICE_ADDRESS_KAT);
        assert_eq!(
            hex(&device_key().device_address_hash()),
            DEVICE_ADDRESS_KAT,
            "the public function is the crate-private derivation"
        );
    }

    #[test]
    fn the_public_device_address_hash_is_the_device_part_of_the_device_address() {
        let account = account_a();
        let other_key =
            DeviceAuthPublicKey::from_serialized(&vector_1_key().serialize()).expect("canonical");
        for key in [device_key(), other_key] {
            let address = device_address(&account, &key, device(1)).expect("ok");
            let (account_part, device_part) = address
                .name()
                .split_once(NAME_SEPARATOR)
                .expect("two parts");
            assert_eq!(account_part, hex(account.as_bytes()));
            assert_eq!(device_part, hex(&key.device_address_hash()));
        }
    }

    /// The vector 2 key with bit 255 set: the second encoding of the same
    /// `u` (libsignal masks the bit when it reads the point). It never becomes
    /// a `DeviceAuthPublicKey`, so it never gets a second hash; hashed raw it
    /// would name a second address for one device.
    #[test]
    fn a_non_canonical_device_key_is_refused_before_it_can_be_hashed() {
        let canonical = device_key().serialize();
        let mut second_encoding = canonical;
        second_encoding[32] |= 0x80;
        assert_eq!(
            DeviceAuthPublicKey::from_serialized(&second_encoding),
            Err(IdentityKeyError::NotCanonical)
        );
        let mut wrong_type = canonical;
        wrong_type[0] = 0x06;
        assert_eq!(
            DeviceAuthPublicKey::from_serialized(&wrong_type),
            Err(IdentityKeyError::BadType)
        );
        assert_eq!(
            DeviceAuthPublicKey::from_serialized(&canonical[..32]),
            Err(IdentityKeyError::BadLength)
        );
        let mut raw = Sha256::new();
        raw.update(DEVICE_ADDRESS_PREFIX);
        raw.update(second_encoding);
        let raw_hash: [u8; DEVICE_ADDRESS_HASH_LEN] = raw.finalize().into();
        assert_ne!(hex(&raw_hash), DEVICE_ADDRESS_KAT);
    }

    /// The only input the hash takes is the validated key type: no byte slice
    /// reaches the hasher without the canonical-form check.
    const _: fn(&DeviceAuthPublicKey) -> [u8; DEVICE_ADDRESS_HASH_LEN] = device_key_hash;
    const _: fn(&DeviceAuthPublicKey) -> [u8; DEVICE_ADDRESS_HASH_LEN] =
        DeviceAuthPublicKey::device_address_hash;

    #[test]
    fn two_keys_under_one_device_id_have_two_addresses() {
        let account = account_a();
        let other_key =
            DeviceAuthPublicKey::from_serialized(&vector_1_key().serialize()).expect("canonical");
        let first = device_address(&account, &device_key(), device(2)).expect("ok");
        let second = device_address(&account, &other_key, device(2)).expect("ok");
        assert_ne!(first, second);
        // Neither collides with the account-only form, which names the id alone.
        let account_only = protocol_address(&account, device(2)).expect("ok");
        assert_ne!(first, account_only);
        assert_ne!(second, account_only);
        assert!(same_account(&first, &second));
        assert!(same_account(&first, &account_only));
    }

    #[test]
    fn addresses_of_two_accounts_are_not_of_the_same_account() {
        let first = device_address(&account_a(), &device_key(), device(1)).expect("ok");
        let second = device_address(&account_b(), &device_key(), device(1)).expect("ok");
        assert!(!same_account(&first, &second));
        assert!(!same_account(
            &protocol_address(&account_a(), device(1)).expect("ok"),
            &protocol_address(&account_b(), device(1)).expect("ok")
        ));
    }

    #[test]
    fn a_name_with_a_malformed_part_is_of_no_account() {
        let account = hex(account_a().as_bytes());
        let well_formed = ProtocolAddress::new(
            format!("{account}.{}", "0".repeat(64)),
            device(1).to_libsignal().expect("ok"),
        );
        assert!(same_account(&well_formed, &well_formed));
        for name in [
            format!("{account}."),
            format!("{account}.{}", "a".repeat(63)),
            format!("{account}.{}", "a".repeat(65)),
            format!("{account}.{}", "A".repeat(64)),
            format!("{account}:{}", "a".repeat(64)),
            format!("{account}a"),
            account.to_uppercase(),
            account[..63].to_owned(),
        ] {
            let address = ProtocolAddress::new(name.clone(), device(1).to_libsignal().expect("ok"));
            assert!(!same_account(&address, &well_formed), "{name}");
            assert!(!same_account(&well_formed, &address), "{name}");
            assert!(!same_account(&address, &address), "{name}");
        }
    }

    #[test]
    fn hex_is_two_lower_case_digits_per_byte() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn the_address_name_is_the_account_id_in_hex_and_the_device_number() {
        let address = protocol_address(&account_a(), device(3)).expect("ok");
        assert_eq!(address.name(), VECTOR_1_ACCOUNT_HEX);
        assert_eq!(u32::from(address.device_id()), 3);
    }
}
