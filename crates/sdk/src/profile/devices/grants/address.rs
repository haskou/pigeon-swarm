// SPDX-License-Identifier: AGPL-3.0-only
//! The sender address a received grant is stored under (ADR 0011 section 2.6,
//! decision S2; spec section 3.2.1, row G11): the one construction of it in
//! this crate, for the store of a grant, its lookup and its delete.
//!
//! An address is built from typed parts only: from the device that holds a
//! key ([`sender_address`]) or from the sender a provisioning carried
//! ([`carried_sender_address`]); both go through the infallible
//! `SenderDeviceAddress::from_parts` of the store, never through text. The way
//! back, from a stored address to the sender a provisioning carries
//! ([`grant_sender_of`]), reads the typed parts the store kept, so no address
//! is split or parsed here.

use pigeon_crypto::{account::AccountId, device_auth::DeviceAuthPublicKey};
use pigeon_store::received_grants::{SenderAccountId, SenderDeviceAddress, SenderDeviceKeyHash};

use crate::linking::GrantSender;

/// The address a write grant of the device that holds `key` in `account_id` is
/// stored under. The device part is computed from the typed key
/// (`GrantSender::of_device`), never rebuilt from stored text.
pub(in crate::profile) fn sender_address(
    account_id: &AccountId,
    key: &DeviceAuthPublicKey,
) -> SenderDeviceAddress {
    carried_sender_address(&GrantSender::of_device(account_id, key))
}

/// The address a grant from `sender`, the typed parts of a device address, is
/// stored under.
pub(crate) fn carried_sender_address(sender: &GrantSender) -> SenderDeviceAddress {
    SenderDeviceAddress::from_parts(
        SenderAccountId(*sender.account_id()),
        SenderDeviceKeyHash(*sender.device_key_hash()),
    )
}

/// The sender a provisioning carries for a grant stored under `address`: its
/// two typed parts, so it cannot fail and cannot swap them.
pub(in crate::profile) fn grant_sender_of(address: &SenderDeviceAddress) -> GrantSender {
    GrantSender::from_parts(address.account_part().0, address.key_hash_part().0)
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::{device_auth::DeviceAuthKey, mothers};

    use super::*;

    /// ADR 0001 section 2.4 vector 1 public key: the account of the known answer.
    const VECTOR_1_PUBLIC_KEY: [u8; 33] = [
        0x05, 0x1d, 0x68, 0x5f, 0xce, 0xea, 0x58, 0xd3, 0xca, 0x53, 0xd9, 0x4d, 0x3f, 0xb8, 0x9e,
        0x45, 0xf4, 0x97, 0x03, 0x12, 0x3e, 0x21, 0x25, 0x1e, 0x7a, 0x04, 0x9c, 0x61, 0xf2, 0xd9,
        0x54, 0x76, 0x62,
    ];

    /// ADR 0001 section 2.4 vector 2 public key, used as a device key.
    const VECTOR_2_PUBLIC_KEY: [u8; 33] = [
        0x05, 0xf8, 0x93, 0xc8, 0x50, 0x03, 0x96, 0x83, 0x18, 0x7d, 0xcd, 0x3b, 0x07, 0x69, 0x3a,
        0xb5, 0x8a, 0x15, 0x7a, 0x53, 0x78, 0x57, 0xba, 0xca, 0xb5, 0xfc, 0x38, 0xb2, 0xbe, 0xb4,
        0xeb, 0x1f, 0x6d,
    ];

    /// The libsignal address name of the vector 2 device key under the account
    /// of test mother A (the vector 1 seed): the known answer of the session
    /// derivation (`pigeon-crypto` `address.rs`, V17: `VECTOR_1_ACCOUNT_HEX`,
    /// the oracle row `vector1.account_id` of `account_id_v2.txt`, and
    /// `DEVICE_ADDRESS_KAT`), whose device part was computed independently with
    /// `shasum -a 256` and `openssl dgst -sha256` over
    /// `pigeon.device-address.v1` and the 33 key bytes.
    const VECTOR_DEVICE_ADDRESS: &str = "6db3fbae3505b94f3bdf3b918903b22553dc7a04de2e8daa9273a18de667aaef.3b311b944c19a945c895cc2771a323e926e9e53b64c6b6f7dba87aaf3438679c";

    /// The account of test mother A: its two keys, as `AccountKeys` gives them.
    fn vector_account() -> AccountId {
        *mothers::account_keys_a().expect("keys").account_id()
    }

    /// The refusals of every other shape of the text are the store's
    /// (`received_grants::storage::a_sender_address_must_be_the_canonical_name`):
    /// the store's `SenderDeviceAddress::parse` is the one reader of the text.
    #[test]
    fn a_stored_text_reads_back_as_its_sender_and_is_the_text_that_sender_is_stored_under() {
        let text = format!("{}.{}", "0a".repeat(32), "f1".repeat(32));

        let sender = grant_sender_of(&SenderDeviceAddress::parse(&text).expect("canonical"));

        assert_eq!(sender.account_id(), &[0x0A; 32]);
        assert_eq!(sender.device_key_hash(), &[0xF1; 32]);
        assert_eq!(carried_sender_address(&sender).as_str(), text);
        let other = GrantSender::from_parts([0x00; 32], [0xFF; 32]);
        assert_eq!(
            carried_sender_address(&other).as_str(),
            format!("{}.{}", "00".repeat(32), "ff".repeat(32))
        );
    }

    #[test]
    fn a_stored_address_gives_back_the_sender_it_was_built_from_part_for_part() {
        let sender = GrantSender::from_parts([0x0A; 32], [0xF1; 32]);

        let back = grant_sender_of(&carried_sender_address(&sender));

        assert_eq!(back.account_id(), &[0x0A; 32]);
        assert_eq!(back.device_key_hash(), &[0xF1; 32]);
    }

    #[test]
    fn the_address_of_a_device_is_its_account_and_the_hash_of_its_key() {
        let keys = mothers::account_keys_a().expect("mother account");
        let key = DeviceAuthKey::generate_for_tests()
            .expect("device key")
            .public_key()
            .expect("public key");

        let address = sender_address(keys.account_id(), &key);

        assert_eq!(&address.account_part().0, keys.account_id().as_bytes());
        assert_eq!(address.key_hash_part().0, key.device_address_hash());
    }

    #[test]
    fn the_address_of_a_device_key_is_the_known_answer_and_reads_back_as_its_grant_sender() {
        let device_key =
            DeviceAuthPublicKey::from_serialized(&VECTOR_2_PUBLIC_KEY).expect("canonical");
        let known = SenderDeviceAddress::parse(VECTOR_DEVICE_ADDRESS).expect("canonical text");
        let sender = GrantSender::of_device(&vector_account(), &device_key);

        assert_eq!(sender_address(&vector_account(), &device_key), known);
        assert_eq!(grant_sender_of(&known), sender);
        assert_eq!(sender.account_id(), vector_account().as_bytes());
        assert_eq!(sender.device_key_hash(), &device_key.device_address_hash());
    }

    #[test]
    fn two_device_keys_of_one_account_are_two_grant_senders() {
        let first = DeviceAuthPublicKey::from_serialized(&VECTOR_2_PUBLIC_KEY).expect("canonical");
        let second = DeviceAuthPublicKey::from_serialized(&VECTOR_1_PUBLIC_KEY).expect("canonical");
        let first_sender = GrantSender::of_device(&vector_account(), &first);
        let second_sender = GrantSender::of_device(&vector_account(), &second);
        assert_eq!(first_sender.account_id(), second_sender.account_id());
        assert_ne!(
            first_sender.device_key_hash(),
            second_sender.device_key_hash()
        );
    }
}
