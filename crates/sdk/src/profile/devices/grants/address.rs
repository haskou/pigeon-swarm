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

    #[test]
    fn a_carried_sender_is_stored_under_the_canonical_text_the_reader_accepts() {
        let text = format!("{}.{}", "0a".repeat(32), "f1".repeat(32));
        let sender = GrantSender::parse_address(&text).expect("canonical");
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
}
