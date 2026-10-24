// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control: the public non-secret types and constructors the fail tests
//! rely on are nameable with the same paths and callable, so a fail test cannot
//! pass because of a typo in an import.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::mailbox_key::{MailboxPublicKey, MailboxSignature};
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;

fn main() {
    let bytes = [0_u8; 33];
    let key: Result<IdentityPublicKey, _> = IdentityPublicKey::from_serialized(&bytes);
    if let Ok(key) = key {
        let _: AccountId = AccountId::of(&key);
    }
    let _ = DeviceAuthPublicKey::from_serialized(&bytes);
    let _ = DeviceAuthSignature::from_bytes(&[0_u8; 64]);
    let _ = MailboxPublicKey::from_serialized(&bytes);
    let _ = MailboxWritePublicKey::from_serialized(&bytes);
    let _ = MailboxSignature::from_bytes(&[0_u8; 64]);
}
