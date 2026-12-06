// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control: the public non-secret types and constructors the fail tests
//! rely on are nameable with the same paths and callable, so a fail test cannot
//! pass because of a typo in an import.
use pigeon_crypto::account::claim::ClaimedPqKeyHash;
use pigeon_crypto::account::{AccountId, IdentityPqKeyHash};
use pigeon_crypto::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;
use pigeon_crypto::mailbox_key::{MailboxPublicKey, MailboxSignature};
use pigeon_crypto::mailbox_write_key::MailboxWritePublicKey;
use pigeon_crypto::session::peer::SessionPeer;

fn main() {
    let bytes = [0_u8; 33];
    let key: Result<IdentityPublicKey, _> = IdentityPublicKey::from_serialized(&bytes);
    let pq_key = IdentityPqPublicKey::from_bytes(&[0_u8; 2592]);
    if let (Ok(key), Ok(pq_key)) = (key, pq_key) {
        let pq_key_hash: IdentityPqKeyHash = IdentityPqKeyHash::of(&pq_key);
        let _: AccountId = AccountId::of(&key, &pq_key_hash);
        let _: LinkingTemporaryId = LinkingTemporaryId::of(&key);
        let claim = ClaimedPqKeyHash::from_bytes(*pq_key_hash.as_bytes());
        let _: AccountId = claim.claimed_account(&key);
    }
    let _: Option<SessionPeer> = None;
    let _ = DeviceAuthPublicKey::from_serialized(&bytes);
    let _ = DeviceAuthSignature::from_bytes(&[0_u8; 64]);
    let _ = MailboxPublicKey::from_serialized(&bytes);
    let _ = MailboxWritePublicKey::from_serialized(&bytes);
    let _ = MailboxSignature::from_bytes(&[0_u8; 64]);
}
