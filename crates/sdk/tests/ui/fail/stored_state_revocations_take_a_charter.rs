// SPDX-License-Identifier: AGPL-3.0-only
//! The stored revoked set of a contact is made from raw entries only with a
//! `&StoreCharter` (ADR 0011 section 2.6.7); a call without one does not
//! compile (E0061).
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::reload::StoredRevocations;

fn forge(account_id: &AccountId, entries: Vec<(DeviceId, DeviceAuthPublicKey)>) {
    let _ = StoredRevocations::from_store(account_id, entries);
}

fn main() {
    let _ = forge;
}
