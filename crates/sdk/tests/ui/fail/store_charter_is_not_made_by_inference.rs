// SPDX-License-Identifier: AGPL-3.0-only
//! A crate that cannot name the store charter cannot have one inferred from
//! the signature of the raw constructor either: the charter implements no
//! constructor trait, so `Default` is not satisfied (E0277).
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::reload::StoredRevocations;

type Entries = Vec<(DeviceId, DeviceAuthPublicKey)>;

fn made_by_inference<Charter: Default, Out>(
    _make: fn(&AccountId, Entries, &Charter) -> Out,
) -> Charter {
    Charter::default()
}

fn forge(account_id: &AccountId) {
    let charter = made_by_inference(StoredRevocations::from_store);
    let _ = StoredRevocations::from_store(account_id, Vec::new(), &charter);
}

fn main() {
    let _ = forge;
}
