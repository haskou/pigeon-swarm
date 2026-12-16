// SPDX-License-Identifier: AGPL-3.0-only
//! A crate that cannot name the directory charter cannot have one inferred from
//! the signature of the constructor of a fetched list either: the charter
//! implements no constructor trait, so `Default` is not satisfied (E0277).
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::fetched::FetchedDeviceList;

fn made_by_inference<Charter: Default, Out>(
    _make: fn(&AccountId, Vec<u8>, &Charter) -> Out,
) -> Charter {
    Charter::default()
}

fn forge(account_id: &AccountId) {
    let charter = made_by_inference(FetchedDeviceList::from_node);
    let _ = FetchedDeviceList::from_node(account_id, Vec::new(), &charter);
}

fn main() {
    let _ = forge;
}
