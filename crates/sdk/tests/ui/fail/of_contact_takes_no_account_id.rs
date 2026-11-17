// SPDX-License-Identifier: AGPL-3.0-only
//! `ServedDeviceList::of_contact` takes the token of the own account, not an
//! `&AccountId` any caller could fill with another account (card PS-1267).
use pigeon_crypto::account::AccountId;
use pigeon_sdk::directory::ServedDeviceList;

fn probe(served: ServedDeviceList, claimed_own: &AccountId) {
    let _ = served.of_contact(claimed_own);
}

fn main() {}
