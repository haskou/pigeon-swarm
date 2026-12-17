// SPDX-License-Identifier: AGPL-3.0-only
//! The one signer of the own `DeviceList` takes a
//! `VerifiedJoin`, never a `DeviceSet`: the result
//! of `DeviceSet::revoke` or `add` cannot reach it.
use pigeon_core::{
    account::Account,
    own_list::{GrantedChange, PasswordListChange, sign_own_list},
};
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::listing_grant::{ListingUnit, PasswordAct};

fn probe(account: &Account, set: &DeviceSet, unit: ListingUnit<PasswordAct>) {
    let granted = GrantedChange::Password(PasswordListChange::Rejoin, unit);
    let _ = sign_own_list(account, set, &[], granted);
}

fn main() {}
