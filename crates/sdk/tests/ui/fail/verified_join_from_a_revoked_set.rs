// SPDX-License-Identifier: AGPL-3.0-only
//! A `VerifiedJoin` is built from verified lists only: a
//! `DeviceSet` that was revoked or added to by hand is not one.
use pigeon_core::own_list::VerifiedJoin;
use pigeon_crypto::{account::AccountId, identity_records::device_list::DeviceSet};

fn probe(account_id: &AccountId, revoked: &DeviceSet) {
    let _ = VerifiedJoin::of(account_id, &[revoked]);
}

fn probe_from(account_id: AccountId, devices: DeviceSet) {
    let _ = VerifiedJoin::from((account_id, devices, 1_u64));
}

fn main() {}
