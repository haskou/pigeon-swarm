// SPDX-License-Identifier: AGPL-3.0-only
//! The verified records and the account values of the SDK cannot be made by
//! hand: every field is private, so a front end that holds a list, a device
//! set or an account id of its own making cannot hand it to a call that takes
//! the verified one (ADR 0004 section 3, rows `pigeon-sdk` -> `pigeon-crypto`).
//! A `From` of the lower type would also be a way in; the assertions in
//! `identifiers/records/tests.rs` and `identifiers/account/tests.rs` hold that
//! no `From` exists. `VerifiedIdentityDoc` has named fields and its own case,
//! `verified_identity_doc_made_by_hand`.
use pigeon_sdk::{AccountId, AccountKeys, DeviceSet, RemoteDevice, VerifiedDeviceList};

fn probe(lower: ()) {
    let _ = VerifiedDeviceList(lower);
    let _ = DeviceSet(lower);
    let _ = RemoteDevice(lower);
    let _ = AccountKeys(lower);
    let _ = AccountId(lower);
}

fn main() {}
