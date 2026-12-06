// SPDX-License-Identifier: AGPL-3.0-only
//! The store holds 3 199 notices and no more.

use super::support::{NOTICES_RECORD, Owner, RAISED_AT, commit, set_of};
use crate::own_records::support::Profile;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_store::error::{OwnDeviceError, StoreError};
use pigeon_store::own_device_notices::notices;

/// A notices record of `count` pending `DeviceAdded` notices of change 1, in
/// the stored layout (module documentation of `own_device_notices`).
fn planted_notices(count: u64) -> Vec<u8> {
    let key = device_auth_public_key().serialize();
    let mut record = vec![0x02];
    record.extend_from_slice(&(count + 1).to_be_bytes());
    record.extend_from_slice(&2u64.to_be_bytes());
    record.extend_from_slice(&u32::try_from(count).expect("fits").to_be_bytes());
    for notice_id in 1..=count {
        record.extend_from_slice(&notice_id.to_be_bytes());
        record.extend_from_slice(&1u64.to_be_bytes());
        record.push(0x01);
        record.extend_from_slice(&2u64.to_be_bytes());
        record.extend_from_slice(&RAISED_AT.to_be_bytes());
        record.push(0x01);
        // The subject: a device id and a key follow.
        record.push(0x01);
        record.push(2);
        record.extend_from_slice(&key);
    }
    record
}

#[test]
fn the_store_holds_3_199_notices_and_no_more() {
    const BOUND: u64 = 3 * 1_024 + 125 + 1 + 1;
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let planted = planted_notices(BOUND - 1);
    profile
        .database
        .put(NOTICES_RECORD, &planted)
        .expect("planted");
    assert_eq!(notices(&profile.database).expect("reads").len(), 3_198);
    // Two more notices would pass the bound: refused, nothing written.
    let two = owner.observe(
        2,
        &set_of(&[
            (1, owner.own, false),
            (2, device_auth_public_key(), false),
            (3, device_auth_public_key(), false),
        ]),
        baseline.observed(),
    );
    assert_eq!(
        commit(&profile.database, &two, RAISED_AT),
        Err(StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesFull))
    );
    assert_eq!(
        profile
            .database
            .get(NOTICES_RECORD)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(planted.as_slice())
    );
    // One more reaches it exactly.
    let one = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (2, device_auth_public_key(), false)]),
        baseline.observed(),
    );
    commit(&profile.database, &one, RAISED_AT).expect("committed");
    assert_eq!(
        notices(&profile.database).expect("reads").len(),
        usize::try_from(BOUND).expect("fits")
    );
}
