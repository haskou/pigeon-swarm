// SPDX-License-Identifier: AGPL-3.0-only
//! The stand-in for a missing device list (PS-595): it goes through the real
//! decoder with real keys, fails like a real damaged row, and belongs to no
//! real account.

use super::super::{ENTRY_BYTES, HEADER_BYTES};
use super::*;
use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device};

fn stand_in(device_count: usize) -> StandInDeviceJoin {
    StandInDeviceJoin::new(device_count).expect("stand-in")
}

/// The real decoder's answer for the stand-in's own bytes and account.
fn real_decode(stand_in: &StandInDeviceJoin) -> Result<DeviceListJoin, RecordError> {
    DeviceListJoin::from_bytes(&stand_in.bytes, &stand_in.account_id)
}

#[test]
fn a_well_formed_stand_in_decodes_as_a_real_join_for_every_device_count() {
    for count in [0, 1, StandInDeviceJoin::TYPICAL_DEVICE_COUNT, 127, 128, 300] {
        let stand_in = stand_in(count);
        let join = real_decode(&stand_in).expect("decodes");
        assert_eq!(
            join.devices().active().len() + join.devices().revoked().len(),
            count
        );
        assert_eq!(join.account_id(), &stand_in.account_id);
        assert_eq!(join.to_bytes(), stand_in.bytes, "one encoding");
    }
}

#[test]
fn the_largest_stand_in_has_as_many_entries_as_a_join_can_hold() {
    let stand_in = stand_in(MAX_DEVICE_ENTRIES);
    let join = real_decode(&stand_in).expect("decodes");
    assert_eq!(join.devices().active().len(), 127);
    assert_eq!(join.devices().revoked().len(), MAX_DEVICE_ENTRIES - 127);
}

#[test]
fn a_stand_in_for_more_entries_than_a_join_holds_is_refused() {
    assert!(matches!(
        StandInDeviceJoin::new(MAX_DEVICE_ENTRIES + 1),
        Err(RecordError::DeviceListFull)
    ));
}

#[test]
fn the_typical_stand_in_has_the_documented_count() {
    let stand_in = StandInDeviceJoin::typical().expect("stand-in");
    let join = real_decode(&stand_in).expect("decodes");
    let held = join.devices().active().len() + join.devices().revoked().len();
    assert_eq!(held, StandInDeviceJoin::TYPICAL_DEVICE_COUNT);
}

#[test]
fn the_work_succeeds_on_a_well_formed_stand_in_for_present_and_absent_ids() {
    let stand_in = stand_in(StandInDeviceJoin::TYPICAL_DEVICE_COUNT);
    assert_eq!(stand_in.decode_and_look_up(device(1)), Ok(()));
    assert_eq!(stand_in.decode_and_look_up(device(127)), Ok(()));
}

#[test]
fn the_lookup_finds_the_active_holder_of_a_present_id_and_none_for_an_absent_one() {
    let stand_in = stand_in(2);
    let found = stand_in.look_up(device(2)).expect("decodes");
    assert_eq!(found.map(|holder| holder.device_id()), Some(device(2)));
    assert!(stand_in.look_up(device(3)).expect("decodes").is_none());
}

/// Every damage a stored row can have, applied to the stand-in's bytes.
fn damaged_stand_ins() -> Vec<(&'static str, StandInDeviceJoin)> {
    let make = |damage: &dyn Fn(&mut Vec<u8>)| {
        let mut stand_in = stand_in(3);
        damage(&mut stand_in.bytes);
        stand_in
    };
    let entry_start = HEADER_BYTES;
    vec![
        (
            "truncated",
            make(&|bytes| {
                bytes.pop();
            }),
        ),
        ("extended", make(&|bytes| bytes.push(0))),
        ("empty", make(&Vec::clear)),
        ("format byte", make(&|bytes| bytes[0] = 0x02)),
        ("account", make(&|bytes| bytes[1] ^= 0x01)),
        ("count", make(&|bytes| bytes[HEADER_BYTES - 1] = 4)),
        ("state byte", make(&|bytes| bytes[entry_start + 34] = 0x09)),
        (
            "key out of order",
            make(&|bytes| {
                let (first, rest) = bytes[entry_start..].split_at_mut(ENTRY_BYTES);
                first.swap_with_slice(&mut rest[..ENTRY_BYTES]);
            }),
        ),
        ("key type byte", make(&|bytes| bytes[entry_start] = 0x00)),
        ("device id", make(&|bytes| bytes[entry_start + 33] = 0)),
    ]
}

#[test]
fn a_damaged_stand_in_fails_the_work_exactly_like_a_damaged_real_row() {
    for (damage, stand_in) in damaged_stand_ins() {
        let real = real_decode(&stand_in);
        assert_eq!(
            real.as_ref().err(),
            Some(&RecordError::InvalidJoinState),
            "{damage}"
        );
        assert_eq!(
            stand_in.decode_and_look_up(device(1)),
            Err(RecordError::InvalidJoinState),
            "{damage}"
        );
    }
}

#[test]
fn the_stand_in_bytes_do_not_decode_for_a_real_account() {
    let stand_in = stand_in(StandInDeviceJoin::TYPICAL_DEVICE_COUNT);
    for seed in [SEED_V1, SEED_V2] {
        let real = TestAccount::of(seed).keys();
        let decoded = DeviceListJoin::from_bytes(&stand_in.bytes, real.account_id());
        assert_eq!(decoded.err(), Some(RecordError::InvalidJoinState));
        assert_ne!(&stand_in.account_id, real.account_id());
    }
}

#[test]
fn no_holder_of_the_stand_in_belongs_to_a_real_account() {
    let stand_in = stand_in(StandInDeviceJoin::TYPICAL_DEVICE_COUNT);
    let real = TestAccount::of(SEED_V1).keys();
    for id in 1..=4 {
        let holder = stand_in
            .look_up(device(id))
            .expect("decodes")
            .expect("held");
        assert_eq!(holder.account_id(), &stand_in.account_id);
        assert_ne!(holder.account_id(), real.account_id());
    }
}

#[test]
fn every_stand_in_is_a_fresh_account_with_fresh_keys() {
    let first = stand_in(StandInDeviceJoin::TYPICAL_DEVICE_COUNT);
    let second = stand_in(StandInDeviceJoin::TYPICAL_DEVICE_COUNT);
    assert_ne!(first.account_id, second.account_id);
    let first_keys = real_decode(&first).expect("decodes").devices().active();
    let second_keys = real_decode(&second).expect("decodes").devices().active();
    for (_, key) in &first_keys {
        assert!(second_keys.iter().all(|(_, other)| other != key));
    }
}
