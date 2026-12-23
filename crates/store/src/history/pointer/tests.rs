// SPDX-License-Identifier: AGPL-3.0-only
//! The pointer codec and its rules alone: the exact bytes, the size `43 + 17 n`, the order of
//! the devices, what a later copy may add and every value the reader must refuse.

use super::*;

const ACCOUNT: [u8; ACCOUNT_ID_LEN] = [0xA1; ACCOUNT_ID_LEN];

fn copy(byte: u8) -> MessageId {
    MessageId::from_bytes([byte; 16])
}

fn pointer(devices: u8, copies: &[(u8, u8)]) -> Pointer {
    let copies = copies
        .iter()
        .map(|(device, byte)| (*device, copy(*byte)))
        .collect();
    Pointer::new(&ACCOUNT, 7, devices, copies).unwrap()
}

#[test]
fn a_pointer_is_the_format_the_account_the_index_d_n_and_the_pairs() {
    let value = pointer(3, &[(1, 0x11), (3, 0x33)]).encode();
    let mut expected = vec![0x01];
    expected.extend_from_slice(&ACCOUNT);
    expected.extend_from_slice(&7_u64.to_be_bytes());
    expected.extend_from_slice(&[3, 2, 1]);
    expected.extend_from_slice(&[0x11; 16]);
    expected.push(3);
    expected.extend_from_slice(&[0x33; 16]);
    assert_eq!(value, expected);
}

#[test]
fn the_layout_is_what_the_charge_of_the_core_counts() {
    use pigeon_core::history::charge::{
        MAX_SEND_DEVICES, POINTER_ENTRY_BYTES, POINTER_FIXED_BYTES,
    };

    assert_eq!(u64::try_from(FIXED_LEN), Ok(POINTER_FIXED_BYTES));
    assert_eq!(u64::try_from(ENTRY_LEN), Ok(POINTER_ENTRY_BYTES));
    assert_eq!(u64::from(MAX_DEVICE), MAX_SEND_DEVICES);
}

#[test]
fn a_pointer_is_43_bytes_and_17_for_each_copy_listed() {
    for count in 1..=5_u8 {
        let copies: Vec<(u8, u8)> = (1..=count).map(|device| (device, device)).collect();
        assert_eq!(
            pointer(5, &copies).encode().len(),
            43 + 17 * usize::from(count)
        );
    }
}

#[test]
fn a_pointer_reads_back_as_written() {
    let held = pointer(127, &[(1, 1), (64, 2), (127, 3)]);
    assert_eq!(Pointer::decode(&held.encode()), Ok(held.clone()));
    assert_eq!(held.index(), 7);
    assert_eq!(held.devices(), 127);
    assert_eq!(held.account(), &ACCOUNT);
    assert_eq!(held.copies().len(), 3);
}

#[test]
fn a_later_copy_is_listed_at_its_place_in_the_order_of_the_devices() {
    let held = pointer(4, &[(2, 2)]);
    let with_first = held.with_copy(1, copy(1)).unwrap();
    let with_last = with_first.with_copy(4, copy(4)).unwrap();
    let all = with_last.with_copy(3, copy(3)).unwrap();
    let devices: Vec<u8> = all.copies().iter().map(|(device, _)| *device).collect();
    assert_eq!(devices, [1, 2, 3, 4]);
    assert_eq!(Pointer::decode(&all.encode()), Ok(all));
}

#[test]
fn a_device_listed_twice_or_a_copy_past_d_is_damage_and_changes_nothing() {
    let held = pointer(2, &[(1, 1)]);
    assert_eq!(
        held.with_copy(1, copy(9)),
        Err(StoreError::History(HistoryError::HistoryDamaged))
    );
    let full = held.with_copy(2, copy(2)).unwrap();
    assert_eq!(
        full.with_copy(3, copy(3)),
        Err(StoreError::History(HistoryError::HistoryDamaged)),
        "n would pass D"
    );
    for device in [0, 128, 255] {
        assert_eq!(
            held.with_copy(device, copy(5)),
            Err(StoreError::History(HistoryError::HistoryDamaged)),
            "device {device}"
        );
    }
}

#[test]
fn a_copy_id_that_is_listed_already_is_refused_for_another_device() {
    let held = pointer(3, &[(1, 1), (3, 3)]);
    assert_eq!(
        held.with_copy(2, copy(1)),
        Err(StoreError::History(HistoryError::HistoryDamaged)),
        "the id of device 1 for device 2"
    );
    assert_eq!(
        held.with_copy(2, copy(3)),
        Err(StoreError::History(HistoryError::HistoryDamaged)),
        "the id of device 3 for device 2"
    );
    assert!(
        held.with_copy(2, copy(2)).is_ok(),
        "the same call with a new id"
    );
}

#[test]
fn a_pointer_that_lists_one_copy_id_for_two_devices_is_refused_by_the_constructor_and_the_reader() {
    assert_eq!(
        Pointer::new(&ACCOUNT, 0, 3, vec![(1, copy(7)), (2, copy(7))]),
        Err(malformed()),
        "adjacent devices"
    );
    assert_eq!(
        Pointer::new(
            &ACCOUNT,
            0,
            3,
            vec![(1, copy(7)), (2, copy(8)), (3, copy(7))]
        ),
        Err(malformed()),
        "devices apart"
    );
    let good = pointer(2, &[(1, 1), (2, 2)]).encode();
    let mut repeated = good.clone();
    repeated[43 + 17 + 1..].copy_from_slice(&[1; 16]);
    assert_eq!(Pointer::decode(&repeated), Err(malformed()));
    assert!(Pointer::decode(&good).is_ok());
}

#[test]
fn the_constructors_refuse_a_value_the_writer_would_not_write() {
    let one = vec![(1, copy(1))];
    assert_eq!(Pointer::new(&ACCOUNT, 0, 0, one.clone()), Err(malformed()));
    assert_eq!(
        Pointer::new(&ACCOUNT, 0, 128, one.clone()),
        Err(malformed())
    );
    assert_eq!(Pointer::new(&ACCOUNT, 0, 1, Vec::new()), Err(malformed()));
    assert_eq!(
        Pointer::new(&ACCOUNT, 0, 1, vec![(1, copy(1)), (2, copy(2))]),
        Err(malformed()),
        "n above D"
    );
    assert_eq!(
        Pointer::new(&ACCOUNT, 0, 3, vec![(2, copy(1)), (1, copy(2))]),
        Err(malformed()),
        "descending"
    );
    assert_eq!(
        Pointer::new(&ACCOUNT, 0, 3, vec![(2, copy(1)), (2, copy(2))]),
        Err(malformed()),
        "the same device twice"
    );
    assert_eq!(
        Pointer::new(&ACCOUNT, 0, 3, vec![(0, copy(1))]),
        Err(malformed()),
        "device 0"
    );
    assert_eq!(
        Pointer::new(&ACCOUNT, 0, 3, vec![(128, copy(1))]),
        Err(malformed()),
        "device 128"
    );
    assert!(Pointer::new(&ACCOUNT, u64::MAX, 127, vec![(127, copy(1))]).is_ok());
}

#[test]
fn the_reader_refuses_every_value_the_writer_would_not_write() {
    let good = pointer(2, &[(1, 1), (2, 2)]).encode();
    assert!(Pointer::decode(&good).is_ok());
    let with = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut value = good.clone();
        edit(&mut value);
        value
    };
    let refused = [
        ("empty", Vec::new()),
        ("another format", with(&|v| v[0] = 0x02)),
        ("format zero", with(&|v| v[0] = 0x00)),
        ("d zero", with(&|v| v[41] = 0)),
        ("d above 127", with(&|v| v[41] = 128)),
        ("n zero", with(&|v| v[42] = 0)),
        ("n above d", with(&|v| v[42] = 3)),
        ("n below the pairs", with(&|v| v[42] = 1)),
        (
            "a pair short",
            with(&|v| {
                v.pop();
            }),
        ),
        ("a byte more", with(&|v| v.push(0))),
        ("a device 0", with(&|v| v[43] = 0)),
        ("a device 128", with(&|v| v[43 + 17] = 128)),
        ("devices equal", with(&|v| v[43 + 17] = 1)),
        ("devices descending", with(&|v| v.swap(43, 43 + 17))),
        ("a short header", good[..20].to_vec()),
    ];
    for (name, value) in refused {
        assert_eq!(Pointer::decode(&value), Err(malformed()), "{name}");
    }
}
