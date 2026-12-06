// SPDX-License-Identifier: AGPL-3.0-only
//! The 35-byte layout of a copy awaiting its acknowledgement, byte by byte,
//! and the strict read of every malformed form.

use super::*;

const ID: [u8; 16] = [0x22; 16];

fn first_by_put() -> AwaitingRecord {
    AwaitingRecord::new(
        MessageId::from_bytes(ID),
        Attempt::First {
            history_index: 0x0102_0304_0506_0708,
        },
        ROUTE_MAILBOX,
        0x1112_1314_1516_1718,
    )
    .unwrap()
}

#[test]
fn a_record_is_exactly_35_bytes_in_its_layout() {
    let mut expected = vec![1];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&[0x01, 0x01]);
    expected.extend_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(LENGTH, 35);
    assert_eq!(first_by_put().encode(), expected);
}

#[test]
fn a_stored_record_reads_back_to_the_same_record() {
    let reseal_by_intro = AwaitingRecord::new(
        MessageId::from_bytes(ID),
        Attempt::Reseal { history_index: 3 },
        ROUTE_INTRO,
        9,
    )
    .unwrap();
    for record in [first_by_put(), reseal_by_intro] {
        assert_eq!(AwaitingRecord::decode(&record.encode()), Some(record));
    }
    assert!(reseal_by_intro.went_by_intro());
    assert!(!first_by_put().went_by_intro());
    assert_eq!(first_by_put().sent_at(), 0x1112_1314_1516_1718);
    assert_eq!(first_by_put().id(), &MessageId::from_bytes(ID));
    assert_eq!(
        first_by_put().attempt(),
        Attempt::First {
            history_index: 0x0102_0304_0506_0708
        }
    );
}

#[test]
fn a_control_copy_never_waits_for_an_acknowledgement() {
    assert_eq!(
        AwaitingRecord::new(
            MessageId::from_bytes(ID),
            Attempt::Control,
            ROUTE_MAILBOX,
            1
        ),
        None
    );
}

#[test]
fn a_route_byte_that_is_no_route_is_refused() {
    for route in [0x00_u8, 0x03, 0xFF] {
        assert_eq!(
            AwaitingRecord::new(
                MessageId::from_bytes(ID),
                Attempt::First { history_index: 0 },
                route,
                1
            ),
            None,
            "{route}"
        );
    }
}

#[test]
fn every_malformed_form_reads_as_no_record() {
    let good = first_by_put().encode();
    let mut forms: Vec<(&str, Vec<u8>)> = vec![("empty", Vec::new())];
    for format in [0_u8, 2, 0xFF] {
        let mut bad = good.clone();
        bad[0] = format;
        forms.push(("another format byte", bad));
    }
    let mut long = good.clone();
    long.push(0);
    forms.push(("a trailing byte", long));
    forms.push(("a cut value", good[..LENGTH - 1].to_vec()));
    for attempt in [0x00_u8, 0x03, 0xFF] {
        let mut bad = good.clone();
        bad[17] = attempt;
        forms.push(("an attempt that does not wait", bad));
    }
    for route in [0x00_u8, 0x03] {
        let mut bad = good.clone();
        bad[18] = route;
        forms.push(("an unknown route", bad));
    }
    for (what, value) in forms {
        assert_eq!(AwaitingRecord::decode(&value), None, "{what}");
    }
}
