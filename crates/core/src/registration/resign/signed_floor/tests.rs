// SPDX-License-Identifier: AGPL-3.0-only
//! The counter of what the device signed (`publication.signed.v1`): its frozen
//! layout, its strict reader and the rule that it only goes up.

use super::{FIRST_SIGNED, FORMAT, LayoutError, RECORD_BYTES, SignedFloor, SignedFloorError};
use crate::registration::FIRST_VERSION;

const fn floor(bundle_version: u64, batch_sequence: u64) -> SignedFloor {
    SignedFloor {
        bundle_version,
        batch_sequence,
    }
}

#[test]
fn a_record_is_the_format_byte_and_the_two_numbers_big_endian() {
    let record = floor(7, 1_030).encode();

    assert_eq!(
        record,
        [
            &[1u8][..],
            &[0, 0, 0, 0, 0, 0, 0, 7],
            &[0, 0, 0, 0, 0, 0, 0x04, 0x06],
        ]
        .concat()
    );
    assert_eq!(record.len(), RECORD_BYTES);
    assert_eq!(record[0], FORMAT, "the format byte");
}

#[test]
fn a_record_reads_back_as_the_numbers_it_was_written_with() {
    assert_eq!(
        SignedFloor::decode(&floor(7, 1_030).encode()),
        Ok(floor(7, 1_030))
    );
    assert_eq!(
        SignedFloor::decode(&floor(u64::MAX, u64::MAX).encode()),
        Ok(floor(u64::MAX, u64::MAX))
    );
}

#[test]
fn a_record_of_another_format_is_refused() {
    let mut record = floor(1, 1).encode();
    record[0] = 2;

    assert_eq!(
        SignedFloor::decode(&record),
        Err(SignedFloorError::Layout(LayoutError::WrongFormat))
    );
}

#[test]
fn a_record_of_another_length_is_refused_at_every_length() {
    let record = floor(3, 4).encode();

    for length in 0..RECORD_BYTES {
        assert_eq!(
            SignedFloor::decode(&record[..length]),
            Err(SignedFloorError::Layout(LayoutError::WrongLength)),
            "cut at {length}"
        );
    }
    let mut longer = record.clone();
    longer.push(0);
    assert_eq!(
        SignedFloor::decode(&longer),
        Err(SignedFloorError::Layout(LayoutError::WrongLength))
    );
}

#[test]
fn a_record_with_a_zero_number_is_refused_because_the_first_signature_is_at_one() {
    assert_eq!(
        SignedFloor::decode(&floor(0, 1).encode()),
        Err(SignedFloorError::ZeroNumber)
    );
    assert_eq!(
        SignedFloor::decode(&floor(1, 0).encode()),
        Err(SignedFloorError::ZeroNumber)
    );
    assert_eq!(SignedFloor::decode(&floor(1, 1).encode()), Ok(floor(1, 1)));
}

#[test]
fn raising_takes_the_larger_of_each_number_and_never_lowers_one() {
    assert_eq!(floor(2, 9).raised_to(floor(5, 3)), floor(5, 9));
    assert_eq!(floor(5, 9).raised_to(floor(2, 3)), floor(5, 9));
    assert_eq!(floor(4, 4).raised_to(floor(4, 4)), floor(4, 4));
}

#[test]
fn nothing_is_signed_at_zero_and_the_first_signature_is_at_the_first_version() {
    assert_eq!(SignedFloor::NOTHING, floor(0, 0));
    assert_eq!(FIRST_SIGNED, floor(FIRST_VERSION, FIRST_VERSION));
    assert_eq!(FIRST_VERSION, 1);
}
