// SPDX-License-Identifier: AGPL-3.0-only
//! The range check: both ends are valid, one past each end names the flag and
//! the ends, a zero is refused whatever the range, and a size in MiB is counted
//! in bytes.

use super::{MIB, OutOfRange, in_range, mebibytes, nonzero_u32, nonzero_usize};

const FLAG: &str = "--a-flag";

#[test]
fn both_ends_of_the_range_are_valid() {
    assert_eq!(in_range(FLAG, 2, &(2..=9)), Ok(2));
    assert_eq!(in_range(FLAG, 9, &(2..=9)), Ok(9));
}

#[test]
fn one_past_each_end_is_refused_with_the_flag_and_both_ends() {
    let refused = OutOfRange {
        flag: FLAG,
        min: 2,
        max: 9,
    };
    assert_eq!(in_range(FLAG, 1, &(2..=9)), Err(refused));
    assert_eq!(in_range(FLAG, 10, &(2..=9)), Err(refused));
}

#[test]
fn a_zero_is_refused_as_out_of_the_range_even_when_the_range_holds_it() {
    let refused = OutOfRange {
        flag: FLAG,
        min: 0,
        max: 5,
    };
    assert_eq!(nonzero_u32(FLAG, 0, &(0..=5)), Err(refused));
    assert_eq!(nonzero_usize(FLAG, 0, &(0..=5)), Err(refused));
    assert_eq!(nonzero_u32(FLAG, 3, &(0..=5)).unwrap().get(), 3);
    assert_eq!(nonzero_usize(FLAG, 3, &(0..=5)).unwrap().get(), 3);
}

#[test]
fn mebibytes_are_counted_in_bytes_inside_the_range_and_refused_outside_it() {
    let refused = OutOfRange {
        flag: FLAG,
        min: 2,
        max: 9,
    };
    assert_eq!(mebibytes(FLAG, 2, &(2..=9)), Ok(2 * MIB));
    assert_eq!(mebibytes(FLAG, 9, &(2..=9)), Ok(9 * MIB));
    assert_eq!(mebibytes(FLAG, 1, &(2..=9)), Err(refused));
    assert_eq!(mebibytes(FLAG, 10, &(2..=9)), Err(refused));
}
