// SPDX-License-Identifier: AGPL-3.0-only
//! The console buffer: wiping, bounds, editing, and that nothing prints it.

use std::fmt::{Debug, Display};
use std::marker::PhantomData;

use zeroize::ZeroizeOnDrop;

use super::{ConsoleError, ConsoleLine};

/// Whether `$type` implements the bound `$bound`, decided at compile time by method
/// resolution: a reference receiver finds the trait implemented for `Probe<T>` first when
/// the bound holds, and falls back to the trait for `&Probe<T>` otherwise.
macro_rules! implements {
    ($type:ty: $bound:path) => {{
        struct Probe<T>(PhantomData<T>);
        #[allow(dead_code, reason = "unused where the bound does not hold")]
        trait Holds {
            fn holds(&self) -> bool {
                true
            }
        }
        impl<T: $bound> Holds for Probe<T> {}
        #[allow(dead_code, reason = "unused where the bound holds")]
        trait Fallback {
            fn holds(&self) -> bool {
                false
            }
        }
        impl<T> Fallback for &Probe<T> {}
        (&Probe::<$type>(PhantomData)).holds()
    }};
}

/// The units the line holds, copied out for a comparison.
fn contents(line: &ConsoleLine) -> Vec<u16> {
    line.units().to_vec()
}

/// A line that holds `units`, filled the way a read fills it.
fn line_with(capacity: usize, units: &[u16]) -> ConsoleLine {
    let mut line = ConsoleLine::new(capacity);
    line.spare_mut()[..units.len()].copy_from_slice(units);
    line.commit(units.len());
    line
}

#[test]
fn the_probe_sees_a_trait_that_is_implemented_and_one_that_is_not() {
    assert!(implements!(String: Debug));
    assert!(implements!(String: Display));
    assert!(!implements!(std::cell::Cell<u8>: Sync));
}

#[test]
fn the_console_line_prints_nothing() {
    assert!(!implements!(ConsoleLine: Debug));
    assert!(!implements!(ConsoleLine: Display));
    assert!(!implements!(ConsoleLine: Clone));
}

/// The reader holds a handle and a saved mode, no secret, but it is the object a caller keeps
/// next to the line, so it prints nothing either. It exists only on Windows, so this test is
/// built (and run) for a Windows target.
#[cfg(windows)]
#[test]
fn the_console_input_prints_nothing() {
    use crate::console::ConsoleInput;

    assert!(!implements!(ConsoleInput: Debug));
    assert!(!implements!(ConsoleInput: Display));
}

/// Compiles only for a type that wipes itself when dropped.
fn wiped_on_drop<T: ZeroizeOnDrop>(_: &T) {}

#[test]
fn the_storage_of_a_line_is_wiped_when_the_line_is_dropped() {
    // Bound to the field: replacing the `Zeroizing` box with a plain one stops this compiling.
    // The pattern names every field with no `..`, so a field added later must be classified here.
    let line = ConsoleLine::new(4);
    let ConsoleLine { units, length: _ } = &line;
    wiped_on_drop(units);
}

#[test]
fn the_error_carries_no_line_data_and_prints() {
    assert!(implements!(ConsoleError: Debug));
    assert!(implements!(ConsoleError: Display));
    assert_eq!(
        ConsoleError::Os(5).to_string(),
        "console call failed with system error 5"
    );
}

#[test]
fn a_new_line_is_empty_with_the_capacity_asked_for() {
    let line = ConsoleLine::new(16);
    assert!(line.is_empty());
    assert_eq!((line.len(), line.capacity()), (0, 16));
    assert_eq!(line.units(), []);
}

#[test]
fn a_read_fills_the_spare_part_and_commits_the_count() {
    let mut line = ConsoleLine::new(4);
    assert_eq!(line.spare_mut().len(), 4);
    line.spare_mut()[..2].copy_from_slice(&[0x61, 0x62]);
    line.commit(2);
    assert_eq!(contents(&line), [0x61, 0x62]);
    assert_eq!(line.spare_mut().len(), 2);
}

#[test]
fn committing_more_than_the_room_stops_at_the_capacity() {
    let mut line = ConsoleLine::new(3);
    line.commit(10);
    assert_eq!(line.len(), 3);
    line.commit(usize::MAX);
    assert_eq!(line.len(), 3);
}

#[test]
fn clear_empties_the_line_and_wipes_the_storage() {
    let mut line = line_with(4, &[0x73, 0x65, 0x63]);
    line.clear();
    assert!(line.is_empty());
    assert!(line.spare_mut().iter().all(|unit| *unit == 0));
    assert_eq!(
        line.spare_mut().len(),
        4,
        "the whole buffer is spare and zero"
    );
}

#[test]
fn erasing_a_character_wipes_its_unit() {
    let mut line = line_with(4, &[0x61, 0x62]);
    assert!(line.erase_last_character());
    assert_eq!(contents(&line), [0x61]);
    assert_eq!(line.spare_mut()[0], 0, "the removed unit is zero");
}

#[test]
fn erasing_a_surrogate_pair_removes_both_units() {
    let mut line = line_with(4, &[0x61, 0xD83D, 0xDE00]);
    assert!(line.erase_last_character());
    assert_eq!(contents(&line), [0x61]);
    assert!(line.spare_mut().iter().all(|unit| *unit == 0));
}

#[test]
fn a_lone_surrogate_unit_is_erased_alone() {
    let mut line = line_with(4, &[0x61, 0xDE00]);
    assert!(line.erase_last_character());
    assert_eq!(contents(&line), [0x61]);
}

#[test]
fn erasing_from_an_empty_line_does_nothing() {
    let mut line = ConsoleLine::new(2);
    assert!(!line.erase_last_character());
    assert!(line.is_empty());
}

#[test]
fn a_zero_capacity_line_has_no_room_and_survives_every_call() {
    let mut line = ConsoleLine::new(0);
    assert_eq!(line.spare_mut(), []);
    line.commit(1);
    assert!(!line.erase_last_character());
    line.clear();
    assert!(line.is_empty());
}
