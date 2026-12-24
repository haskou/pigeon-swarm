// SPDX-License-Identifier: AGPL-3.0-only
//! The argument sets: each gives the values it declares, and an amount of
//! memory is read as the person reads it.

use super::planted::{CountedNamed, Pair, ShortPair};
use crate::text::arguments::{
    Amount, Arguments, Counted, Ended, Figured, Groups, Kind, Limits, Memory, Named, NoArgs,
    Numbered, Percent, Places, Position, Slot,
};

/// Whether `shape` gives, in order, a value of the kind it declares for each
/// of its names.
fn gives_what_it_declares<A: Arguments>(shape: &A) -> bool {
    let values = shape.values();
    values.len() == A::DECLARED.len()
        && values
            .iter()
            .zip(A::DECLARED)
            .all(|(value, declared)| value.fits(declared.kind))
}

#[test]
fn every_argument_set_gives_the_values_it_declares() {
    assert!(gives_what_it_declares(&NoArgs));
    assert!(gives_what_it_declares(&Counted { count: 3 }));
    assert!(gives_what_it_declares(&Named));
    assert!(gives_what_it_declares(&Groups));
    assert!(gives_what_it_declares(&Ended));
    assert!(gives_what_it_declares(&CountedNamed { count: 3 }));
    assert!(gives_what_it_declares(&Numbered { number: 3 }));
    assert!(gives_what_it_declares(&Position { step: 1, total: 5 }));
    assert!(gives_what_it_declares(&Memory {
        needed: Amount::of_bytes(1),
        available: Amount::of_bytes(1),
    }));
    assert!(gives_what_it_declares(&Pair));
    assert!(gives_what_it_declares(&Figured { count: 1_000 }));
    assert!(gives_what_it_declares(&Percent { percent: 97 }));
    assert!(gives_what_it_declares(&Limits {
        min: 100,
        max: 100_000,
    }));
}

#[test]
fn a_set_that_gives_a_wrong_value_is_not_taken_for_one_that_gives_the_right_ones() {
    // The control of the check above: a set that declares a count and gives a
    // place fails it.
    struct Wrong;
    impl Arguments for Wrong {
        const DECLARED: &'static [crate::text::arguments::Declared] =
            &[crate::text::arguments::Declared::new(
                "count",
                crate::text::arguments::Kind::Count,
            )];
        fn values(&self) -> Vec<crate::text::arguments::Value> {
            vec![crate::text::arguments::Value::Slot(Slot::FIRST)]
        }
    }
    assert!(!gives_what_it_declares(&Wrong));
}

#[test]
fn a_place_is_one_noncharacter_and_only_the_markers_below_the_limit_are_places() {
    assert_eq!(Slot::FIRST.marker(), '\u{FDD0}');
    assert_eq!(Slot::SECOND.marker(), '\u{FDD1}');
    assert_eq!(Slot::of_marker('\u{FDD1}', 2), Some(Slot::SECOND));
    assert_eq!(Slot::of_marker('\u{FDD1}', 1), None);
    assert_eq!(Slot::of_marker('a', 2), None);
    assert_eq!(Slot::new(Slot::LIMIT), None);
    assert!(Slot::is_marker('\u{FDEF}'));
    assert!(!Slot::is_marker('\u{FDF0}'));
    assert!(!Slot::is_marker('\u{FDCF}'));
}

/// The three values of an amount, as the message sees them.
fn read(bytes: u64) -> (&'static str, u64, u64) {
    let values = Memory {
        needed: Amount::of_bytes(bytes),
        available: Amount::of_bytes(0),
    }
    .values();
    let [
        crate::text::arguments::Value::Word(unit),
        crate::text::arguments::Value::Count(whole),
        crate::text::arguments::Value::Count(tenth),
        ..,
    ] = values[..]
    else {
        panic!("an amount is a word and two counts: {values:?}");
    };
    (unit, whole, tenth)
}

#[test]
fn an_amount_below_a_gigabyte_is_whole_megabytes() {
    assert_eq!(read(250_000_000), ("megabytes", 250, 0));
    assert_eq!(read(0), ("megabytes", 0, 0));
    assert_eq!(read(499_999), ("megabytes", 0, 0));
    assert_eq!(read(500_000), ("megabytes", 1, 0));
}

#[test]
fn an_amount_from_a_gigabyte_is_gigabytes_with_one_decimal() {
    assert_eq!(read(1_000_000_000), ("gigabytes", 1, 0));
    assert_eq!(read(1_500_000_000), ("gigabytes", 1, 5));
    assert_eq!(read(1_549_999_999), ("gigabytes", 1, 5));
    assert_eq!(read(1_550_000_000), ("gigabytes", 1, 6));
    assert_eq!(read(u64::MAX).0, "gigabytes");
}

#[test]
fn an_amount_just_under_a_gigabyte_rounds_up_to_a_thousand_megabytes() {
    assert_eq!(read(999_600_000), ("megabytes", 1000, 0));
}

/// Whether the names of `A` are as many as the places it declares.
fn names_match_the_places<A: Places>() -> bool {
    let places = A::DECLARED
        .iter()
        .filter(|declared| declared.kind == Kind::Slot)
        .count();
    A::Names::default().as_ref().len() == places
}

#[test]
fn every_shape_with_places_has_one_name_for_each() {
    assert!(names_match_the_places::<Named>());
    assert!(names_match_the_places::<Groups>());
    assert!(names_match_the_places::<Ended>());
    assert!(names_match_the_places::<CountedNamed>());
    assert!(names_match_the_places::<Pair>());
}

#[test]
fn a_shape_with_too_few_names_for_its_places_is_refused_by_the_check() {
    // The control of the check above: two places and one name.
    assert!(!names_match_the_places::<ShortPair>());
}

#[test]
fn a_figure_is_written_in_groups_of_three_digits() {
    use crate::text::catalogue::grouped;
    assert_eq!(grouped(0, ','), "0");
    assert_eq!(grouped(999, ','), "999");
    assert_eq!(grouped(1_000, ','), "1,000");
    assert_eq!(grouped(100_000, '.'), "100.000");
    assert_eq!(grouped(1_234_567, ','), "1,234,567");
    assert_eq!(grouped(u64::MAX, ','), "18,446,744,073,709,551,615");
}
