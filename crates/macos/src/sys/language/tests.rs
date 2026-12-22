// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds over lists made here, and one call of the real system. No test prints or compares
//! a name of the user who runs it.

use core_foundation::number::CFNumber;
use core_foundation_sys::string::CFStringCreateWithCharacters;

use super::*;

/// A list with the entries `entries`, as the system hands one over.
fn list_of(entries: &[CFType]) -> CFArray {
    CFArray::from_CFTypes(entries).into_untyped()
}

fn text(name: &str) -> CFType {
    CFString::new(name).as_CFType()
}

#[test]
fn the_names_come_in_the_order_of_the_list() {
    let list = list_of(&[text("es-ES"), text("en-GB"), text("zh-Hans-CN")]);

    assert_eq!(names_of(&list), ["es-ES", "en-GB", "zh-Hans-CN"]);
}

#[test]
fn an_empty_list_gives_no_name() {
    assert_eq!(names_of(&list_of(&[])), Vec::<String>::new());
}

#[test]
fn only_the_first_eight_entries_are_read() {
    let entries: Vec<CFType> = (0..=MAX_NAMES).map(|at| text(&format!("n{at}"))).collect();

    let names = names_of(&list_of(&entries));

    assert_eq!(names, ["n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7"]);
}

#[test]
fn a_name_of_exactly_the_limit_is_kept_and_one_byte_more_is_left_out() {
    let at_limit = "x".repeat(MAX_NAME_BYTES);
    let over = "x".repeat(MAX_NAME_BYTES + 1);

    let names = names_of(&list_of(&[text(&over), text(&at_limit), text("es")]));

    assert_eq!(names, [at_limit.as_str(), "es"]);
}

#[test]
fn the_limit_counts_bytes_and_not_characters() {
    // Two bytes each: 32 fit in 64 bytes, 33 do not.
    let fits = "ñ".repeat(MAX_NAME_BYTES / 2);
    let over = "ñ".repeat(MAX_NAME_BYTES / 2 + 1);

    assert_eq!(names_of(&list_of(&[text(&over), text(&fits)])), [fits]);
}

#[test]
fn an_entry_that_is_no_text_is_left_out() {
    let list = list_of(&[CFNumber::from(7_i32).as_CFType(), text("es-ES")]);

    assert_eq!(names_of(&list), ["es-ES"]);
}

#[test]
fn a_name_with_half_a_character_is_left_out() {
    // A high surrogate alone has no UTF-8 form.
    let units = [u16::from(b'e'), 0xD800];
    // SAFETY: `units` holds the two code units the call copies; a null allocator is the default.
    let raw = unsafe { CFStringCreateWithCharacters(ptr::null(), units.as_ptr(), 2) };
    assert!(!raw.is_null());
    // SAFETY: `raw` is a reference this test owns (the create rule), not null.
    let broken = unsafe { CFString::wrap_under_create_rule(raw) };

    let names = names_of(&list_of(&[broken.as_CFType(), text("es-ES")]));

    assert_eq!(names, ["es-ES"]);
}

#[test]
fn the_real_call_returns() {
    // Only that it returns, and within the bounds: the names belong to the user of this Mac.
    let names = preferred_languages();

    assert!(names.len() <= MAX_NAMES);
}
