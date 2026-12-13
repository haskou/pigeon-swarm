// SPDX-License-Identifier: AGPL-3.0-only
//! The message files may not hold what the format cannot show: functions,
//! terms, attributes, two keys with one id, and a choice with a form that its
//! value can never select. Each case is planted and refused; the control is the
//! same file without the fault.

use crate::text::arguments::{Counted, Memory, Named};
use crate::text::check::{Problem, check};
use crate::text::key::KeyInfo;

fn count_key() -> Vec<KeyInfo> {
    vec![KeyInfo::of::<Counted>("planted-files")]
}

const COUNTED: &str = "planted-files =
    { $count ->
        [one] One file
       *[other] { $count } files
    }
";

#[test]
fn the_files_below_pass_before_each_fault_is_planted() {
    assert_eq!(check(&[COUNTED], &count_key()), []);
}

#[test]
fn a_function_in_a_text_is_a_problem() {
    let shown = "planted-files = { NUMBER($count) } files\n";
    assert_eq!(
        check(&[shown], &count_key()),
        [Problem::FunctionReference {
            id: "planted-files".to_owned()
        }]
    );
}

#[test]
fn a_function_as_a_selector_is_a_problem() {
    let selected = "planted-files =
    { NUMBER($count) ->
        [one] One file
       *[other] Files
    }
";
    assert_eq!(
        check(&[selected], &count_key()),
        [Problem::FunctionReference {
            id: "planted-files".to_owned()
        }]
    );
}

#[test]
fn a_term_is_a_problem_where_it_is_written_and_where_it_is_used() {
    let written = format!("-brand = Pigeon Swarm\n{COUNTED}");
    assert_eq!(
        check(&[&written], &count_key()),
        [Problem::Term {
            id: "brand".to_owned()
        }]
    );
    let used = "planted-files = { -brand } has { $count } files\n";
    assert!(check(&[used], &count_key()).contains(&Problem::Term {
        id: "planted-files".to_owned()
    }));
}

#[test]
fn a_direction_control_inside_a_term_is_not_hidden_by_the_term() {
    let written = "-brand = Pigeon\u{202e}Swarm\nplanted-files = { $count } files\n";
    assert!(check(&[written], &count_key()).contains(&Problem::Term {
        id: "brand".to_owned()
    }));
}

#[test]
fn an_attribute_of_a_message_is_a_problem() {
    let with_attribute = format!("{COUNTED}    .title = Files\n");
    assert_eq!(
        check(&[&with_attribute], &count_key()),
        [Problem::Attribute {
            id: "planted-files".to_owned()
        }]
    );
}

#[test]
fn two_keys_with_one_id_are_a_problem() {
    let twice = vec![
        KeyInfo::of::<Counted>("planted-files"),
        KeyInfo::of::<Named>("planted-files"),
    ];
    assert!(check(&[COUNTED], &twice).contains(&Problem::DuplicateKey {
        id: "planted-files"
    }));
}

#[test]
fn a_form_a_count_can_never_select_is_a_problem() {
    let uno = COUNTED.replace("[one]", "[uno]");
    assert_eq!(
        check(&[&uno], &count_key()),
        [Problem::UnknownVariant {
            id: "planted-files".to_owned(),
            name: "count".to_owned(),
            form: "uno".to_owned()
        }]
    );
}

#[test]
fn a_number_and_every_plural_category_are_forms_a_count_can_select() {
    let all = "planted-files =
    { $count ->
        [0] None
        [zero] Zero
        [one] One
        [two] Two
        [few] Few
        [many] Many
       *[other] Other
    }
";
    assert_eq!(check(&[all], &count_key()), []);
}

const MEMORY: &str = "planted-memory =
    { $needed_unit ->
        [gigabytes] { $needed_whole }.{ $needed_tenth } GB
       *[megabytes] { $needed_whole } MB
    } { $available_unit ->
        [gigabytes] { $available_whole }.{ $available_tenth } GB
       *[megabytes] { $available_whole } MB
    }
";

fn memory_key() -> Vec<KeyInfo> {
    vec![KeyInfo::of::<Memory>("planted-memory")]
}

#[test]
fn a_form_a_word_can_never_select_is_a_problem() {
    assert_eq!(check(&[MEMORY], &memory_key()), []);
    let misspelt = MEMORY.replacen("[gigabytes]", "[gigabite]", 1);
    assert_eq!(
        check(&[&misspelt], &memory_key()),
        [Problem::UnknownVariant {
            id: "planted-memory".to_owned(),
            name: "needed_unit".to_owned(),
            form: "gigabite".to_owned()
        }]
    );
    let as_number = MEMORY.replacen("[gigabytes]", "[1]", 1);
    assert_eq!(check(&[&as_number], &memory_key()).len(), 1);
}
