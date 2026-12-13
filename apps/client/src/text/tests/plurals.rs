// SPDX-License-Identifier: AGPL-3.0-only
//! A message takes a count and picks its plural form; the order of the words
//! belongs to the message.

use super::planted::{ENGLISH, FILES, text_of};
use crate::text::arguments::Counted;

/// A language file with no `[one]` form.
const WITHOUT_ONE: &str = "
planted-files =
    { $count ->
        [0] No files
       *[other] { $count } files
    }
";

#[test]
fn a_count_of_zero_one_and_two_picks_its_form() {
    let said: Vec<String> = [0, 1, 2]
        .map(|count| text_of(ENGLISH, FILES, &Counted { count }))
        .into();
    assert_eq!(said, ["No files", "One file", "2 files"]);
}

#[test]
fn a_larger_count_is_written_in_digits_with_no_grouping() {
    assert_eq!(
        text_of(ENGLISH, FILES, &Counted { count: 1234 }),
        "1234 files"
    );
}

#[test]
fn a_file_with_no_one_form_gives_another_text_for_a_count_of_one() {
    // The control of the test above: the form is picked by the message, not
    // by the code.
    assert_eq!(
        text_of(WITHOUT_ONE, FILES, &Counted { count: 1 }),
        "1 files"
    );
    assert_ne!(
        text_of(WITHOUT_ONE, FILES, &Counted { count: 1 }),
        text_of(ENGLISH, FILES, &Counted { count: 1 })
    );
}
