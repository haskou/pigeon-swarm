// SPDX-License-Identifier: AGPL-3.0-only
//! The name a row of the contact list shows.

use super::shown_name;
use crate::port::chat::ContactName;

const HEX: &str = "ab";

fn username() -> ContactName {
    ContactName::chosen("ada".to_owned())
}

#[test]
fn the_name_a_contact_signed_comes_first() {
    assert_eq!(
        shown_name(Some("Ada Lovelace"), Some(&username()), HEX),
        ContactName::chosen("Ada Lovelace".to_owned())
    );
}

#[test]
fn a_contact_found_by_name_that_signed_none_shows_its_username() {
    // It has no signed name on this device: the username of the search
    // stands in.
    assert_eq!(shown_name(None, Some(&username()), HEX), username());
    assert_eq!(shown_name(Some(""), Some(&username()), HEX), username());
}

#[test]
fn with_no_name_at_all_the_hex_stands_in() {
    assert_eq!(
        shown_name(None, None, HEX),
        ContactName::unnamed(HEX.to_owned())
    );
    assert_eq!(
        shown_name(Some(""), None, HEX),
        ContactName::unnamed(HEX.to_owned())
    );
}

/// Signed names with no character a reader sees: direction controls alone,
/// a zero width joiner, an ideographic space, a mix of them.
const BLANK: [&str; 6] = [
    "\u{2067}",
    "\u{202e}\u{2069}",
    "\u{200d}",
    "\u{3000}",
    "\u{feff}\u{2060}\u{200b}",
    " \u{2066} ",
];

#[test]
fn a_signed_name_with_nothing_to_see_shows_the_username() {
    for blank in BLANK {
        assert_eq!(
            shown_name(Some(blank), Some(&username()), HEX),
            username(),
            "{blank:?}"
        );
    }
}

#[test]
fn a_signed_name_with_nothing_to_see_and_no_username_shows_the_hex() {
    for blank in BLANK {
        assert_eq!(
            shown_name(Some(blank), None, HEX),
            ContactName::unnamed(HEX.to_owned()),
            "{blank:?}"
        );
    }
}

#[test]
fn a_signed_name_with_a_direction_control_and_a_letter_stays_the_signed_name() {
    assert_eq!(
        shown_name(Some("a\u{2067}"), Some(&username()), HEX),
        ContactName::chosen("a\u{2067}".to_owned())
    );
}
