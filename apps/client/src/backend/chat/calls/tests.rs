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
    // Its profile is not fetched until the library makes a target of a held
    // contact (PS-1837): the username of the search stands in.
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
