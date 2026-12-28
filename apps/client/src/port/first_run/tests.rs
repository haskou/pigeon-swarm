// SPDX-License-Identifier: AGPL-3.0-only
//! The value types of the first-run port.

use super::{DisplayName, NodeEntry, UsernameText};
use crate::port::doubles::{account_number, group, node_address};

#[test]
fn a_typed_value_gives_back_the_text_as_typed() {
    assert_eq!(NodeEntry::typed(" /ip4/x ".to_owned()).text(), " /ip4/x ");
    assert_eq!(
        DisplayName::typed("Sam Rivera".to_owned()).text(),
        "Sam Rivera"
    );
    assert_eq!(UsernameText::typed("sam".to_owned()).text(), "sam");
}

#[test]
fn an_accepted_address_fills_the_field_again_as_it_is() {
    let address = node_address("/dns4/node.example.org/tcp/4001/p2p/12D3KooW");
    assert_eq!(NodeEntry::from(&address).text(), address.text());
}

#[test]
fn a_group_asked_gives_its_place() {
    assert_eq!(group(7).number(), 7);
}

#[test]
fn an_account_number_gives_the_text_of_the_backend() {
    assert_eq!(
        account_number("0000 0000 0000 0000").text(),
        "0000 0000 0000 0000"
    );
}
