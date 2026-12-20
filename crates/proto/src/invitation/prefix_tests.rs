// SPDX-License-Identifier: AGPL-3.0-only
//! The one rule that finds an invitation where it does not belong: the prefix
//! of the text form, anywhere in a value and in any letter case. The node and
//! the command line call it, so its cases live here and nowhere else.

use super::{
    Invitation, holds_invitation_prefix,
    write_tests::{ip4_entry, token},
};

#[test]
fn the_prefix_is_found_at_the_start_in_the_middle_and_at_the_end_of_a_value() {
    for value in [
        "PIGEON://INVITE/0123",
        " PIGEON://INVITE/0123",
        "\"PIGEON://INVITE/0123\"",
        "./PIGEON://INVITE/0123",
        "--network=PIGEON://INVITE/0123",
        "0123456789PIGEON://INVITE/0123456789",
        "PIGEON://INVITE/",
        "x\nPIGEON://INVITE/",
    ] {
        assert!(holds_invitation_prefix(value.as_bytes()), "{value:?}");
    }
}

#[test]
fn the_prefix_is_found_in_every_letter_case() {
    for value in [
        "pigeon://invite/0123",
        "Pigeon://Invite/0123",
        "pIgEoN://iNvItE/0123",
        " pigeon://INVITE/0123",
    ] {
        assert!(holds_invitation_prefix(value.as_bytes()), "{value:?}");
    }
}

#[test]
fn the_prefix_is_found_in_bytes_that_are_not_text() {
    assert!(holds_invitation_prefix(b"\xff\xfePIGEON://INVITE/\x00"));
}

#[test]
fn a_value_without_the_whole_prefix_holds_none() {
    for value in [
        &b""[..],
        b"PIGEON://INVITE",
        b"IGEON://INVITE/",
        b"PIGEON:/INVITE/",
        b"PIGEON://INVIT/",
        b"pigeon:/invite/",
        b"PIGEON-INVITE/x",
        b"PIGEON://\xffINVITE/",
        b"-",
    ] {
        assert!(!holds_invitation_prefix(value), "{value:?}");
    }
}

#[test]
fn the_text_the_writer_makes_holds_the_prefix_and_so_does_its_lower_case_form() {
    let invitation = Invitation::new(1, Some((token(), 0)), vec![ip4_entry(4, 4001)]).unwrap();
    let text = invitation.to_text();

    assert!(holds_invitation_prefix(text.as_bytes()));
    assert!(holds_invitation_prefix(
        text.to_ascii_lowercase().as_bytes()
    ));
}
