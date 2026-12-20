// SPDX-License-Identifier: AGPL-3.0-only
use std::path::Path;

use pigeon_test_support::files;

use super::*;

#[test]
fn a_dash_is_standard_input_and_any_other_value_is_a_file() {
    assert_eq!(source_of(Path::new("-")), Source::Stdin);
    assert_eq!(
        source_of(Path::new("invitation.txt")),
        Source::File(Path::new("invitation.txt"))
    );
    assert_eq!(source_of(Path::new("--")), Source::File(Path::new("--")));
}

#[test]
fn the_prefix_in_any_case_and_anywhere_in_any_element_is_refused_without_repeating_it() {
    for value in [
        "PIGEON://INVITE/0123",
        "pigeon://invite/0123",
        "Pigeon://Invite/0123",
        "./pigeon://invite/0123",
        " PIGEON://INVITE/",
    ] {
        // As the path, as a second positional and as the value of a flag.
        for line in [
            vec!["accept-invitation", "--profile", "p", value],
            vec!["accept-invitation", "-", value],
            vec!["accept-invitation", "--network", value],
        ] {
            let error = refuse_text_in(&line).unwrap_err();
            assert!(
                matches!(error, InputError::InvitationOnCommandLine),
                "{line:?}"
            );
            assert!(!error.to_string().contains("0123"));
        }
    }
}

#[test]
fn a_command_line_without_the_whole_prefix_is_allowed() {
    for value in ["PIGEON://INVITE", "pigeon:/invite/", "PIGEON-INVITE/x", "-"] {
        refuse_text_in(["accept-invitation", value]).unwrap();
    }
}

#[test]
fn standard_input_of_exactly_the_cap_is_read_and_one_byte_more_is_refused() {
    let at_cap = vec![b'0'; MAX_INVITATION_TEXT_BYTES];
    let text = read(&Source::Stdin, &at_cap[..]).unwrap();
    assert_eq!(text.len(), MAX_INVITATION_TEXT_BYTES);

    let over = vec![b'0'; MAX_INVITATION_TEXT_BYTES + 1];
    assert!(matches!(
        read(&Source::Stdin, &over[..]),
        Err(InputError::InvitationTooLarge)
    ));
}

#[test]
fn a_reader_that_never_ends_is_read_up_to_one_byte_over_the_cap_only() {
    let endless = std::io::repeat(b'0');
    assert!(matches!(
        read(&Source::Stdin, endless),
        Err(InputError::InvitationTooLarge)
    ));
}

#[test]
fn a_file_is_read_and_a_missing_file_says_nothing_of_its_path() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("invitation.txt");
    files::write(&path, b"text\n").unwrap();
    assert_eq!(
        read(&Source::File(&path), std::io::empty())
            .unwrap()
            .as_slice(),
        b"text\n"
    );

    let missing = directory.path().join("missing-marker.txt");
    let error = read(&Source::File(&missing), std::io::empty()).unwrap_err();
    assert!(matches!(error, InputError::InvitationUnreadable));
    assert!(!error.to_string().contains("missing-marker"));
}
