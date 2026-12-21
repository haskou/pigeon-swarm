// SPDX-License-Identifier: AGPL-3.0-only
//! Which arguments and variables are refused, and that the refusal repeats none.

use std::ffi::OsString;

use super::{InvitationInInput, refuse_invitation_in_input};

const CANARY: &str = "CANARYCANARYCANARY";

fn arguments(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

fn variables(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    pairs
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)))
        .collect()
}

#[test]
fn ordinary_arguments_and_variables_are_accepted() {
    let outcome = refuse_invitation_in_input(
        arguments(&[
            "pigeon-node",
            "--listen",
            "/ip4/0.0.0.0/tcp/4001",
            "--invitation-file",
            "-",
        ]),
        variables(&[
            ("PIGEON_INVITATION_FILE", "/run/invitation"),
            ("PATH", "/usr/bin"),
        ]),
    );

    assert_eq!(outcome, Ok(()));
}

#[test]
fn an_invitation_in_an_argument_is_refused_in_every_form_and_case() {
    for argument in [
        format!("PIGEON://INVITE/{CANARY}"),
        format!("pigeon://invite/{CANARY}"),
        format!("--peer=PiGeOn://InViTe/{CANARY}"),
        format!("--listen=/tmp/x/PIGEON://INVITE/{CANARY}"),
    ] {
        let outcome = refuse_invitation_in_input(arguments(&["pigeon-node", &argument]), []);

        assert_eq!(outcome, Err(InvitationInInput), "{argument}");
    }
}

#[test]
fn an_invitation_in_a_pigeon_variable_is_refused() {
    let outcome = refuse_invitation_in_input(
        arguments(&["pigeon-node"]),
        variables(&[("PIGEON_PEER", &format!("PIGEON://INVITE/{CANARY}"))]),
    );

    assert_eq!(outcome, Err(InvitationInInput));
}

#[test]
fn a_variable_of_another_name_is_not_looked_at() {
    let outcome = refuse_invitation_in_input(
        arguments(&["pigeon-node"]),
        variables(&[("OTHER_VALUE", &format!("PIGEON://INVITE/{CANARY}"))]),
    );

    assert_eq!(outcome, Ok(()));
}

#[test]
fn a_value_that_only_starts_like_the_prefix_is_accepted() {
    let outcome = refuse_invitation_in_input(
        arguments(&["pigeon-node", "PIGEON://INVITE", "PIGEON:/INVITE/"]),
        [],
    );

    assert_eq!(outcome, Ok(()));
}

#[test]
fn the_refusal_text_repeats_no_value_and_names_no_place() {
    let text = InvitationInInput.to_string();

    assert!(!text.contains(CANARY));
    assert!(!text.to_ascii_uppercase().contains("PIGEON://"));
}

#[test]
fn the_value_of_the_invitation_file_flag_and_variable_is_left_to_the_intake() {
    let invitation = format!("PIGEON://INVITE/{CANARY}");

    for command_line in [
        arguments(&["pigeon-node", "--invitation-file", &invitation]),
        arguments(&["pigeon-node", &format!("--invitation-file={invitation}")]),
    ] {
        assert_eq!(refuse_invitation_in_input(command_line, []), Ok(()));
    }
    assert_eq!(
        refuse_invitation_in_input(
            arguments(&["pigeon-node"]),
            variables(&[("PIGEON_INVITATION_FILE", &invitation)]),
        ),
        Ok(())
    );
}

#[test]
fn only_the_one_argument_after_the_invitation_file_flag_is_left_alone() {
    let invitation = format!("PIGEON://INVITE/{CANARY}");

    let outcome = refuse_invitation_in_input(
        arguments(&["pigeon-node", "--invitation-file", "-", &invitation]),
        [],
    );

    assert_eq!(outcome, Err(InvitationInInput));
}
