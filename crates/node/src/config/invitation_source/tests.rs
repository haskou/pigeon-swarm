// SPDX-License-Identifier: AGPL-3.0-only
//! The `--invitation-file` setting as the command line and the environment
//! give it.

use std::path::PathBuf;

use clap::Parser as _;

use super::InvitationSource;
use crate::config::Config;

fn source_of(arguments: &[&str]) -> Result<Option<InvitationSource>, clap::Error> {
    let mut all = vec!["pigeon-node"];
    all.extend_from_slice(arguments);
    Config::try_parse_from(all).map(|config| config.invitation_file)
}

#[test]
fn the_setting_is_absent_unless_given() {
    assert_eq!(source_of(&[]).unwrap(), None);
}

#[test]
fn a_path_names_a_file() {
    assert_eq!(
        source_of(&["--invitation-file", "/run/secrets/invitation"]).unwrap(),
        Some(InvitationSource::File(PathBuf::from(
            "/run/secrets/invitation"
        )))
    );
}

#[test]
fn a_dash_names_the_standard_input() {
    assert_eq!(
        source_of(&["--invitation-file", "-"]).unwrap(),
        Some(InvitationSource::Standard)
    );
}

#[test]
fn an_empty_path_is_refused() {
    assert!(source_of(&["--invitation-file", ""]).is_err());
}

#[test]
fn a_value_that_is_an_invitation_by_mistake_is_not_refused_by_the_parser_that_would_echo_it() {
    let text = "PIGEON://INVITE/CANARY0000000000";

    let source = source_of(&["--invitation-file", text]).unwrap();

    assert_eq!(
        source,
        Some(InvitationSource::File(PathBuf::from(text))),
        "the intake refuses it, without showing it"
    );
}
