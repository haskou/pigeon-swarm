// SPDX-License-Identifier: AGPL-3.0-only
//! The start arguments are a closed list: nothing, or one entry once.

use std::ffi::OsString;
use std::path::PathBuf;

use super::{ArgsError, StartArgs, parse};

fn list(arguments: &[&str]) -> Vec<OsString> {
    arguments.iter().map(OsString::from).collect()
}

#[test]
fn the_profile_folder_is_taken_as_typed() {
    let parsed = parse(list(&["--profile-dir", "/tmp/some profile"]));
    assert_eq!(
        parsed,
        Ok(StartArgs {
            profile_dir: Some(PathBuf::from("/tmp/some profile")),
        })
    );
}

#[test]
fn a_relative_folder_is_refused() {
    for path in ["profiles/alice", "alice", "./alice"] {
        assert_eq!(
            parse(list(&["--profile-dir", path])),
            Err(ArgsError::RelativePath),
            "{path}"
        );
    }
}

#[test]
fn a_folder_with_a_parent_step_is_refused() {
    for path in ["/a/../b", "..", "/tmp/..", "a/../b", "/a/b/.."] {
        assert_eq!(
            parse(list(&["--profile-dir", path])),
            Err(ArgsError::ParentStep),
            "{path}"
        );
    }
}

#[test]
fn an_absolute_folder_with_dots_in_a_name_is_taken() {
    let parsed = parse(list(&["--profile-dir", "/tmp/..profile/a.b"]));
    assert_eq!(
        parsed.map(|args| args.profile_dir),
        Ok(Some(PathBuf::from("/tmp/..profile/a.b")))
    );
}

#[test]
fn the_path_rule_comes_after_the_rules_of_the_list() {
    assert_eq!(
        parse(list(&["--profile-dir", "a", "--profile-dir", "b"])),
        Err(ArgsError::Repeated)
    );
    assert_eq!(
        parse(list(&["--profile-dir", "../a", "extra"])),
        Err(ArgsError::Unknown { position: 3 })
    );
}

#[test]
fn no_argument_at_all_names_no_folder() {
    assert_eq!(parse(list(&[])), Ok(StartArgs { profile_dir: None }));
}

#[test]
fn the_argument_without_a_path_is_a_missing_value() {
    assert_eq!(
        parse(list(&["--profile-dir"])),
        Err(ArgsError::MissingValue)
    );
}

#[test]
fn an_empty_path_is_refused() {
    assert_eq!(
        parse(list(&["--profile-dir", ""])),
        Err(ArgsError::EmptyPath)
    );
}

#[test]
fn the_argument_twice_is_refused() {
    assert_eq!(
        parse(list(&["--profile-dir", "a", "--profile-dir", "b"])),
        Err(ArgsError::Repeated)
    );
}

#[test]
fn the_argument_twice_is_refused_even_without_a_second_path() {
    assert_eq!(
        parse(list(&["--profile-dir", "a", "--profile-dir"])),
        Err(ArgsError::Repeated)
    );
}

#[test]
fn the_argument_in_the_place_of_its_own_path_is_refused() {
    assert_eq!(
        parse(list(&["--profile-dir", "--profile-dir"])),
        Err(ArgsError::Repeated)
    );
}

#[test]
fn an_unknown_first_argument_is_named_by_its_position() {
    assert_eq!(
        parse(list(&["--verbose", "--profile-dir", "a"])),
        Err(ArgsError::Unknown { position: 1 })
    );
}

#[test]
fn an_unknown_argument_after_the_folder_is_named_by_its_position() {
    assert_eq!(
        parse(list(&["--profile-dir", "a", "extra"])),
        Err(ArgsError::Unknown { position: 3 })
    );
}

#[test]
fn a_user_default_pair_of_the_system_is_an_unknown_argument() {
    // AppKit would read `-AnyKey value` as a user default of the app.
    assert_eq!(
        parse(list(&["--profile-dir", "a", "-AnyKey", "value"])),
        Err(ArgsError::Unknown { position: 3 })
    );
    assert_eq!(
        parse(list(&["-AnyKey", "value", "--profile-dir", "a"])),
        Err(ArgsError::Unknown { position: 1 })
    );
    // Alone too: a list without the folder is taken only when it is empty.
    assert_eq!(
        parse(list(&["-AnyKey", "value"])),
        Err(ArgsError::Unknown { position: 1 })
    );
    assert_eq!(
        parse(list(&["-psn_0_12345"])),
        Err(ArgsError::Unknown { position: 1 })
    );
}

#[test]
fn an_empty_argument_is_not_an_empty_list() {
    assert_eq!(parse(list(&[""])), Err(ArgsError::Unknown { position: 1 }));
}

#[test]
fn the_form_with_an_equals_sign_is_an_unknown_argument() {
    assert_eq!(
        parse(list(&["--profile-dir=a"])),
        Err(ArgsError::Unknown { position: 1 })
    );
}

#[test]
fn the_argument_name_is_matched_exactly() {
    for near in [
        "--profile-dir ",
        "--Profile-Dir",
        "-profile-dir",
        "--profile-dirs",
    ] {
        assert_eq!(
            parse(list(&[near, "a"])),
            Err(ArgsError::Unknown { position: 1 }),
            "{near:?}"
        );
    }
}

#[test]
fn the_text_of_an_unknown_argument_is_not_in_the_error() {
    let planted = "--planted-text-7Q";
    let error = parse(list(&[planted])).expect_err("an unknown argument");
    assert!(!error.to_string().contains("planted"), "{error}");
    assert!(!format!("{error:?}").contains("planted"), "{error:?}");
}

#[test]
fn every_error_says_what_to_type() {
    let errors = [
        ArgsError::MissingValue,
        ArgsError::Repeated,
        ArgsError::EmptyPath,
        ArgsError::RelativePath,
        ArgsError::ParentStep,
        ArgsError::Unknown { position: 2 },
    ];
    for error in errors {
        assert!(error.to_string().contains("--profile-dir"), "{error}");
    }
    assert_eq!(
        ArgsError::Unknown { position: 2 }.to_string(),
        "argument 2 is not known: the only argument is --profile-dir <path>"
    );
}

#[test]
fn an_error_has_no_lower_cause() {
    let error: &dyn std::error::Error = &ArgsError::Repeated;
    assert!(error.source().is_none());
}
