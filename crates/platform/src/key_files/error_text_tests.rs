// SPDX-License-Identifier: AGPL-3.0-only
//! The typed errors of the node key files name the path and the fix and carry
//! no byte of a key (ADR 0031 section 5.3 rule 4): every variant is formatted
//! with `Display` and `Debug` and checked for the path, a verb that tells the
//! operator what to do, and the planted key in raw, hex and base64 form.
#![cfg(target_os = "linux")]

use std::io;
use std::path::PathBuf;

use super::{CreateNodeKeyError, OperatorKeyFileError, SealedFileError};
use crate::data_dir::DataDirError;
use crate::key_files::test_places::leaks_the_planted_key;

/// Words that tell the operator what to do about a refusal.
const FIX_VERBS: [&str; 13] = [
    "create", "run", "remove", "check", "point", "set", "restore", "choose", "keep", "use", "name",
    "make", "stop",
];

fn path() -> PathBuf {
    PathBuf::from("/srv/pigeon/operator.key")
}

fn source() -> io::Error {
    io::Error::other("the system said no")
}

/// Every variant of [`OperatorKeyFileError`], once.
fn operator_key_errors() -> Vec<OperatorKeyFileError> {
    use OperatorKeyFileError as E;
    vec![
        E::NoName { path: path() },
        E::ParentUnresolved {
            path: path(),
            source: source(),
        },
        E::Missing { path: path() },
        E::Symlink { path: path() },
        E::Open {
            path: path(),
            source: source(),
        },
        E::NotRegular { path: path() },
        E::NotOwned {
            path: path(),
            owner: 0,
            user: 1000,
        },
        E::OpenToOthers {
            path: path(),
            mode: 0o644,
        },
        E::HardLinked {
            path: path(),
            links: 2,
        },
        E::WrongLength {
            path: path(),
            len: 31,
        },
        E::UnsafeAncestor {
            path: path(),
            ancestor: PathBuf::from("/srv"),
            owner: 5,
            mode: 0o777,
            user: 1000,
        },
        E::AncestorUnreadable {
            path: path(),
            source: source(),
        },
        E::InsideDataDir {
            path: path(),
            data_dir: PathBuf::from("/srv/pigeon"),
        },
        E::DataDirUnresolved {
            path: path(),
            data_dir: PathBuf::from("/srv/pigeon"),
            source: source(),
        },
        E::Read {
            path: path(),
            source: source(),
        },
        E::Exists { path: path() },
        E::Create {
            path: path(),
            source: source(),
        },
        E::Unsupported { path: path() },
    ]
}

/// The position of a variant: an exhaustive match, so a new variant does not
/// compile until it is placed here and in [`operator_key_errors`].
fn operator_key_index(error: &OperatorKeyFileError) -> usize {
    use OperatorKeyFileError as E;
    match error {
        E::NoName { .. } => 0,
        E::ParentUnresolved { .. } => 1,
        E::Missing { .. } => 2,
        E::Symlink { .. } => 3,
        E::Open { .. } => 4,
        E::NotRegular { .. } => 5,
        E::NotOwned { .. } => 6,
        E::OpenToOthers { .. } => 7,
        E::HardLinked { .. } => 8,
        E::WrongLength { .. } => 9,
        E::UnsafeAncestor { .. } => 10,
        E::AncestorUnreadable { .. } => 11,
        E::InsideDataDir { .. } => 12,
        E::DataDirUnresolved { .. } => 13,
        E::Read { .. } => 14,
        E::Exists { .. } => 15,
        E::Create { .. } => 16,
        E::Unsupported { .. } => 17,
    }
}

fn sealed_file_errors() -> Vec<SealedFileError> {
    use SealedFileError as E;
    vec![
        E::Symlink { path: path() },
        E::Open {
            path: path(),
            source: source(),
        },
        E::NotRegular { path: path() },
        E::NotOwned {
            path: path(),
            owner: 0,
            user: 1000,
        },
        E::OpenToOthers {
            path: path(),
            mode: 0o644,
        },
        E::HardLinked {
            path: path(),
            links: 2,
        },
        E::Read {
            path: path(),
            source: source(),
        },
        E::Unsupported { path: path() },
    ]
}

fn sealed_file_index(error: &SealedFileError) -> usize {
    use SealedFileError as E;
    match error {
        E::Symlink { .. } => 0,
        E::Open { .. } => 1,
        E::NotRegular { .. } => 2,
        E::NotOwned { .. } => 3,
        E::OpenToOthers { .. } => 4,
        E::HardLinked { .. } => 5,
        E::Read { .. } => 6,
        E::Unsupported { .. } => 7,
    }
}

fn create_errors() -> Vec<CreateNodeKeyError> {
    vec![
        CreateNodeKeyError::Create {
            path: path(),
            source: source(),
        },
        CreateNodeKeyError::Read(SealedFileError::Symlink { path: path() }),
        CreateNodeKeyError::Vanished { path: path() },
    ]
}

fn create_index(error: &CreateNodeKeyError) -> usize {
    match error {
        CreateNodeKeyError::Create { .. } => 0,
        CreateNodeKeyError::Read(_) => 1,
        CreateNodeKeyError::Vanished { .. } => 2,
    }
}

fn data_dir_errors() -> Vec<DataDirError> {
    vec![
        DataDirError::Locked { path: path() },
        DataDirError::Lock {
            path: path(),
            source: source(),
        },
        DataDirError::Sweep {
            path: path(),
            entry: "identity.public.v1.tmp-5".to_owned(),
            source: source(),
        },
    ]
}

fn data_dir_index(error: &DataDirError) -> Option<usize> {
    match error {
        DataDirError::Locked { .. } => Some(0),
        DataDirError::Lock { .. } => Some(1),
        DataDirError::Sweep { .. } => Some(2),
        DataDirError::NoName { .. }
        | DataDirError::ParentMissing { .. }
        | DataDirError::UnsafeAncestor { .. }
        | DataDirError::Missing { .. }
        | DataDirError::Create { .. }
        | DataDirError::Open { .. }
        | DataDirError::Read { .. }
        | DataDirError::Symlink { .. }
        | DataDirError::NotADirectory { .. }
        | DataDirError::NotOwned { .. }
        | DataDirError::OpenToOthers { .. }
        | DataDirError::ExtendedAcl { .. }
        | DataDirError::ForeignEntry { .. }
        | DataDirError::HardLinked { .. }
        | DataDirError::Unsupported { .. } => None,
    }
}

/// Every position `0..count` appears exactly once.
fn covers_every_position(mut indexes: Vec<usize>, count: usize) -> bool {
    indexes.sort_unstable();
    indexes == (0..count).collect::<Vec<_>>()
}

/// Checks one error: the message names the path and a fix, and no form of it
/// holds the planted key.
fn assert_names_path_and_fix_and_no_key(error: &impl std::error::Error) {
    let shown = error.to_string();
    assert!(shown.contains("/srv/pigeon/operator.key"), "{shown}");
    let words: Vec<String> = shown
        .split(|character: char| !character.is_ascii_alphabetic())
        .map(str::to_ascii_lowercase)
        .collect();
    assert!(
        FIX_VERBS
            .iter()
            .any(|verb| words.iter().any(|word| word == verb)),
        "no fix in: {shown}"
    );
    for text in [shown, format!("{error:?}"), format!("{error:#?}")] {
        assert!(!leaks_the_planted_key(&text), "{text}");
    }
}

#[test]
fn every_operator_key_error_names_the_path_and_the_fix_and_carries_no_key() {
    let errors = operator_key_errors();
    assert!(covers_every_position(
        errors.iter().map(operator_key_index).collect(),
        18
    ));
    errors.iter().for_each(assert_names_path_and_fix_and_no_key);
}

#[test]
fn every_sealed_file_error_names_the_path_and_the_fix_and_carries_no_key() {
    let errors = sealed_file_errors();
    assert!(covers_every_position(
        errors.iter().map(sealed_file_index).collect(),
        8
    ));
    errors.iter().for_each(assert_names_path_and_fix_and_no_key);
}

#[test]
fn every_create_error_names_the_path_and_the_fix_and_carries_no_key() {
    let errors = create_errors();
    assert!(covers_every_position(
        errors.iter().map(create_index).collect(),
        3
    ));
    errors.iter().for_each(assert_names_path_and_fix_and_no_key);
}

#[test]
fn the_lock_errors_of_the_data_directory_name_the_path_and_the_fix_and_carry_no_key() {
    let errors = data_dir_errors();
    assert!(covers_every_position(
        errors.iter().filter_map(data_dir_index).collect(),
        3
    ));
    errors.iter().for_each(assert_names_path_and_fix_and_no_key);
}

#[test]
fn an_error_with_a_cause_keeps_it_as_its_source_and_does_not_print_it() {
    use std::error::Error as _;
    let error = OperatorKeyFileError::Open {
        path: path(),
        source: source(),
    };

    assert!(error.source().is_some());
    assert!(!error.to_string().contains("the system said no"));
}
