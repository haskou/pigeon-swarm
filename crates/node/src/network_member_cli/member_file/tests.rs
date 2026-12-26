// SPDX-License-Identifier: AGPL-3.0-only
//! What is read of a file, and the texts of its refusals.

use pigeon_platform::error_chain::chain_text;

use super::*;

/// The largest file is taken whole; of a longer one only the byte that refuses it is read.
#[test]
fn at_most_one_byte_over_the_largest_file_is_read() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("member");
    for (length, taken) in [
        (0, 0),
        (MAX_MEMBER_FILE_BYTES, MAX_MEMBER_FILE_BYTES),
        (MAX_MEMBER_FILE_BYTES + 1, MAX_MEMBER_FILE_BYTES + 1),
        (MAX_MEMBER_FILE_BYTES + 9, MAX_MEMBER_FILE_BYTES + 1),
    ] {
        std::fs::write(&path, vec![7; length]).unwrap();
        assert_eq!(read(&path).unwrap(), vec![7; taken], "{length}");
    }
}

#[test]
fn a_file_that_is_not_there_is_a_read_error() {
    let folder = tempfile::tempdir().unwrap();
    let refused = read(&folder.path().join("member"));
    assert!(matches!(refused, Err(MemberFileError::Read(_))));
}

#[test]
fn a_refused_layout_is_told_once() {
    let refused = MemberFileError::from(member_file::MemberFileError::Truncated);
    assert_eq!(chain_text(&refused), "the file ends inside a record");
}
