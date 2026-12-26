// SPDX-License-Identifier: AGPL-3.0-only
//! The one layout of the file, and each way it can be wrong.

use super::*;

fn framed(record: &[u8]) -> Vec<u8> {
    let length = u32::try_from(record.len()).unwrap();
    [&length.to_be_bytes(), record].concat()
}

/// The largest file is taken whole, and one byte more is refused by its content.
#[test]
fn a_file_of_two_records_of_any_size_up_to_the_largest_is_read() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("member");
    for (doc, list) in [
        (vec![1], vec![2; 300]),
        (vec![3; MAX_RECORD_BYTES], vec![4; MAX_RECORD_BYTES]),
    ] {
        let mut bytes = [framed(&doc), framed(&list)].concat();
        std::fs::write(&path, &bytes).unwrap();
        let read = read(&path).unwrap();
        assert!(read.identity_doc == doc && read.device_list == list);

        bytes.push(0);
        std::fs::write(&path, &bytes).unwrap();
        let refused = super::read(&path);
        assert!(matches!(refused, Err(MemberFileError::TrailingBytes)));
    }
    assert_eq!(MAX_MEMBER_FILE_BYTES, 131_048);
}

#[test]
fn a_file_that_ends_early_or_has_a_wrong_length_is_refused() {
    let whole = [framed(&[1, 2]), framed(&[3])].concat();
    for end in 0..whole.len() {
        let refused = parse(&whole[..end]);
        assert!(matches!(refused, Err(MemberFileError::Truncated)), "{end}");
    }
    let too_long = u32::try_from(MAX_RECORD_BYTES + 1).unwrap().to_be_bytes();
    for wrong in [[0; 4], too_long, [0xff; 4]] {
        for bytes in [wrong.to_vec(), [framed(&[1]), wrong.to_vec()].concat()] {
            let refused = parse(&bytes);
            assert!(
                matches!(refused, Err(MemberFileError::RecordSize)),
                "{wrong:?}"
            );
        }
    }
}

#[test]
fn a_file_that_is_not_there_is_a_read_error() {
    let folder = tempfile::tempdir().unwrap();
    let refused = read(&folder.path().join("member"));
    assert!(matches!(refused, Err(MemberFileError::Read(_))));
}
