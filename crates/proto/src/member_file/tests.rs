// SPDX-License-Identifier: AGPL-3.0-only
//! The one layout of the file, and each way it can be wrong.

use super::*;

fn file_of(identity_doc: &[u8], device_list: &[u8]) -> Result<Vec<u8>, MemberFileError> {
    MemberRecords {
        identity_doc,
        device_list,
    }
    .to_file()
}

#[test]
fn the_bytes_of_a_file_are_fixed() {
    let file = file_of(b"doc", &[0xab; 258]).unwrap();
    let expected = [
        &[0, 0, 0, 3, b'd', b'o', b'c', 0, 0, 1, 2][..],
        &[0xab; 258],
    ]
    .concat();
    assert_eq!(file, expected);
}

#[test]
fn a_file_of_two_records_of_any_size_up_to_the_largest_is_read_back() {
    for (doc, list) in [
        (vec![1], vec![2; 300]),
        (vec![3; MAX_RECORD_BYTES], vec![4; MAX_RECORD_BYTES]),
    ] {
        let mut file = file_of(&doc, &list).unwrap();
        assert!(file.len() <= MAX_MEMBER_FILE_BYTES);
        let read = MemberRecords::from_file(&file).unwrap();
        assert!(read.identity_doc == doc && read.device_list == list);

        file.push(0);
        let refused = MemberRecords::from_file(&file);
        assert_eq!(refused, Err(MemberFileError::TrailingBytes));
    }
    assert_eq!(MAX_MEMBER_FILE_BYTES, 131_048);
}

#[test]
fn no_file_is_made_of_a_record_that_is_empty_or_too_long() {
    let too_long = vec![1; MAX_RECORD_BYTES + 1];
    for wrong in [&[][..], &too_long] {
        for (doc, list) in [(wrong, &[1][..]), (&[1][..], wrong)] {
            let refused = file_of(doc, list);
            assert_eq!(refused, Err(MemberFileError::RecordSize), "{}", wrong.len());
        }
    }
}

#[test]
fn a_file_that_ends_early_or_has_a_wrong_length_is_refused() {
    let whole = file_of(&[1, 2], &[3]).unwrap();
    for end in 0..whole.len() {
        let refused = MemberRecords::from_file(&whole[..end]);
        assert_eq!(refused, Err(MemberFileError::Truncated), "{end}");
    }
    let too_long = u32::try_from(MAX_RECORD_BYTES + 1).unwrap().to_be_bytes();
    for wrong in [[0; 4], too_long, [0xff; 4]] {
        for bytes in [wrong.to_vec(), [&[0, 0, 0, 1, 1][..], &wrong].concat()] {
            let refused = MemberRecords::from_file(&bytes);
            assert_eq!(refused, Err(MemberFileError::RecordSize), "{wrong:?}");
        }
    }
}

#[test]
fn each_refusal_has_its_text() {
    assert_eq!(
        [
            MemberFileError::RecordSize,
            MemberFileError::Truncated,
            MemberFileError::TrailingBytes,
        ]
        .map(|refusal| refusal.to_string()),
        [
            "a record in the file is not 1 to 65520 bytes long",
            "the file ends inside a record",
            "the file has more than the two records of an account",
        ]
    );
}
