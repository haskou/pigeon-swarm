// SPDX-License-Identifier: AGPL-3.0-only
//! The portable half of the chip calls: the number of every step, the lengths, and the answer of
//! a Mac without the chip.

use super::*;

#[test]
fn every_answer_number_is_one_step_and_any_other_number_is_unknown() {
    let written = Written { ecdh: 33, kem: 31 };
    let steps = [
        (0, Ok(written)),
        (1, Err(ChipError::Absent)),
        (2, Err(ChipError::InputLength)),
        (3, Err(ChipError::AccessControl)),
        (4, Err(ChipError::MakeEcdhKey)),
        (5, Err(ChipError::MakeKemKey)),
        (6, Err(ChipError::EcdhKeyFileSize(33))),
        (7, Err(ChipError::KemKeyFileSize(31))),
        (8, Err(ChipError::PublicKeySize)),
        (9, Err(ChipError::LoadEcdhKey)),
        (10, Err(ChipError::LoadKemKey)),
        (11, Err(ChipError::PeerPoint)),
        (12, Err(ChipError::KeyAgreement)),
        (13, Err(ChipError::Decapsulation)),
        (14, Err(ChipError::EcdhHalfLength(33))),
        (15, Err(ChipError::KemHalfLength(31))),
        (16, Err(ChipError::Unknown(16))),
        (-1, Err(ChipError::Unknown(-1))),
        (i32::MAX, Err(ChipError::Unknown(i32::MAX))),
        (i32::MIN, Err(ChipError::Unknown(i32::MIN))),
    ];
    for (number, answer) in steps {
        assert_eq!(read_answer(number, written), answer, "{number}");
    }
}

#[test]
fn a_key_file_is_the_written_bytes_and_a_count_outside_the_buffer_is_none() {
    let buffer = [1, 2, 3, 0];
    assert_eq!(key_file(&buffer, 3), Some(vec![1, 2, 3]));
    assert_eq!(key_file(&buffer, 4), Some(vec![1, 2, 3, 0]));
    for written in [0, 5, usize::MAX] {
        assert_eq!(key_file(&buffer, written), None, "{written}");
    }
}

#[test]
fn a_question_takes_key_files_from_one_byte_to_the_limit() {
    let takes = |ecdh: usize, kem: usize| {
        has_valid_lengths(&Question {
            ecdh_key_file: &vec![0; ecdh],
            kem_key_file: &vec![0; kem],
            peer: &[0; PEER_POINT_LEN],
            ciphertext: &[0; CIPHERTEXT_LEN],
        })
    };
    for (ecdh, kem) in [(1, 1), (1024, 5120)] {
        assert!(takes(ecdh, kem), "{ecdh} {kem}");
    }
    for (ecdh, kem) in [(0, 1), (1, 0), (1025, 1), (1, 5121)] {
        assert!(!takes(ecdh, kem), "{ecdh} {kem}");
    }
}

#[test]
fn a_mac_without_the_chip_answers_absent_and_writes_nothing() {
    let (mut ecdh, mut kem) = ([0; HALF_LEN], [0; HALF_LEN]);
    let mut out = Halves {
        ecdh: &mut ecdh,
        kem: &mut kem,
    };
    let question = Question {
        ecdh_key_file: &[1],
        kem_key_file: &[1],
        peer: &[4; PEER_POINT_LEN],
        ciphertext: &[0; CIPHERTEXT_LEN],
    };
    assert_eq!(without_chip::probe(&mut out), Err(ChipError::Absent));
    assert_eq!(without_chip::create(), Err(ChipError::Absent));
    assert_eq!(
        without_chip::derive(&question, &mut out),
        Err(ChipError::Absent)
    );
    assert_eq!((ecdh, kem), ([0; HALF_LEN], [0; HALF_LEN]));
}
