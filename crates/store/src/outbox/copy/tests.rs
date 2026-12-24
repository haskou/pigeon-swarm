// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of a queued copy byte by byte, the strict read of every malformed
//! form, and the probe that the type prints and copies nothing.

use super::*;

const ID: [u8; 16] = [0x11; 16];

/// The base key of the state of [`SealedBlob::for_tests`]: the type byte, then the base point.
const STATE: [u8; BASE_KEY_BYTES] = {
    let mut key = [0; BASE_KEY_BYTES];
    key[0] = 0x05;
    key[1] = 0x09;
    key
};

fn mailbox_copy() -> QueuedCopy {
    QueuedCopy::new(
        MessageId::from_bytes(ID),
        0x0102_0304_0506_0708,
        Route::Mailbox {
            network: vec![0xAB, 0xCD],
        },
        Attempt::First {
            history_index: 0x0B0C_0D0E_0F10_1112,
        },
        SealedBlob::for_tests(&[9, 8, 7]),
    )
    .unwrap()
}

fn intro_copy() -> QueuedCopy {
    QueuedCopy::new(
        MessageId::from_bytes(ID),
        5,
        Route::Intro {
            custodian: vec![0xC0, 0xC1],
        },
        Attempt::Control,
        SealedBlob::for_tests(&[1]),
    )
    .unwrap()
}

/// Where the attempt byte of a stored mailbox or intro copy with a two-byte
/// route is: format, id, sequence, time, route byte, length, two bytes.
const ATTEMPT_AT: usize = 1 + 16 + 8 + 8 + 1 + 1 + 2;

/// Where the base key of the state of such a text copy is, and the blob length of a control copy.
const AFTER_INDEX_AT: usize = ATTEMPT_AT + 1 + 8;

/// Where the four-byte blob length of such a text copy is.
const BLOB_LENGTH_AT: usize = AFTER_INDEX_AT + 33;

#[test]
fn a_text_copy_carries_its_network_its_attempt_its_history_index_and_its_state_in_format_three() {
    let mut expected = vec![3];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&[0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8]);
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    expected.extend_from_slice(&[0x01, 2, 0xAB, 0xCD]);
    expected.push(0x01);
    expected.extend_from_slice(&[0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12]);
    expected.extend_from_slice(&STATE);
    expected.extend_from_slice(&[0, 0, 0, 3, 9, 8, 7]);
    assert_eq!(mailbox_copy().encode_at(0xA1A2_A3A4_A5A6_A7A8), expected);
}

#[test]
fn an_intro_control_copy_carries_its_custodian_and_the_control_attempt_with_no_state() {
    let mut expected = vec![3];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&7_u64.to_be_bytes());
    expected.extend_from_slice(&5_u64.to_be_bytes());
    expected.extend_from_slice(&[0x02, 2, 0xC0, 0xC1]);
    expected.push(0x00);
    expected.extend_from_slice(&[0; 8]);
    expected.extend_from_slice(&[0, 0, 0, 1, 1]);
    assert_eq!(intro_copy().encode_at(7), expected);
}

#[test]
fn a_reseal_copy_reads_back_with_its_attempt_and_history_index() {
    let copy = QueuedCopy::new(
        MessageId::from_bytes(ID),
        1,
        Route::Mailbox { network: vec![1] },
        Attempt::Reseal { history_index: 42 },
        SealedBlob::for_tests(&[1]),
    )
    .unwrap();
    let read = QueuedCopy::decode(&copy.encode_at(0)).expect("reads");
    assert_eq!(read.attempt(), Attempt::Reseal { history_index: 42 });
    assert_eq!(read.state(), Some(SealedBlob::for_tests(&[]).state));
}

#[test]
fn a_stored_copy_reads_back_to_the_same_copy() {
    for copy in [mailbox_copy(), intro_copy()] {
        let read = QueuedCopy::decode(&copy.encode_at(0)).expect("reads");
        assert!(read == copy);
    }
}

#[test]
fn the_sequence_is_stored_and_read_back_and_a_new_copy_holds_none() {
    assert_eq!(mailbox_copy().sequence(), 0);
    for sequence in [0, 1, 0x0102_0304_0506_0708, u64::MAX] {
        let read = QueuedCopy::decode(&mailbox_copy().encode_at(sequence)).expect("reads");
        assert_eq!(read.sequence(), sequence);
    }
}

#[test]
fn the_accessors_give_back_what_the_copy_was_made_with_and_what_was_read() {
    for copy in [
        mailbox_copy(),
        QueuedCopy::decode(&mailbox_copy().encode_at(3)).expect("reads"),
    ] {
        assert_eq!(copy.id(), &MessageId::from_bytes(ID));
        assert_eq!(copy.enqueued_at(), 0x0102_0304_0506_0708);
        assert!(
            copy.route()
                == &Route::Mailbox {
                    network: vec![0xAB, 0xCD]
                }
        );
        assert_eq!(copy.blob(), [9, 8, 7]);
        assert_eq!(copy.state().unwrap().as_bytes(), &STATE);
        assert_eq!(
            copy.attempt(),
            Attempt::First {
                history_index: 0x0B0C_0D0E_0F10_1112
            }
        );
    }
    let intro = intro_copy();
    assert_eq!(intro.state(), None, "a control copy keeps no state");
    assert_eq!(intro.enqueued_at(), 5);
    assert_eq!(intro.blob(), [1]);
    assert!(
        intro.route()
            == &Route::Intro {
                custodian: vec![0xC0, 0xC1]
            }
    );
}

#[test]
fn the_largest_copy_is_stored_and_read_at_the_value_limit() {
    let copy = QueuedCopy::new(
        MessageId::from_bytes(ID),
        1,
        Route::Intro {
            custodian: vec![7; MAX_NODE_PEER_ID_BYTES],
        },
        Attempt::Reseal {
            history_index: u64::MAX,
        },
        SealedBlob::for_tests(&vec![0; MAX_BLOB_BYTES]),
    )
    .unwrap();
    let value = copy.encode_at(u64::MAX);
    assert_eq!(value.len(), MAX_QUEUED_VALUE_BYTES);
    assert!(QueuedCopy::decode(&value).is_some());
    let mut over = value;
    over.push(0);
    assert!(QueuedCopy::decode(&over).is_none());
}

#[test]
fn a_copy_that_no_reader_would_accept_is_not_made() {
    let invalid = |route, blob: Vec<u8>| {
        QueuedCopy::new(
            MessageId::from_bytes(ID),
            1,
            route,
            Attempt::Control,
            SealedBlob::for_tests(&blob),
        )
        .err()
            == Some(OutboxError::CopyInvalid.into())
    };
    let mailbox = |network| Route::Mailbox { network };
    assert!(invalid(mailbox(vec![1]), Vec::new()));
    assert!(invalid(mailbox(vec![1]), vec![0; MAX_BLOB_BYTES + 1]));
    assert!(invalid(mailbox(Vec::new()), vec![1]));
    assert!(invalid(mailbox(vec![1; MAX_NETWORK_ID_BYTES + 1]), vec![1]));
    assert!(invalid(
        Route::Intro {
            custodian: Vec::new()
        },
        vec![1]
    ));
    assert!(invalid(
        Route::Intro {
            custodian: vec![1; MAX_NODE_PEER_ID_BYTES + 1]
        },
        vec![1]
    ));
}

#[test]
fn every_malformed_form_reads_as_no_copy() {
    let good = mailbox_copy().encode_at(0);
    let mut forms: Vec<(&str, Vec<u8>)> = vec![("empty", Vec::new())];
    for format in [0_u8, 1, 2, 4] {
        let mut bad_format = good.clone();
        bad_format[0] = format;
        forms.push((
            "another format byte, the older formats included",
            bad_format,
        ));
    }
    for byte in [0x03_u8, 0xFF] {
        let mut bad_attempt = good.clone();
        bad_attempt[ATTEMPT_AT] = byte;
        forms.push(("an unknown attempt byte", bad_attempt));
    }
    let mut indexed_control = intro_copy().encode_at(0);
    indexed_control[ATTEMPT_AT + 8] = 1;
    forms.push(("a control copy with a history index", indexed_control));
    let mut control_with_state = intro_copy().encode_at(0);
    control_with_state.splice(AFTER_INDEX_AT..AFTER_INDEX_AT, STATE);
    forms.push(("a control copy with a state", control_with_state));
    let mut text_without_state = good.clone();
    text_without_state.drain(AFTER_INDEX_AT..BLOB_LENGTH_AT);
    forms.push(("a text copy with no state", text_without_state));
    let long_blob = vec![0x05; 64];
    let mut long_text_without_state = QueuedCopy::new(
        MessageId::from_bytes(ID),
        1,
        Route::Mailbox {
            network: vec![0xAB, 0xCD],
        },
        Attempt::Reseal { history_index: 1 },
        SealedBlob::for_tests(&long_blob),
    )
    .unwrap()
    .encode_at(0);
    long_text_without_state.drain(AFTER_INDEX_AT..BLOB_LENGTH_AT);
    forms.push((
        "a text copy with no state and a blob longer than one",
        long_text_without_state,
    ));
    let mut other_type = good.clone();
    other_type[AFTER_INDEX_AT] = 0x06;
    forms.push(("a state of another type byte", other_type));
    let mut second_encoding = good.clone();
    second_encoding[AFTER_INDEX_AT + 32] |= 0x80;
    forms.push(("a second encoding of the same state", second_encoding));
    let mut zero_state = good.clone();
    zero_state[AFTER_INDEX_AT..BLOB_LENGTH_AT].fill(0);
    forms.push(("a state of zero bytes", zero_state));
    let mut trailing = good.clone();
    trailing.push(0);
    forms.push(("a trailing byte", trailing));
    forms.push(("a cut value", good[..good.len() - 1].to_vec()));
    let mut bad_route = good.clone();
    bad_route[1 + 16 + 16] = 0x03;
    forms.push(("an unknown route", bad_route));
    let mut mailbox_without_network = good.clone();
    mailbox_without_network[1 + 16 + 16 + 1] = 0;
    mailbox_without_network.drain(1 + 16 + 16 + 2..1 + 16 + 16 + 4);
    forms.push((
        "a mailbox route with no network id",
        mailbox_without_network,
    ));
    let mut intro_without_custodian = intro_copy().encode_at(0);
    intro_without_custodian[1 + 16 + 16 + 1] = 0;
    intro_without_custodian.drain(1 + 16 + 16 + 2..1 + 16 + 16 + 4);
    forms.push(("an intro route with no custodian", intro_without_custodian));
    let mut short_blob = good.clone();
    short_blob[BLOB_LENGTH_AT + 3] = 2;
    forms.push(("a blob length below the bytes left", short_blob));
    let mut zero_blob = good.clone();
    zero_blob.truncate(BLOB_LENGTH_AT);
    zero_blob.extend_from_slice(&[0, 0, 0, 0]);
    forms.push(("an empty blob", zero_blob));
    let mut huge_blob = good;
    huge_blob[BLOB_LENGTH_AT..BLOB_LENGTH_AT + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    forms.push(("a blob length past the limit", huge_blob));
    for (what, value) in forms {
        assert!(QueuedCopy::decode(&value).is_none(), "{what}");
    }
}

#[test]
fn a_value_above_the_limit_is_refused_before_any_field_is_read() {
    assert!(QueuedCopy::decode(&vec![1; MAX_QUEUED_VALUE_BYTES + 1]).is_none());
}

#[test]
fn the_copy_has_no_debug_display_or_clone() {
    assert!(!implements!(QueuedCopy: std::fmt::Debug));
    assert!(!implements!(QueuedCopy: std::fmt::Display));
    assert!(!implements!(QueuedCopy: Clone));
    assert!(!implements!(Route: std::fmt::Debug));
    assert!(!implements!(SealedBlob<'static>: std::fmt::Debug));
    assert!(!implements!(SealedBlob<'static>: std::fmt::Display));
    // The positive control: the probe sees a bound that a type holds.
    assert!(implements!(MessageId: std::fmt::Debug));
    assert!(implements!(MessageId: Clone));
}
