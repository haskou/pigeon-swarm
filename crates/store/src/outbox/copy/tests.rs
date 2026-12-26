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
            network: vec![0xE0, 0xE1],
            custodian: vec![0xC0, 0xC1],
        },
        Attempt::Control,
        SealedBlob::for_tests(&[1]),
    )
    .unwrap()
}

/// Where the route byte of a stored copy is: format, id, sequence, time.
const ROUTE_AT: usize = 1 + 16 + 8 + 8;

/// Where the attempt byte of a stored mailbox copy with a two-byte network id
/// is: route byte, length, two bytes.
const ATTEMPT_AT: usize = ROUTE_AT + 1 + 1 + 2;

/// Where the attempt byte of a stored intro copy with a two-byte network id and
/// a two-byte custodian is.
const INTRO_ATTEMPT_AT: usize = ATTEMPT_AT + 1 + 2;

/// Where the base key of the state of such a text copy is, and the blob length of a control copy.
const AFTER_INDEX_AT: usize = ATTEMPT_AT + 1 + 8;

/// Where the four-byte blob length of such a text copy is.
const BLOB_LENGTH_AT: usize = AFTER_INDEX_AT + 33;

#[test]
fn a_text_copy_carries_its_network_its_attempt_its_history_index_and_its_state_in_format_four() {
    let mut expected = vec![4];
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
fn an_intro_control_copy_carries_its_network_its_custodian_and_the_control_attempt_with_no_state() {
    let mut expected = vec![4];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&7_u64.to_be_bytes());
    expected.extend_from_slice(&5_u64.to_be_bytes());
    expected.extend_from_slice(&[0x02, 2, 0xE0, 0xE1, 2, 0xC0, 0xC1]);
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
                network: vec![0xE0, 0xE1],
                custodian: vec![0xC0, 0xC1]
            }
    );
    assert_eq!(intro.route().network(), [0xE0, 0xE1]);
    assert_eq!(mailbox_copy().route().network(), [0xAB, 0xCD]);
}

/// The place where `copy`, stored in the place of a copy acknowledged within `earlier`, may be
/// acknowledged, and its route byte.
fn stored_after(copy: &QueuedCopy, earlier: AckReach) -> (AckReach, u8) {
    let value = copy.encode_after(earlier, 0);
    let read = QueuedCopy::decode(&value).expect("reads");
    assert_eq!(read.ack_place().network, copy.route().network());
    (read.ack_place().reach, value[ROUTE_AT])
}

#[test]
fn a_message_that_had_a_copy_by_intro_may_be_acknowledged_in_every_network_by_any_later_route() {
    use AckReach::{EveryNetwork, OwnNetwork};
    let (put, intro) = (mailbox_copy(), intro_copy());
    assert_eq!(put.ack_place().reach, OwnNetwork);
    assert_eq!(intro.ack_place().reach, EveryNetwork);
    for (copy, earlier, stored) in [
        (&put, OwnNetwork, (OwnNetwork, 0x01)),
        (&put, EveryNetwork, (EveryNetwork, 0x03)),
        (&intro, OwnNetwork, (EveryNetwork, 0x02)),
        (&intro, EveryNetwork, (EveryNetwork, 0x02)),
    ] {
        assert_eq!(stored_after(copy, earlier), stored);
    }
}

#[test]
fn the_largest_copy_is_stored_and_read_at_the_value_limit() {
    let copy = QueuedCopy::new(
        MessageId::from_bytes(ID),
        1,
        Route::Intro {
            network: vec![6; MAX_NETWORK_ID_BYTES],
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
    let intro = |network, custodian| Route::Intro { network, custodian };
    assert!(invalid(intro(vec![1], Vec::new()), vec![1]));
    assert!(invalid(
        intro(vec![1], vec![1; MAX_NODE_PEER_ID_BYTES + 1]),
        vec![1]
    ));
    assert!(invalid(intro(Vec::new(), vec![1]), vec![1]));
    assert!(invalid(
        intro(vec![1; MAX_NETWORK_ID_BYTES + 1], vec![1]),
        vec![1]
    ));
}

#[test]
fn every_malformed_form_reads_as_no_copy() {
    let good = mailbox_copy().encode_at(0);
    let mut forms: Vec<(&str, Vec<u8>)> = vec![("empty", Vec::new())];
    for format in [0_u8, 1, 2, 3, 5] {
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
    indexed_control[INTRO_ATTEMPT_AT + 8] = 1;
    forms.push(("a control copy with a history index", indexed_control));
    let mut control_with_state = intro_copy().encode_at(0);
    control_with_state.splice(INTRO_ATTEMPT_AT + 9..INTRO_ATTEMPT_AT + 9, STATE);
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
    for route in [0x00_u8, 0x04, 0xFF] {
        let mut bad_route = good.clone();
        bad_route[ROUTE_AT] = route;
        forms.push(("an unknown route", bad_route));
    }
    let empty_id = |mut value: Vec<u8>, length_at: usize| {
        value[length_at] = 0;
        value.drain(length_at + 1..length_at + 3);
        value
    };
    forms.push((
        "a mailbox route with no network id",
        empty_id(good.clone(), ROUTE_AT + 1),
    ));
    forms.push((
        "an intro route with no network id",
        empty_id(intro_copy().encode_at(0), ROUTE_AT + 1),
    ));
    forms.push((
        "an intro route with no custodian",
        empty_id(intro_copy().encode_at(0), ROUTE_AT + 4),
    ));
    let mut intro_of_the_layout_before = intro_copy().encode_at(0);
    intro_of_the_layout_before.drain(ROUTE_AT + 1..ROUTE_AT + 4);
    forms.push((
        "an intro route that names no network",
        intro_of_the_layout_before,
    ));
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
