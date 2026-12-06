// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of a queued copy byte by byte, the strict read of every malformed
//! form, and the probe that the type prints and copies nothing.

use super::*;

const ID: [u8; 16] = [0x11; 16];

fn mailbox_copy() -> QueuedCopy {
    QueuedCopy::new(
        MessageId::from_bytes(ID),
        0x0102_0304_0506_0708,
        Route::Mailbox {
            network: vec![0xAB, 0xCD],
        },
        vec![9, 8, 7],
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
        vec![1],
    )
    .unwrap()
}

#[test]
fn a_mailbox_copy_carries_its_network_behind_a_one_byte_length_in_format_one() {
    let mut expected = vec![1];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&[0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8]);
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    expected.extend_from_slice(&[0x01, 2, 0xAB, 0xCD]);
    expected.extend_from_slice(&[0, 0, 0, 3, 9, 8, 7]);
    assert_eq!(mailbox_copy().encode_at(0xA1A2_A3A4_A5A6_A7A8), expected);
}

#[test]
fn an_intro_copy_carries_its_custodian_behind_a_one_byte_length() {
    let mut expected = vec![1];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&7_u64.to_be_bytes());
    expected.extend_from_slice(&5_u64.to_be_bytes());
    expected.extend_from_slice(&[0x02, 2, 0xC0, 0xC1]);
    expected.extend_from_slice(&[0, 0, 0, 1, 1]);
    assert_eq!(intro_copy().encode_at(7), expected);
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
    }
    let intro = intro_copy();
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
        vec![0; MAX_BLOB_BYTES],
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
    let invalid = |route, blob| {
        QueuedCopy::new(MessageId::from_bytes(ID), 1, route, blob).err()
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
    let mut bad_format = good.clone();
    bad_format[0] = 2;
    forms.push(("another format byte", bad_format));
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
    short_blob[1 + 16 + 16 + 2 + 2 + 3] = 2;
    forms.push(("a blob length below the bytes left", short_blob));
    let mut zero_blob = good.clone();
    zero_blob.truncate(1 + 16 + 16 + 2 + 2);
    zero_blob.extend_from_slice(&[0, 0, 0, 0]);
    forms.push(("an empty blob", zero_blob));
    let mut huge_blob = good;
    huge_blob[1 + 16 + 16 + 2 + 2..1 + 16 + 16 + 2 + 2 + 4]
        .copy_from_slice(&u32::MAX.to_be_bytes());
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
    // The positive control: the probe sees a bound that a type holds.
    assert!(implements!(MessageId: std::fmt::Debug));
    assert!(implements!(MessageId: Clone));
}
