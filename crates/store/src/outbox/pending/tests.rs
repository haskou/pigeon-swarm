// SPDX-License-Identifier: AGPL-3.0-only
//! The layout of a pending text byte by byte, the strict read of every malformed form, and the
//! probe that the type prints and copies nothing.

use super::*;

const ID: [u8; 16] = [0x11; 16];

fn text() -> PendingCopy {
    PendingCopy::new(
        MessageId::from_bytes(ID),
        0x0102_0304_0506_0708,
        0x0B0C_0D0E_0F10_1112,
        vec![0xAB, 0xCD],
    )
    .unwrap()
}

#[test]
fn a_pending_text_encodes_to_its_layout_byte_by_byte() {
    let value = text().encode_at(0x2122_2324_2526_2728);
    let mut expected = vec![1];
    expected.extend_from_slice(&ID);
    expected.extend_from_slice(&0x2122_2324_2526_2728_u64.to_be_bytes());
    expected.extend_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
    expected.extend_from_slice(&0x0B0C_0D0E_0F10_1112_u64.to_be_bytes());
    expected.extend_from_slice(&[2, 0xAB, 0xCD]);
    assert_eq!(value, expected);
}

#[test]
fn a_value_decodes_to_the_text_it_was_encoded_from() {
    let copy = PendingCopy::decode(&text().encode_at(7)).unwrap();
    assert_eq!(copy.id(), &MessageId::from_bytes(ID));
    assert_eq!(copy.sequence(), 7);
    assert_eq!(copy.enqueued_at(), 0x0102_0304_0506_0708);
    assert_eq!(copy.history_index(), 0x0B0C_0D0E_0F10_1112);
    assert_eq!(copy.network(), &[0xAB, 0xCD]);
}

#[test]
fn the_network_id_is_one_to_255_bytes() {
    let id = MessageId::from_bytes(ID);
    assert!(PendingCopy::new(id, 1, 0, Vec::new()).is_err());
    assert!(PendingCopy::new(id, 1, 0, vec![1; MAX_NETWORK_ID_BYTES + 1]).is_err());
    let longest = PendingCopy::new(id, 1, 0, vec![1; MAX_NETWORK_ID_BYTES]).unwrap();
    assert_eq!(
        longest.encode_at(0).len(),
        MAX_PENDING_VALUE_BYTES,
        "the longest value is the bound"
    );
    assert_eq!(MAX_PENDING_VALUE_BYTES, 297);
    assert!(PendingCopy::decode(&longest.encode_at(0)).is_some());
}

#[test]
fn every_malformed_form_reads_as_no_text() {
    let good = text().encode_at(3);
    let mut forms: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut other_format = good.clone();
    other_format[0] = 2;
    forms.push(("another format byte", other_format));
    let mut trailing = good.clone();
    trailing.push(0);
    forms.push(("a trailing byte", trailing));
    forms.push(("a cut value", good[..good.len() - 1].to_vec()));
    forms.push(("only the format byte", vec![1]));
    forms.push(("an empty value", Vec::new()));
    let mut no_network = good.clone();
    no_network.truncate(good.len() - 3);
    no_network.push(0);
    forms.push(("no network id", no_network));
    let mut short_length = good.clone();
    short_length[1 + 16 + 24] = 1;
    forms.push(("a length byte below the bytes left", short_length));
    let mut long_length = good.clone();
    long_length[1 + 16 + 24] = 3;
    forms.push(("a length byte above the bytes left", long_length));
    for (what, value) in forms {
        assert!(PendingCopy::decode(&value).is_none(), "{what}");
    }
}

#[test]
fn a_value_above_the_limit_is_refused_before_any_field_is_read() {
    let mut value = text().encode_at(0);
    value.resize(MAX_PENDING_VALUE_BYTES + 1, 0);
    assert!(PendingCopy::decode(&value).is_none());
    assert!(PendingCopy::decode(&vec![1; MAX_PENDING_VALUE_BYTES + 1]).is_none());
}

#[test]
fn the_text_has_no_debug_display_or_clone() {
    assert!(!implements!(PendingCopy: std::fmt::Debug));
    assert!(!implements!(PendingCopy: std::fmt::Display));
    assert!(!implements!(PendingCopy: Clone));
    // The positive control: the probe sees a bound that a type holds.
    assert!(implements!(MessageId: std::fmt::Debug));
    assert!(implements!(MessageId: Clone));
}
