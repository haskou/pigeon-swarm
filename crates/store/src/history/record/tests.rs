// SPDX-License-Identifier: AGPL-3.0-only
//! The value codec alone: the exact bytes, the round trip, and every value the
//! reader must refuse.

use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

use super::*;

fn stored(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes.to_vec())
}

#[test]
fn a_value_is_the_format_the_direction_the_big_endian_time_and_the_text() {
    let value = encode(
        Direction::Received,
        0x0102_0304_0506_0708,
        "héllo".as_bytes(),
    )
    .unwrap();
    let mut expected = vec![0x01, 0x02, 1, 2, 3, 4, 5, 6, 7, 8];
    expected.extend_from_slice("héllo".as_bytes());
    assert_eq!(value.as_slice(), expected);
    assert_eq!(
        encode(Direction::Sent, 0, b"a").unwrap().as_slice(),
        [0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, b'a']
    );
}

#[test]
fn the_value_is_built_in_a_buffer_of_exactly_its_size() {
    for text in ["a", "a longer text of some bytes"] {
        let value = encode(Direction::Sent, 5, text.as_bytes()).unwrap();
        assert_eq!(value.capacity(), HEADER_LEN + text.len());
    }
}

#[test]
fn a_value_reads_back_to_its_direction_time_and_text() {
    for direction in [Direction::Sent, Direction::Received] {
        let value = encode(direction, u64::MAX, "text \u{1f426}".as_bytes()).unwrap();
        let message = decode(value).unwrap();
        assert_eq!(message.direction(), direction);
        assert_eq!(message.time_ms(), u64::MAX);
        assert_eq!(message.text(), "text \u{1f426}".as_bytes());
    }
}

#[test]
fn the_largest_text_is_written_and_read_and_one_more_byte_is_refused() {
    let text = vec![b'x'; MAX_TEXT_BYTES];
    let value = encode(Direction::Sent, 1, &text).unwrap();
    assert_eq!(value.len(), HEADER_LEN + MAX_TEXT_BYTES);
    assert_eq!(decode(value).unwrap().text(), text.as_slice());

    let over = vec![b'x'; MAX_TEXT_BYTES + 1];
    assert_eq!(encode(Direction::Sent, 1, &over).err(), Some(malformed()));
    let mut stored_over = vec![0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 1];
    stored_over.extend_from_slice(&over);
    assert_eq!(decode(stored(&stored_over)).err(), Some(malformed()));
}

#[test]
fn the_writer_refuses_an_empty_text_and_bytes_that_are_not_utf8() {
    assert_eq!(encode(Direction::Sent, 1, b"").err(), Some(malformed()));
    assert_eq!(
        encode(Direction::Sent, 1, &[0xff, 0xfe]).err(),
        Some(malformed())
    );
}

#[test]
fn the_reader_refuses_every_value_the_writer_would_not_write() {
    let header = |format: u8, direction: u8| {
        let mut bytes = vec![format, direction];
        bytes.extend_from_slice(&7_u64.to_be_bytes());
        bytes
    };
    let with = |mut bytes: Vec<u8>, text: &[u8]| {
        bytes.extend_from_slice(text);
        stored(&bytes)
    };
    let refused = [
        ("empty value", stored(&[])),
        ("another format", with(header(0x02, 0x01), b"a")),
        ("format zero", with(header(0x00, 0x01), b"a")),
        ("direction zero", with(header(0x01, 0x00), b"a")),
        ("direction three", with(header(0x01, 0x03), b"a")),
        ("short header", stored(&[0x01, 0x01, 0, 0, 0])),
        ("header and no text", stored(&header(0x01, 0x01))),
        ("not utf8", with(header(0x01, 0x01), &[0xc3, 0x28])),
    ];
    for (name, value) in refused {
        assert_eq!(decode(value).err(), Some(malformed()), "{name}");
    }
}
