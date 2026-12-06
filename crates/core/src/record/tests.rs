// SPDX-License-Identifier: AGPL-3.0-only
//! The reader and the writer of a fixed-layout record: each refusal of
//! [`LayoutError`] fires on its own input, and the numbers are big-endian.

use super::{LayoutError, RecordReader, RecordWriter, require_canonical};

const FORMAT: u8 = 7;

fn reader(bytes: &[u8]) -> RecordReader<'_> {
    RecordReader::open(bytes, FORMAT).unwrap()
}

#[test]
fn a_record_opens_when_its_first_byte_is_the_format_and_the_rest_is_what_is_read() {
    let mut record = reader(&[FORMAT, 1, 2]);

    assert_eq!(record.u8(), Ok(1));
    assert_eq!(record.rest(), &[2]);
}

#[test]
fn an_empty_record_has_the_wrong_length() {
    assert_eq!(
        RecordReader::open(&[], FORMAT).err(),
        Some(LayoutError::WrongLength)
    );
}

#[test]
fn another_format_byte_is_refused_as_the_wrong_format() {
    for other in [0, FORMAT - 1, FORMAT + 1, 0xff] {
        assert_eq!(
            RecordReader::open(&[other, 1], FORMAT).err(),
            Some(LayoutError::WrongFormat),
            "format {other}"
        );
    }
}

#[test]
fn an_exact_record_has_exactly_its_length() {
    let record = [FORMAT, 0, 0];

    assert!(RecordReader::open_exact(&record, FORMAT, 3).is_ok());
    assert_eq!(
        RecordReader::open_exact(&record, FORMAT, 4).err(),
        Some(LayoutError::WrongLength),
        "one byte more is wanted than there is"
    );
    assert_eq!(
        RecordReader::open_exact(&record, FORMAT, 2).err(),
        Some(LayoutError::WrongLength),
        "one byte less is wanted than there is"
    );
}

#[test]
fn an_exact_record_of_the_right_length_and_another_format_is_the_wrong_format() {
    assert_eq!(
        RecordReader::open_exact(&[FORMAT + 1, 0, 0], FORMAT, 3).err(),
        Some(LayoutError::WrongFormat)
    );
}

#[test]
fn the_length_of_an_exact_record_is_checked_before_its_format() {
    assert_eq!(
        RecordReader::open_exact(&[FORMAT + 1, 0], FORMAT, 3).err(),
        Some(LayoutError::WrongLength)
    );
}

#[test]
fn take_returns_the_next_bytes_and_a_refused_take_moves_nothing() {
    let mut record = reader(&[FORMAT, 1, 2, 3]);

    assert_eq!(record.take(2), Ok(&[1, 2][..]));
    assert_eq!(record.take(2), Err(LayoutError::WrongLength));
    assert_eq!(record.take(1), Ok(&[3][..]));
    assert_eq!(record.take(0), Ok(&[][..]));
    assert_eq!(record.take(1), Err(LayoutError::WrongLength));
}

#[test]
fn an_array_is_the_next_n_bytes() {
    let mut record = reader(&[FORMAT, 1, 2, 3]);

    assert_eq!(record.array::<2>(), Ok([1, 2]));
    assert_eq!(record.array::<2>(), Err(LayoutError::WrongLength));
    assert_eq!(record.array::<1>(), Ok([3]));
}

#[test]
fn the_numbers_are_big_endian_and_each_takes_its_own_width() {
    let mut record = reader(&[
        FORMAT, 0xa1, 0x01, 0x02, 0x01, 0x02, 0x03, 0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08,
    ]);

    assert_eq!(record.u8(), Ok(0xa1));
    assert_eq!(record.u16(), Ok(0x0102));
    assert_eq!(record.u32(), Ok(0x0102_0304));
    assert_eq!(record.u64(), Ok(0x0102_0304_0506_0708));
    assert_eq!(record.finish(), Ok(()));
}

#[test]
fn a_number_that_runs_past_the_end_is_the_wrong_length() {
    assert_eq!(reader(&[FORMAT]).u8(), Err(LayoutError::WrongLength));
    assert_eq!(reader(&[FORMAT, 1]).u16(), Err(LayoutError::WrongLength));
    assert_eq!(
        reader(&[FORMAT, 1, 2, 3]).u32(),
        Err(LayoutError::WrongLength)
    );
    assert_eq!(
        reader(&[FORMAT, 1, 2, 3, 4, 5, 6, 7]).u64(),
        Err(LayoutError::WrongLength)
    );
}

#[test]
fn a_prefixed_string_is_the_bytes_behind_its_big_endian_length() {
    let mut one = reader(&[FORMAT, 2, 9, 8, 7]);
    assert_eq!(one.prefixed_u8(), Ok(&[9, 8][..]));
    assert_eq!(one.rest(), &[7]);

    let mut two = reader(&[FORMAT, 0, 2, 9, 8, 7]);
    assert_eq!(two.prefixed_u16(), Ok(&[9, 8][..]));
    assert_eq!(two.rest(), &[7]);

    let mut four = reader(&[FORMAT, 0, 0, 0, 2, 9, 8, 7]);
    assert_eq!(four.prefixed_u32(), Ok(&[9, 8][..]));
    assert_eq!(four.rest(), &[7]);
}

#[test]
fn a_prefixed_string_of_no_bytes_is_empty() {
    assert_eq!(reader(&[FORMAT, 0]).prefixed_u8(), Ok(&[][..]));
    assert_eq!(reader(&[FORMAT, 0, 0]).prefixed_u16(), Ok(&[][..]));
    assert_eq!(reader(&[FORMAT, 0, 0, 0, 0]).prefixed_u32(), Ok(&[][..]));
}

#[test]
fn a_prefix_that_names_more_bytes_than_are_left_is_the_wrong_length() {
    assert_eq!(
        reader(&[FORMAT, 3, 1, 2]).prefixed_u8(),
        Err(LayoutError::WrongLength)
    );
    assert_eq!(
        reader(&[FORMAT, 0, 3, 1, 2]).prefixed_u16(),
        Err(LayoutError::WrongLength)
    );
    assert_eq!(
        reader(&[FORMAT, 0, 0, 0, 3, 1, 2]).prefixed_u32(),
        Err(LayoutError::WrongLength)
    );
    assert_eq!(
        reader(&[FORMAT, 0xff, 0xff, 0xff, 0xff, 1]).prefixed_u32(),
        Err(LayoutError::WrongLength),
        "the largest length"
    );
}

#[test]
fn a_prefix_that_is_cut_short_is_the_wrong_length() {
    assert_eq!(
        reader(&[FORMAT]).prefixed_u8(),
        Err(LayoutError::WrongLength)
    );
    assert_eq!(
        reader(&[FORMAT, 0]).prefixed_u16(),
        Err(LayoutError::WrongLength)
    );
    assert_eq!(
        reader(&[FORMAT, 0, 0, 0]).prefixed_u32(),
        Err(LayoutError::WrongLength)
    );
}

#[test]
fn finish_refuses_a_byte_after_the_layout() {
    let mut record = reader(&[FORMAT, 1, 2]);
    record.u8().unwrap();

    assert_eq!(record.finish(), Err(LayoutError::WrongLength));
    assert_eq!(reader(&[FORMAT]).finish(), Ok(()));
}

#[test]
fn the_writer_starts_with_the_format_and_writes_big_endian_numbers() {
    let mut record = RecordWriter::new(FORMAT);
    record.put_u8(0xa1);
    record.put_u16(0x0102);
    record.put_u32(0x0102_0304);
    record.put_u64(0x0102_0304_0506_0708);
    record.put(&[9, 9]);

    assert_eq!(
        record.finish(),
        [
            FORMAT, 0xa1, 0x01, 0x02, 0x01, 0x02, 0x03, 0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08, 9, 9
        ]
    );
}

#[test]
fn a_prefixed_string_is_written_behind_its_length_and_read_back() {
    let mut record = RecordWriter::new(FORMAT);
    record.put_prefixed_u8(&[1, 2]).unwrap();
    record.put_prefixed_u16(&[3]).unwrap();
    record.put_prefixed_u32(&[4, 5, 6]).unwrap();
    let bytes = record.finish();

    assert_eq!(bytes, [FORMAT, 2, 1, 2, 0, 1, 3, 0, 0, 0, 3, 4, 5, 6]);
    let mut read = reader(&bytes);
    assert_eq!(read.prefixed_u8(), Ok(&[1, 2][..]));
    assert_eq!(read.prefixed_u16(), Ok(&[3][..]));
    assert_eq!(read.prefixed_u32(), Ok(&[4, 5, 6][..]));
    assert_eq!(read.finish(), Ok(()));
}

#[test]
fn a_string_too_long_for_its_prefix_is_refused_and_writes_nothing() {
    let mut narrow = RecordWriter::new(FORMAT);
    assert!(narrow.put_prefixed_u8(&[0; 255]).is_ok());
    assert_eq!(
        narrow.put_prefixed_u8(&[0; 256]),
        Err(LayoutError::WrongLength)
    );
    assert_eq!(narrow.finish().len(), 1 + 1 + 255);

    let mut wide = RecordWriter::new(FORMAT);
    assert!(wide.put_prefixed_u16(&vec![0; 65_535]).is_ok());
    assert_eq!(
        wide.put_prefixed_u16(&vec![0; 65_536]),
        Err(LayoutError::WrongLength)
    );
    assert_eq!(wide.finish().len(), 1 + 2 + 65_535);
}

#[test]
fn a_record_is_canonical_only_when_it_is_the_bytes_its_value_is_written_as() {
    assert_eq!(require_canonical(&[1, 2, 3], &[1, 2, 3]), Ok(()));
    assert_eq!(
        require_canonical(&[1, 2, 3], &[1, 2, 4]),
        Err(LayoutError::NonCanonical),
        "one byte differs"
    );
    assert_eq!(
        require_canonical(&[1, 2, 3], &[1, 2]),
        Err(LayoutError::NonCanonical),
        "the record is longer"
    );
    assert_eq!(
        require_canonical(&[1, 2], &[1, 2, 3]),
        Err(LayoutError::NonCanonical),
        "the record is shorter"
    );
}
