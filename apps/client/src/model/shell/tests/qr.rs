// SPDX-License-Identifier: AGPL-3.0-only
//! The QR code of the own card holds exactly the card text: the grid is drawn
//! as a picture and read back by a decoder that shares no code with the
//! encoder.

use crate::model::shell::{Qr, QrMatrix};

/// The bytes of the largest card of the account library and the hex digits of
/// its text; the account library names the bound and
/// `backend/chat/card_text/tests.rs` holds this one to it.
const LARGEST_CARD_BYTES: usize = 1062;
const LARGEST_CARD_DIGITS: usize = 2 * LARGEST_CARD_BYTES;

/// The pixels of one module in the picture the decoder reads.
const SCALE: usize = 4;
/// The empty border of the picture, in modules.
const QUIET: usize = 4;

/// The picture of `side` by `side` modules, `dark` row by row, as the
/// greyscale rows a camera gives: dark modules 0, light ones and the quiet zone
/// 255. Gives the width of the picture and its pixels.
fn picture(side: usize, dark: &[bool]) -> (usize, Vec<u8>) {
    let width = (side + 2 * QUIET) * SCALE;
    let mut pixels = vec![255_u8; width * width];
    for (index, &is_dark) in dark.iter().enumerate() {
        if !is_dark {
            continue;
        }
        let (row, column) = (index / side + QUIET, index % side + QUIET);
        for y in row * SCALE..(row + 1) * SCALE {
            for x in column * SCALE..(column + 1) * SCALE {
                pixels[y * width + x] = 0;
            }
        }
    }
    (width, pixels)
}

/// What the decoder reads from the picture of `matrix`: the bytes of the
/// first code it finds and decodes, or `None`.
fn read_back(matrix: &QrMatrix) -> Option<Vec<u8>> {
    read_modules(matrix.side(), matrix.modules())
}

fn read_modules(side: usize, dark: &[bool]) -> Option<Vec<u8>> {
    let (width, pixels) = picture(side, dark);
    let mut decoder = quircs::Quirc::default();
    let codes: Vec<_> = decoder.identify(width, width, &pixels).collect();
    codes
        .into_iter()
        .find_map(|code| code.ok()?.decode().ok())
        .map(|data| data.payload)
}

/// A card text of `bytes` bytes: lowercase hex of bytes that vary, as the
/// account library writes a card.
fn card_text_of(bytes: usize) -> String {
    (0..bytes)
        .flat_map(|index| {
            let byte = u32::try_from(index * 7 % 251).unwrap_or_default();
            [byte >> 4, byte & 15]
        })
        .filter_map(|digit| char::from_digit(digit, 16))
        .collect()
}

#[test]
fn the_code_of_a_short_card_text_reads_back_as_that_text() {
    let text = "02ab";
    let matrix = QrMatrix::of(text).expect("a short text fits");
    assert_eq!(read_back(&matrix), Some(text.as_bytes().to_vec()));
}

#[test]
fn the_code_of_the_largest_card_text_reads_back_as_that_text() {
    let text = card_text_of(LARGEST_CARD_BYTES);
    assert_eq!(text.len(), LARGEST_CARD_DIGITS);
    let matrix = QrMatrix::of(&text).expect("the largest card fits");
    assert_eq!(read_back(&matrix), Some(text.into_bytes()));
}

#[test]
fn the_code_of_one_text_never_reads_back_as_another() {
    let matrix = QrMatrix::of("02ab").expect("a short text fits");
    assert_ne!(read_back(&matrix), Some(b"02ac".to_vec()));
}

#[test]
fn a_code_with_a_damaged_data_area_does_not_read_back_as_the_text() {
    let text = card_text_of(LARGEST_CARD_BYTES);
    let matrix = QrMatrix::of(&text).expect("the largest card fits");
    let side = matrix.side();
    // The data area behind the three finder squares and the format bits: far
    // more than the error correction can repair.
    let damaged: Vec<bool> = matrix
        .modules()
        .iter()
        .enumerate()
        .map(|(index, &dark)| {
            let (row, column) = (index / side, index % side);
            if row > 9 && column > 9 { !dark } else { dark }
        })
        .collect();
    assert_ne!(read_modules(side, &damaged), Some(text.into_bytes()));
}

#[test]
fn a_text_that_fits_the_largest_code_gets_one_and_one_byte_more_gets_none() {
    // Version 40 at level M holds 2331 bytes in byte mode.
    assert!(matches!(Qr::of(&"x".repeat(2331)), Qr::Matrix(_)));
    assert_eq!(Qr::of(&"x".repeat(2332)), Qr::Unavailable);
    assert_eq!(Qr::of(&"x".repeat(3000)), Qr::Unavailable);
}

#[test]
fn a_grid_is_square() {
    assert_eq!(QrMatrix::from_modules(3, vec![false; 8]), None);
    assert!(QrMatrix::from_modules(3, vec![false; 9]).is_some());
}
