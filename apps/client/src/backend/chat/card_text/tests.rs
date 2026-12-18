// SPDX-License-Identifier: AGPL-3.0-only
//! The text form of a card, read strictly. A card itself is made by the
//! account library only (the client builds none): the round trip is proven
//! against a real node in `tests/chat_backend.rs`.

use pigeon_sdk::ContactCardError;
use pigeon_sdk::contact_card::MAX_CARD_BYTES;

use super::{MAX_TEXT_DIGITS, bytes_of, decode, paste_fault};
use crate::model::shell::QrMatrix;
use crate::port::chat::PasteFault;

#[test]
fn spaces_and_line_breaks_are_dropped_and_both_cases_read() {
    assert_eq!(bytes_of(" 02 aB\n\tff \r\n"), Ok(vec![0x02, 0xab, 0xff]));
}

#[test]
fn a_text_that_is_not_hex_is_not_a_card() {
    for text in [
        "",
        "   ",
        "0",
        "02a",
        "zz",
        "02 g0",
        "0x02",
        "٠٢",
        "02\u{a0}ab",
    ] {
        assert_eq!(bytes_of(text), Err(PasteFault::NotACard), "{text:?}");
    }
}

#[test]
fn a_text_longer_than_the_largest_card_is_refused_before_it_is_read() {
    assert_eq!(MAX_TEXT_DIGITS, 2 * MAX_CARD_BYTES);
    let largest = "0".repeat(MAX_TEXT_DIGITS);
    assert_eq!(
        bytes_of(&largest).map(|bytes| bytes.len()),
        Ok(MAX_CARD_BYTES)
    );
    let longer = format!("{largest}0");
    assert_eq!(bytes_of(&longer), Err(PasteFault::TooLarge));
    // A digit past the bound is refused even when a wrong character follows.
    let longer = format!("{largest}0z");
    assert_eq!(bytes_of(&longer), Err(PasteFault::TooLarge));
}

/// The fixed part of a card (version, account id, count) with `version` and
/// `count`, in hex.
fn header(version: &str, count: &str) -> String {
    format!("{version}{}{count}", "00".repeat(32))
}

#[test]
fn bytes_that_are_no_card_get_the_refusal_of_the_library() {
    assert_eq!(decode("02").err(), Some(PasteFault::Truncated));
    assert_eq!(
        decode(&header("09", "01")).err(),
        Some(PasteFault::UnknownVersion)
    );
    assert_eq!(
        decode(&header("01", "01")).err(),
        Some(PasteFault::UnknownVersion)
    );
    assert_eq!(
        decode(&header("02", "00")).err(),
        Some(PasteFault::InvalidCount)
    );
    assert_eq!(
        decode(&header("02", "01")).err(),
        Some(PasteFault::Truncated)
    );
}

#[test]
fn every_refusal_of_the_library_has_its_fault() {
    let rows = [
        (ContactCardError::TooLarge, PasteFault::TooLarge),
        (ContactCardError::Truncated, PasteFault::Truncated),
        (ContactCardError::UnknownVersion, PasteFault::UnknownVersion),
        (ContactCardError::InvalidCount, PasteFault::InvalidCount),
        (ContactCardError::TrailingBytes, PasteFault::TrailingBytes),
        (ContactCardError::InvalidAddressLength, PasteFault::Unusable),
        (ContactCardError::InvalidAddress, PasteFault::Unusable),
        (ContactCardError::DuplicateNode, PasteFault::Unusable),
    ];
    for (error, fault) in rows {
        assert_eq!(paste_fault(error), fault, "{error:?}");
    }
}

#[test]
fn the_text_of_the_largest_card_fits_a_qr_code() {
    // `model/shell/tests/qr.rs` reads the code of a text of this length back.
    assert_eq!(MAX_TEXT_DIGITS, 2124);
    assert!(QrMatrix::of(&"0f".repeat(MAX_CARD_BYTES)).is_some());
}
