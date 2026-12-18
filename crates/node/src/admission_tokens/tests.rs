// SPDX-License-Identifier: AGPL-3.0-only
//! The lifetime and the id of an admission token as the owner types and reads them.

use super::*;

#[test]
fn a_lifetime_is_one_hour_to_thirty_days_in_whole_seconds() {
    let hour = Duration::from_secs(MIN_TTL_SECS);
    let month = Duration::from_secs(MAX_TTL_SECS);
    assert_eq!(TokenTtl::new(hour).unwrap().millis(), 3_600_000);
    assert_eq!(TokenTtl::new(month).unwrap().millis(), 2_592_000_000);
    for out in [
        Duration::ZERO,
        Duration::from_secs(MIN_TTL_SECS - 1),
        month + Duration::from_secs(1),
        hour + Duration::from_millis(1),
    ] {
        assert_eq!(
            TokenTtl::new(out),
            Err(TokenOptionError::TtlOutOfRange),
            "{out:?}"
        );
    }
    assert_eq!(
        TokenTtl::default(),
        TokenTtl::new(Duration::from_hours(168)).unwrap()
    );
}

#[test]
fn a_lifetime_is_typed_as_a_number_and_a_unit() {
    let cases = [
        ("3600s", 3_600),
        ("60m", 3_600),
        ("1h", 3_600),
        ("7d", 604_800),
        ("30d", 2_592_000),
        ("720h", 2_592_000),
    ];
    for (text, seconds) in cases {
        assert_eq!(
            TokenTtl::parse(text).unwrap(),
            TokenTtl::new(Duration::from_secs(seconds)).unwrap(),
            "{text}"
        );
    }
    for text in [
        "", "d", "7", "7 d", "7D", "-7d", "+7d", "7.5d", "0x7d", "7dd", "7w", "٣d",
    ] {
        assert_eq!(
            TokenTtl::parse(text),
            Err(TokenOptionError::TtlForm),
            "{text:?}"
        );
    }
    for text in ["0d", "59m", "31d", "721h", "99999999999999999999999d"] {
        assert_eq!(
            TokenTtl::parse(text),
            Err(TokenOptionError::TtlOutOfRange),
            "{text}"
        );
    }
}

#[test]
fn a_token_id_is_sixteen_lower_case_digits_and_prints_back_as_typed() {
    let text = "00ff10abcdef0123";
    let id = TokenId::parse(text).unwrap();
    assert_eq!(id.to_string(), text);
    assert_eq!(
        id.as_bytes(),
        &[0x00, 0xff, 0x10, 0xab, 0xcd, 0xef, 0x01, 0x23]
    );
    for refused in [
        "",
        "00ff10abcdef012",
        "00ff10abcdef01234",
        "00FF10ABCDEF0123",
        "00ff10abcdef012g",
        "00ff10abcdef012 ",
    ] {
        assert_eq!(
            TokenId::parse(refused),
            Err(TokenOptionError::IdForm),
            "{refused:?}"
        );
    }
}

#[test]
fn the_id_of_a_hash_is_its_first_eight_bytes() {
    let hash = AdmissionTokenHash::from_stored(&(0..32).collect::<Vec<u8>>()).unwrap();
    assert_eq!(TokenId::of(&hash).to_string(), "0001020304050607");
}

#[test]
fn a_token_id_shows_its_digits_in_debug_and_display() {
    let id = TokenId::parse("00ff10ab20cd30ef").unwrap();
    assert_eq!(id.to_string(), "00ff10ab20cd30ef");
    assert_eq!(format!("{id:?}"), "TokenId(00ff10ab20cd30ef)");
}
