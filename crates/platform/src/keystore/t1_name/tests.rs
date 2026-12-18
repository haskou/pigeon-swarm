// SPDX-License-Identifier: AGPL-3.0-only
//! The tests of the T1 name codec: one encoding of a locator, a name and a store tag, and one
//! tag per boot UUID in the case its system writes.

use std::collections::BTreeSet;
use std::time::Duration;

use super::*;

const BOOT_ID: &[u8] = b"0123abcd-4567-89ef-0123-456789abcdef";
const OTHER_BOOT_ID: &[u8] = b"fedcba98-7654-3210-fedc-ba9876543210";

fn boot() -> BootTag {
    BootTag::from_canonical_uuid(BOOT_ID, is_lowercase_hex_digit).expect("a canonical boot id")
}

fn store() -> StoreTag {
    StoreTag::from_attribute(&format!("{}{}", boot().as_str(), stamp_of(4, 5, 6)))
        .expect("a canonical tag")
}

fn canonical() -> Vec<u8> {
    ItemName::from_parts(&boot(), &store(), 1, 2, 3).to_locator()
}

#[test]
fn the_name_has_one_encoding_of_the_new_length() {
    let locator = canonical();
    assert_eq!(NAME_LENGTH, 144);
    assert_eq!(locator.len(), LOCATOR_PREFIX.len() + 144);
    assert_eq!(
        locator,
        [
            b"pigeon-swarm-t1:".as_slice(),
            b"0123abcd456789ef0123456789abcdef",
            b"0123abcd456789ef0123456789abcdef",
            b"0000000000000004",
            b"00000005",
            b"0000000000000006",
            b"0000000000000001",
            b"00000002",
            b"0000000000000003",
        ]
        .concat()
    );
    assert_eq!(
        ItemName::from_locator(&locator).map(|name| name.to_locator()),
        Some(locator.clone())
    );

    let truncated = &locator[..locator.len() - 1];
    let longer = [locator.as_slice(), b"0"].concat();
    let mut upper_hex = locator.clone();
    let last = upper_hex.len() - 1;
    upper_hex[last] = b'A';
    let mut non_hex = locator.clone();
    non_hex[last] = b'g';
    let trailing_nul = [locator.as_slice(), b"\0"].concat();
    let mut non_utf8 = locator.clone();
    non_utf8[last] = 0xff;
    let old_layout = [b"pigeon-swarm-t1:".as_slice(), &[b'0'; 40]].concat();
    let refused: [&[u8]; 9] = [
        b"",
        truncated,
        &longer,
        &upper_hex,
        &non_hex,
        &trailing_nul,
        &non_utf8,
        &old_layout,
        &[b'a'; 4096],
    ];
    for bytes in refused {
        assert_eq!(ItemName::from_locator(bytes), None, "{bytes:?}");
    }
}

#[test]
fn a_name_knows_its_boot_and_its_store() {
    let name = ItemName::from_locator(&canonical()).expect("canonical");
    let other = BootTag::from_canonical_uuid(OTHER_BOOT_ID, is_lowercase_hex_digit)
        .expect("a canonical boot id");
    assert!(name.is_from_boot(&boot()));
    assert!(!name.is_from_boot(&other));
    assert_eq!(name.store_tag(), store());
    let prepared = ItemName::prepared(&other, &store());
    assert!(prepared.is_from_boot(&other));
    assert_eq!(prepared.store_tag(), store());
}

#[test]
fn a_store_tag_has_one_encoding() {
    let tag = store();
    assert_eq!(tag.as_str().len(), 72);
    assert_eq!(StoreTag::from_attribute(tag.as_str()), Some(tag.clone()));
    let text = tag.as_str();
    let upper = text.to_uppercase();
    let short = &text[1..];
    let long = format!("{text}0");
    for refused in [upper.as_str(), short, long.as_str(), "", "pigeon"] {
        assert_eq!(StoreTag::from_attribute(refused), None, "{refused}");
    }
}

#[test]
fn store_tags_order_as_their_numbers() {
    let small = StoreTag::from_attribute(&"0".repeat(72)).expect("canonical");
    let large = StoreTag::from_attribute(&format!("{}1", "0".repeat(71))).expect("canonical");
    assert!(small < large);
    assert_eq!([large, small.clone()].into_iter().min(), Some(small));
}

#[test]
fn item_names_differ_within_a_process_and_parse_as_locators() {
    let names: BTreeSet<String> = (0..1000)
        .map(|_| {
            let name = ItemName::prepared(&boot(), &store());
            let parsed = ItemName::from_locator(&name.to_locator());
            assert_eq!(parsed.as_ref(), Some(&name));
            name.as_str().to_owned()
        })
        .collect();
    assert_eq!(names.len(), 1000);
}

#[test]
fn a_clock_before_the_epoch_still_makes_a_name() {
    let before = UNIX_EPOCH - Duration::from_secs(1);
    assert_eq!(nanos_since_epoch(before), 0);
}

#[test]
fn a_boot_uuid_is_read_only_in_its_canonical_form_and_case() {
    let lower = b"0123abcd-4567-89ef-0123-456789abcdef";
    let upper = b"0123ABCD-4567-89EF-0123-456789ABCDEF";
    let digits = "0123abcd456789ef0123456789abcdef";
    let is_upper = |byte: u8| matches!(byte, b'0'..=b'9' | b'A'..=b'F');
    let from_lower = BootTag::from_canonical_uuid(lower, is_lowercase_hex_digit);
    let from_upper = BootTag::from_canonical_uuid(upper, is_upper);
    assert_eq!(from_lower.as_ref().map(BootTag::as_str), Some(digits));
    assert_eq!(
        from_upper, from_lower,
        "one boot has one tag in either case"
    );
    assert_eq!(BootTag::from_canonical_uuid(lower, is_upper), None);
    assert_eq!(
        BootTag::from_canonical_uuid(upper, is_lowercase_hex_digit),
        None
    );
    // A digit test that admits a non-hex byte still meets the hex check.
    assert_eq!(
        BootTag::from_canonical_uuid(b"0123abcg-4567-89ef-0123-456789abcdef", |_| true),
        None
    );
    let mut mixed = upper.to_vec();
    mixed[0] = b'a';
    mixed[2] = b'2';
    let mut one_lower = upper.to_vec();
    one_lower[35] = b'f';
    let mut hyphen_moved = upper.to_vec();
    hyphen_moved.swap(8, 9);
    let mut no_hyphen = upper.to_vec();
    no_hyphen[13] = b'0';
    let mut non_hex = upper.to_vec();
    non_hex[1] = b'G';
    let refused: [&[u8]; 9] = [
        b"",
        &upper[..35],
        &[upper.as_slice(), b"\0"].concat(),
        &[upper.as_slice(), b"\n"].concat(),
        b"0123ABCD456789EF0123456789ABCDEF",
        &one_lower,
        &hyphen_moved,
        &no_hyphen,
        &non_hex,
    ];
    for uuid in refused {
        assert_eq!(
            BootTag::from_canonical_uuid(uuid, is_upper),
            None,
            "{uuid:?}"
        );
    }
    assert!(BootTag::from_canonical_uuid(&mixed, is_upper).is_none());
}

#[test]
fn the_clock_part_of_a_stamp_counts_nanoseconds_since_1970_and_reads_zero_before() {
    assert_eq!(nanos_since_epoch(UNIX_EPOCH + Duration::from_nanos(5)), 5);
    assert_eq!(nanos_since_epoch(UNIX_EPOCH), 0);
    assert_eq!(nanos_since_epoch(UNIX_EPOCH - Duration::from_secs(1)), 0);
}
