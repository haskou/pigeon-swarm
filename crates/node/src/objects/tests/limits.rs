// SPDX-License-Identifier: AGPL-3.0-only
//! What an object counts, and the cap on the sum.

use super::*;

/// The least cap, 1 MiB, and an object of 16 blocks that fills it to the last byte.
const CAP: u64 = 1_048_576;
const FULL: usize = 1_046_528;

/// Asserts that `refused` leaves `free` bytes to an object of `needed` and that nothing was read.
fn assert_over_cap(
    refused: &Result<StoredObject, ImportError>,
    source: &Source<'_>,
    (needed, free): (u64, u64),
) {
    let Err(ImportError::OverCap {
        needed: found,
        free: left,
    }) = refused
    else {
        panic!("not refused by the cap: {refused:?}");
    };
    assert_eq!((*found, *left), (needed, free));
    assert_eq!(source.reads, 0, "the source was read");
}

#[test]
fn one_byte_over_the_cap_is_refused_before_a_block_is_copied() {
    let place = Place::new();
    let object = pattern(FULL + 1);

    let mut source = Source::new(&object[..]);
    let refused = place.import_as(&public(), CAP, &mut source, object.len() as u64);
    assert_over_cap(&refused, &source, (CAP + 1, CAP));
    place.assert_empty("one byte over the cap");

    let held = place.import(CAP, &object[..FULL]).unwrap();
    assert_eq!((held.object_len, held.stored_bytes), (FULL as u64, CAP));
    assert_eq!(place.store.used_bytes().unwrap(), CAP);
    place.assert_whole(&object[..FULL]);
}

/// The cap is one number for the whole node.
#[test]
fn the_objects_of_every_network_count_together() {
    let place = Place::new();
    let object = pattern(FULL);
    let held = place.import(CAP, &object).unwrap();
    assert_eq!(held.stored_bytes, CAP);

    let mut source = Source::new(&b"a"[..]);
    let refused = place.import_as(&private(), CAP, &mut source, 1);
    assert_over_cap(&refused, &source, (1, 0));

    assert!(place.store.remove(&public(), &held.root).unwrap());
    let other = place.import_as(&private(), CAP, &mut source, 1).unwrap();
    assert_eq!(other.stored_bytes, 1);
}

/// A cap below the sum takes nothing away, and nothing new.
#[test]
fn a_cap_below_what_is_held_keeps_it_and_takes_nothing_new() {
    let place = Place::new();
    let object = pattern(FULL + 1);
    let held = place.import(WIDE, &object).unwrap();
    assert_eq!(held.stored_bytes, CAP + 1);

    let mut source = Source::new(&b"a"[..]);
    let refused = place.import_as(&public(), CAP, &mut source, 1);
    assert_over_cap(&refused, &source, (1, 0));
    assert_eq!(place.store.list(&public()).unwrap(), [held]);
    place.assert_whole(&object);
}

#[test]
fn stored_bytes_at_u64_max_are_refused_and_never_wrap() {
    // The largest object in blocks of 64 KiB whose count fits 64 bits.
    const LARGEST: u64 = 18_024_299_552_937_576_447;
    for (object_len, block_size, stored) in [
        (1, BlockSize::MIN, Some(1)),
        (65_536, BlockSize::MIN, Some(65_536)),
        (65_537, BlockSize::MIN, Some(65_601)),
        (131_073, BlockSize::MIN, Some(131_265)),
        (2_621_441, BlockSize::MIN, Some(2_629_313)),
        (786_433, BlockSize::DEFAULT, Some(786_689)),
        (1 << 60, BlockSize::MIN, Some(1_177_691_302_557_384_704)),
        (1 << 60, BlockSize::MAX, Some(1_154_328_879_490_400_256)),
        (LARGEST, BlockSize::MIN, Some(u64::MAX)),
        (LARGEST + 1, BlockSize::MIN, None),
        (u64::MAX, BlockSize::MIN, None),
        (u64::MAX, BlockSize::MAX, None),
    ] {
        assert_eq!(
            stored_bytes(object_len, block_size),
            stored,
            "{object_len} bytes in blocks of {}",
            block_size.bytes()
        );
    }

    let place = Place::new();
    let mut source = Source::new(&b"a"[..]);
    let refused = place.import_as(&public(), 1 << 60, &mut source, u64::MAX);
    assert!(matches!(refused, Err(ImportError::TooLong)), "{refused:?}");
    let refused = place.import_as(&public(), 1 << 60, &mut source, LARGEST);
    assert_over_cap(&refused, &source, (u64::MAX, 1 << 60));
    place.assert_empty("no object of 64 bits fits");
}

/// Two rows whose sum has no number of 64 signed bits, which only a damaged file has.
#[test]
fn a_sum_that_overflows_stores_nothing() {
    let place = Place::new();
    for object in [&b"a"[..], b"b"] {
        let held = place.import(WIDE, object).unwrap();
        assert_eq!(held.root, built(object).0);
    }
    let changed = place
        .raw()
        .execute("UPDATE objects SET stored_bytes = ?1", [i64::MAX])
        .unwrap();
    assert_eq!(changed, 2);

    let mut source = Source::new(&b"c"[..]);
    let refused = place.import_as(&public(), 1 << 60, &mut source, 1);
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(source.reads, 0);
    assert!(place.store.used_bytes().is_err());
}
