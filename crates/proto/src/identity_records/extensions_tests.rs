// SPDX-License-Identifier: AGPL-3.0-only
//! The parts and the `Debug` form of an extension, and the writer
//! carry-forward of spec §3.10.3 for each record kind.

use super::super::{DeviceList, IdentityDoc, IdentityRecordFields, Profile};
use super::{Extension, RecordExtras};

fn extension(extension_type: u32, critical: bool, value: &[u8]) -> Extension {
    Extension::new(extension_type, critical, value.to_vec()).expect("valid extension")
}

/// Unknown capabilities, an unknown non-critical extension and an unknown
/// critical one (a value only a writer's own extras can hold: a reader refuses
/// it before it is verified).
fn replaced() -> RecordExtras {
    RecordExtras::new(
        vec![3, 70_000],
        vec![
            extension(5, false, b"op\x00\xff"),
            extension(9, true, b"must know"),
            extension(12, false, b""),
        ],
    )
    .expect("valid extras")
}

#[test]
fn a_writer_carries_every_unknown_capability_and_non_critical_extension_byte_exact() {
    let expected = RecordExtras::new(
        vec![3, 70_000],
        vec![
            extension(5, false, b"op\x00\xff"),
            extension(12, false, b""),
        ],
    )
    .expect("valid extras");
    assert_eq!(IdentityDoc::carried_from(&replaced()), expected);
    assert_eq!(DeviceList::carried_from(&replaced()), expected);
    assert_eq!(Profile::carried_from(&replaced()), expected);
}

#[test]
fn nothing_is_carried_from_empty_extras() {
    assert_eq!(
        IdentityDoc::carried_from(&RecordExtras::empty()),
        RecordExtras::empty()
    );
    assert_eq!(
        DeviceList::carried_from(&RecordExtras::default()),
        RecordExtras::empty()
    );
}

#[test]
fn an_extension_returns_the_parts_it_was_built_from() {
    let critical = extension(9, true, b"must know");
    assert_eq!(critical.extension_type(), 9);
    assert!(critical.is_critical());
    assert_eq!(critical.value(), b"must know");
    assert!(!extension(5, false, b"op").is_critical());
}

#[test]
fn the_debug_form_of_extras_shows_ids_types_flags_and_lengths_never_a_value_byte() {
    let printed = format!("{:?}", replaced());
    assert!(printed.contains("capabilities: [3, 70000]"), "{printed}");
    assert!(
        printed.contains("Extension { type: 9, critical: true, value_len: 9 }"),
        "{printed}"
    );
    assert!(
        printed.contains("type: 12, critical: false, value_len: 0"),
        "{printed}"
    );
    assert!(!printed.contains("must"), "{printed}");
    assert!(!printed.contains("111, 112"), "{printed}"); // "op", in decimal
}
