// SPDX-License-Identifier: AGPL-3.0-only
//! The size budget of spec §3.10.3: the compile-time bounds have the values the
//! spec states, so a changed term of one of them fails a test, not only the
//! build when the bound outgrows `MAX_RECORD_BYTES`.

use super::{
    DEVICE_ENTRY_ENCODED, EXTRAS_ENCODED, MAX_DEVICE_LIST_ENCODED, MAX_IDENTITY_DOC_ENCODED,
    MAX_PROFILE_ENCODED,
};

#[test]
fn the_extras_budget_is_the_spec_value() {
    // `format` 12, the capabilities 172, the extensions 4 480.
    assert_eq!(EXTRAS_ENCODED, 12 + 172 + 4_480);
    assert_eq!(EXTRAS_ENCODED, 4_664);
}

#[test]
fn every_record_bound_is_the_spec_value() {
    assert_eq!(MAX_IDENTITY_DOC_ENCODED, 29_172);
    // 46 767 before the bio, plus 760 bio bytes and 12 bytes of framing.
    assert_eq!(MAX_PROFILE_ENCODED, 47_539);
    assert_eq!(MAX_DEVICE_LIST_ENCODED, 62_707);
}

#[test]
fn the_device_entry_bound_is_the_spec_value() {
    assert_eq!(DEVICE_ENTRY_ENCODED, 52);
}
