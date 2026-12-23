// SPDX-License-Identifier: AGPL-3.0-only
//! The ranges and the relation of the two bounds, the charge of a row and the verdict of
//! [`admit`] at each bound minus one, at the bound and one above it.

use super::charge::{
    MAX_SEND_DEVICES, POINTER_ENTRY_BYTES, POINTER_FIXED_BYTES, ROW_OVERHEAD, Room, Scope, Usage,
    admit, admit_rows, pointer_charge, row_charge, sent_row_bytes,
};
use super::settings::{
    HistorySettings, HistorySettingsError, HistoryValue, HistoryValues, MAX_CONVERSATION_BYTES,
    MAX_PROFILE_BYTES, MIN_CONVERSATION_BYTES, MIN_PROFILE_BYTES,
};
use crate::seen_messages::TOTAL_CAP;

const MIB: u64 = 1024 * 1024;

fn settings(
    profile_bytes: u64,
    conversation_bytes: u64,
) -> Result<HistorySettings, HistorySettingsError> {
    HistorySettings::new(HistoryValues {
        profile_bytes,
        conversation_bytes,
    })
}

fn out_of_range(which: HistoryValue) -> Result<HistorySettings, HistorySettingsError> {
    Err(HistorySettingsError::OutOfRange(which))
}

#[test]
fn the_defaults_are_64_and_32_mebibytes_and_pass_the_checks() {
    let defaults = HistorySettings::default();
    assert_eq!(defaults.profile_bytes(), 64 * MIB);
    assert_eq!(defaults.conversation_bytes(), 32 * MIB);
    assert_eq!(HistorySettings::new(HistoryValues::default()), Ok(defaults));
    assert_eq!(settings(64 * MIB, 32 * MIB), Ok(defaults));
}

#[test]
fn the_range_ends_of_the_profile_bound_are_4_and_64_mebibytes() {
    assert_eq!((MIN_PROFILE_BYTES, MAX_PROFILE_BYTES), (4 * MIB, 64 * MIB));
    let conversation = MIN_CONVERSATION_BYTES;
    assert_eq!(
        settings(MIN_PROFILE_BYTES - 1, conversation),
        out_of_range(HistoryValue::ProfileBytes)
    );
    assert!(settings(MIN_PROFILE_BYTES, conversation).is_ok());
    assert!(settings(MAX_PROFILE_BYTES, conversation).is_ok());
    assert_eq!(
        settings(MAX_PROFILE_BYTES + 1, conversation),
        out_of_range(HistoryValue::ProfileBytes)
    );
}

#[test]
fn the_range_ends_of_the_conversation_bound_are_1_and_32_mebibytes() {
    assert_eq!(
        (MIN_CONVERSATION_BYTES, MAX_CONVERSATION_BYTES),
        (MIB, 32 * MIB)
    );
    assert_eq!(
        settings(MAX_PROFILE_BYTES, MIN_CONVERSATION_BYTES - 1),
        out_of_range(HistoryValue::ConversationBytes)
    );
    assert!(settings(MAX_PROFILE_BYTES, MIN_CONVERSATION_BYTES).is_ok());
    assert!(settings(MAX_PROFILE_BYTES, MAX_CONVERSATION_BYTES).is_ok());
    assert_eq!(
        settings(MAX_PROFILE_BYTES, MAX_CONVERSATION_BYTES + 1),
        out_of_range(HistoryValue::ConversationBytes)
    );
}

#[test]
fn a_conversation_bound_at_half_the_profile_bound_is_accepted_and_one_byte_more_is_refused() {
    for profile in [MIN_PROFILE_BYTES, 10 * MIB, 11 * MIB + 1] {
        assert!(settings(profile, profile / 2).is_ok(), "profile {profile}");
        assert_eq!(
            settings(profile, profile / 2 + 1),
            Err(HistorySettingsError::ConversationAboveHalfProfile),
            "profile {profile}"
        );
    }
}

#[test]
fn a_range_error_is_reported_before_the_relation_and_the_profile_before_the_conversation() {
    assert_eq!(
        settings(MAX_PROFILE_BYTES, MAX_CONVERSATION_BYTES + 1),
        out_of_range(HistoryValue::ConversationBytes)
    );
    assert_eq!(
        settings(MIN_PROFILE_BYTES - 1, MAX_CONVERSATION_BYTES + 1),
        out_of_range(HistoryValue::ProfileBytes)
    );
}

#[test]
fn the_overhead_is_1024_and_a_row_is_charged_its_value_plus_it() {
    assert_eq!(ROW_OVERHEAD, 1024);
    // A one-byte text is a 11-byte value (10 header bytes), the largest text a 258 001-byte one.
    assert_eq!(row_charge(11), 1_035);
    assert_eq!(row_charge(258_001), 259_025);
    assert_eq!(row_charge(u64::MAX), u64::MAX);
}

#[test]
fn usage_charges_the_value_bytes_plus_the_overhead_of_every_row() {
    assert_eq!(Usage::default().charged(), 0);
    let usage = Usage::new(3, 1_000);
    assert_eq!((usage.rows(), usage.value_bytes()), (3, 1_000));
    assert_eq!(usage.charged(), 1_000 + 3 * 1024);
    assert_eq!(Usage::new(u64::MAX, u64::MAX).charged(), u64::MAX);
}

#[test]
fn one_more_row_adds_one_row_and_its_value_and_a_count_that_would_overflow_gives_none() {
    assert_eq!(
        Usage::new(3, 1_000).with_row(11),
        Some(Usage::new(4, 1_011))
    );
    assert_eq!(Usage::default().with_row(11), Some(Usage::new(1, 11)));
    assert_eq!(Usage::new(u64::MAX, 0).with_row(5), None);
    assert_eq!(Usage::new(1, u64::MAX).with_row(5), None);
    assert_eq!(
        Usage::new(1, u64::MAX - 5).with_row(5),
        Some(Usage::new(2, u64::MAX))
    );
}

/// A usage of one row that is charged `charged` bytes in all.
fn charged(charged: u64) -> Usage {
    Usage::new(1, charged - ROW_OVERHEAD)
}

#[test]
fn the_profile_bound_with_the_smallest_row_fits_the_total_cap_of_the_seen_set() {
    // A received row of one byte: a 26 byte header, the text and the overhead.
    const SMALLEST_ROW_CHARGE: u64 = 27 + ROW_OVERHEAD;
    assert_eq!(MAX_PROFILE_BYTES / SMALLEST_ROW_CHARGE, 63_852);
    const { assert!(TOTAL_CAP as u64 >= MAX_PROFILE_BYTES / SMALLEST_ROW_CHARGE) };
}

#[test]
fn a_row_that_brings_the_conversation_to_its_bound_minus_one_or_to_it_fits_and_one_more_does_not() {
    let settings = HistorySettings::default();
    let bound = settings.conversation_bytes();
    let row = 5_000;
    let empty = Usage::default();
    for (before, expected) in [
        (bound - row_charge(row) - 1, Room::Fits),
        (bound - row_charge(row), Room::Fits),
        (bound - row_charge(row) + 1, Room::Full(Scope::Conversation)),
    ] {
        assert_eq!(admit(&settings, charged(before), empty, row), expected);
    }
}

#[test]
fn a_row_that_brings_the_profile_to_its_bound_minus_one_or_to_it_fits_and_one_more_does_not() {
    let settings = HistorySettings::default();
    let bound = settings.profile_bytes();
    let row = 5_000;
    let empty = Usage::default();
    for (before, expected) in [
        (bound - row_charge(row) - 1, Room::Fits),
        (bound - row_charge(row), Room::Fits),
        (bound - row_charge(row) + 1, Room::Full(Scope::Profile)),
    ] {
        assert_eq!(admit(&settings, empty, charged(before), row), expected);
    }
}

#[test]
fn rows_that_go_in_together_are_charged_each_one_and_fit_up_to_the_bound() {
    let settings = HistorySettings::default();
    let added = Usage::new(3, 9_000);
    let charge = 9_000 + 3 * ROW_OVERHEAD;
    let empty = Usage::default();
    let (conversation, profile) = (settings.conversation_bytes(), settings.profile_bytes());

    assert_eq!(
        admit_rows(&settings, charged(conversation - charge), empty, added),
        Room::Fits
    );
    assert_eq!(
        admit_rows(&settings, charged(conversation - charge + 1), empty, added),
        Room::Full(Scope::Conversation)
    );
    assert_eq!(
        admit_rows(&settings, empty, charged(profile - charge), added),
        Room::Fits
    );
    assert_eq!(
        admit_rows(&settings, empty, charged(profile - charge + 1), added),
        Room::Full(Scope::Profile)
    );
}

#[test]
fn a_full_conversation_is_named_before_a_full_profile() {
    let settings = HistorySettings::default();
    let full = charged(settings.profile_bytes());
    assert_eq!(
        admit(&settings, full, full, 11),
        Room::Full(Scope::Conversation)
    );
}

#[test]
fn a_usage_whose_sum_overflows_is_full_and_never_fits() {
    let settings = HistorySettings::default();
    let huge = Usage::new(u64::MAX, u64::MAX);
    assert_eq!(
        admit(&settings, huge, Usage::default(), 11),
        Room::Full(Scope::Conversation)
    );
    assert_eq!(
        admit(&settings, Usage::default(), huge, 11),
        Room::Full(Scope::Profile)
    );
    assert_eq!(
        admit(&settings, Usage::default(), Usage::default(), u64::MAX),
        Room::Full(Scope::Conversation)
    );
}

#[test]
fn the_pointer_of_a_sent_row_is_43_bytes_and_17_for_each_device_and_a_row_of_its_own() {
    assert_eq!((POINTER_FIXED_BYTES, POINTER_ENTRY_BYTES), (43, 17));
    assert_eq!(pointer_charge(1), 1024 + 43 + 17);
    assert_eq!(pointer_charge(3), 1024 + 43 + 51);
    assert_eq!(pointer_charge(MAX_SEND_DEVICES), 1024 + 43 + 17 * 127);
    assert_eq!(pointer_charge(u64::MAX), u64::MAX);
}

#[test]
fn a_sent_row_adds_its_value_and_its_pointer_and_a_received_row_only_its_value() {
    assert_eq!(sent_row_bytes(100, 2), 100 + pointer_charge(2));
    assert_eq!(sent_row_bytes(258_017, 127), 261_243);
    assert_eq!(sent_row_bytes(u64::MAX, 1), u64::MAX);
}
