// SPDX-License-Identifier: AGPL-3.0-only
//! What the secret-class types of the channel implement: no `Debug`, `Display` or serde trait, so
//! no log line prints a plaintext and no serializer writes one (ADR 0028 section 2.9).
//! `wire_secret!` already refuses `Debug` and `Display` when the crate compiles; `Serialize` cannot
//! be named in product code, so it is asserted here, next to the other two.

use std::fmt::{Debug, Display};

use serde::{Serialize, de::DeserializeOwned};

use crate::{
    DeliveryState, InboxOutcome, MessageId, ResendReport,
    handle::{
        ContactListCursor, ContactListPage, ContactListPageSize, ContactRow, ContactTrustState,
        GatePassword, HistoryMessage, HistoryPage, LinkingCodeText, OutgoingText,
        TypedSafetyNumber,
    },
    test_type_probes::implements,
};

#[test]
fn the_probe_tells_a_type_that_implements_the_four_traits_from_one_that_does_not() {
    assert!(implements!(Vec<u8>: Debug));
    assert!(implements!(Vec<u8>: Serialize));
    assert!(implements!(Vec<u8>: DeserializeOwned));
    assert!(implements!(String: Display));
}

#[test]
fn an_outgoing_text_is_not_debug_display_or_serde() {
    assert!(!implements!(OutgoingText: Debug));
    assert!(!implements!(OutgoingText: Display));
    assert!(!implements!(OutgoingText: Serialize));
    assert!(!implements!(OutgoingText: DeserializeOwned));
}

#[test]
fn an_inbox_outcome_is_not_debug_display_or_serde() {
    assert!(!implements!(InboxOutcome: Debug));
    assert!(!implements!(InboxOutcome: Display));
    assert!(!implements!(InboxOutcome: Serialize));
    assert!(!implements!(InboxOutcome: DeserializeOwned));
}

#[test]
fn a_gate_password_is_not_debug_display_clone_or_serde() {
    assert!(!implements!(GatePassword: Debug));
    assert!(!implements!(GatePassword: Display));
    assert!(!implements!(GatePassword: Clone));
    assert!(!implements!(GatePassword: Serialize));
    assert!(!implements!(GatePassword: DeserializeOwned));
}

#[test]
fn a_linking_code_text_is_not_debug_display_clone_or_serde() {
    assert!(!implements!(LinkingCodeText: Debug));
    assert!(!implements!(LinkingCodeText: Display));
    assert!(!implements!(LinkingCodeText: Clone));
    assert!(!implements!(LinkingCodeText: Serialize));
    assert!(!implements!(LinkingCodeText: DeserializeOwned));
}

#[test]
fn a_typed_safety_number_is_not_debug_display_clone_or_serde() {
    assert!(!implements!(TypedSafetyNumber: Debug));
    assert!(!implements!(TypedSafetyNumber: Display));
    assert!(!implements!(TypedSafetyNumber: Clone));
    assert!(!implements!(TypedSafetyNumber: Serialize));
    assert!(!implements!(TypedSafetyNumber: DeserializeOwned));
}

#[test]
fn a_typed_safety_number_keeps_the_text_as_typed_in_a_buffer_of_its_exact_size() {
    let typed = TypedSafetyNumber::new("12345 67890");

    assert_eq!(typed.as_str(), "12345 67890");
    assert_eq!(typed.capacity(), "12345 67890".len());
}

#[test]
fn a_history_page_and_a_history_message_are_not_debug_display_clone_or_serde() {
    assert!(!implements!(HistoryPage: Debug));
    assert!(!implements!(HistoryPage: Display));
    assert!(!implements!(HistoryPage: Clone));
    assert!(!implements!(HistoryPage: Serialize));
    assert!(!implements!(HistoryPage: DeserializeOwned));
    assert!(!implements!(HistoryMessage: Debug));
    assert!(!implements!(HistoryMessage: Display));
    assert!(!implements!(HistoryMessage: Clone));
    assert!(!implements!(HistoryMessage: Serialize));
    assert!(!implements!(HistoryMessage: DeserializeOwned));
}

#[test]
fn a_contact_list_page_and_a_contact_row_are_not_debug_display_clone_or_serde() {
    assert!(!implements!(ContactListPage: Debug));
    assert!(!implements!(ContactListPage: Display));
    assert!(!implements!(ContactListPage: Clone));
    assert!(!implements!(ContactListPage: Serialize));
    assert!(!implements!(ContactListPage: DeserializeOwned));
    assert!(!implements!(ContactRow: Debug));
    assert!(!implements!(ContactRow: Display));
    assert!(!implements!(ContactRow: Clone));
    assert!(!implements!(ContactRow: Serialize));
    assert!(!implements!(ContactRow: DeserializeOwned));
}

#[test]
fn the_cursor_the_page_size_and_the_trust_state_of_a_contact_list_are_public_data_with_no_serde() {
    assert!(implements!(ContactListCursor: Debug));
    assert!(!implements!(ContactListCursor: Serialize));
    assert!(implements!(ContactListPageSize: Debug));
    assert!(!implements!(ContactListPageSize: Serialize));
    assert!(implements!(ContactTrustState: Debug));
    assert!(!implements!(ContactTrustState: Serialize));
}

#[test]
fn the_outbox_answers_are_public_data_with_debug_and_no_serde() {
    assert!(implements!(DeliveryState: Debug));
    assert!(!implements!(DeliveryState: Serialize));
    assert!(implements!(MessageId: Debug));
    assert!(!implements!(MessageId: Serialize));
    assert!(implements!(ResendReport: Debug));
    assert!(!implements!(ResendReport: Serialize));
}
