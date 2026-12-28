// SPDX-License-Identifier: AGPL-3.0-only
//! What the secret-class types of the channel implement: no `Debug`, `Display` or serde trait, so
//! no log line prints a plaintext and no serializer writes one (ADR 0028 section 2.9).
//! `wire_secret!` already refuses `Debug` and `Display` when the crate compiles; `Serialize` cannot
//! be named in product code, so it is asserted here, next to the other two.

use std::fmt::{Debug, Display};

use pigeon_core::history::retention::RetentionSetting;
use pigeon_store::outbox::{NewUnsentText, UnsentOfAccount, UnsentText as StoreUnsentText};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    ContactDeviceChange, DeliveryState, InboxOutcome, KeptText, MessageId, MessageRequestText,
    MessageRequestTexts, NameKey, NoticeAnswer, OwnDeviceRow, ResendReport,
    error::SdkError,
    handle::{
        AccountsWithUnsent, ContactListCursor, ContactListPage, ContactListPageSize, ContactNames,
        ContactRow, ContactTrustState, ConversationListCursor, ConversationListPageSize,
        ConversationPage, ConversationRow, DeletedMessageRequests, GatePassword, HandleError,
        HistoryMessage, HistoryPage, LinkingCodeText, LocalName, MessagePlace,
        MessageRequestCursor, MessageRequestName, MessageRequestPage, MessageRequestPageSize,
        MessageRequestRow, NewPassword, OutgoingText, OwnDeviceChange, OwnDeviceChangeId,
        PaperSeedCheck, PreviewLength, StoredUnsentText, ToSendPage, ToSendRow, TypedSafetyNumber,
        TypedSafetyNumberError, TypedSeed, TypedSeedError, UnsentTextList,
        typed_text::bounded_wiping_copy,
    },
    linking_code::MAX_CODE_INPUT_BYTES,
    profile::HistoryUsage,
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
fn an_unsent_text_and_the_lists_that_hold_or_name_one_are_not_debug_display_or_serde() {
    assert!(!implements!(StoredUnsentText: Debug));
    assert!(!implements!(StoredUnsentText: Display));
    assert!(!implements!(StoredUnsentText: Serialize));
    assert!(!implements!(StoredUnsentText: DeserializeOwned));
    assert!(!implements!(StoredUnsentText: Clone));
    assert!(!implements!(UnsentTextList: Debug));
    assert!(!implements!(UnsentTextList: Display));
    assert!(!implements!(UnsentTextList: Serialize));
    assert!(!implements!(UnsentTextList: DeserializeOwned));
    assert!(!implements!(AccountsWithUnsent: Debug));
    assert!(!implements!(AccountsWithUnsent: Display));
    assert!(!implements!(AccountsWithUnsent: Serialize));
    assert!(!implements!(AccountsWithUnsent: DeserializeOwned));
    // The types of the store that carry the text to and from these.
    assert!(!implements!(NewUnsentText<'static>: Debug));
    assert!(!implements!(NewUnsentText<'static>: Display));
    assert!(!implements!(NewUnsentText<'static>: Serialize));
    assert!(!implements!(StoreUnsentText: Debug));
    assert!(!implements!(StoreUnsentText: Display));
    assert!(!implements!(StoreUnsentText: Serialize));
    assert!(!implements!(StoreUnsentText: Clone));
    assert!(!implements!(UnsentOfAccount: Debug));
    assert!(!implements!(UnsentOfAccount: Display));
    assert!(!implements!(UnsentOfAccount: Serialize));
}

#[test]
fn a_local_name_is_not_debug_display_or_serde() {
    assert!(!implements!(LocalName: Debug));
    assert!(!implements!(LocalName: Display));
    assert!(!implements!(LocalName: Serialize));
    assert!(!implements!(LocalName: DeserializeOwned));
}

#[test]
fn a_row_of_an_own_device_is_not_debug_display_or_serde() {
    assert!(!implements!(OwnDeviceRow: Debug));
    assert!(!implements!(OwnDeviceRow: Display));
    assert!(!implements!(OwnDeviceRow: Serialize));
    assert!(!implements!(OwnDeviceRow: DeserializeOwned));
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
fn a_new_password_is_not_debug_display_clone_or_serde() {
    assert!(!implements!(NewPassword: Debug));
    assert!(!implements!(NewPassword: Display));
    assert!(!implements!(NewPassword: Clone));
    assert!(!implements!(NewPassword: Serialize));
    assert!(!implements!(NewPassword: DeserializeOwned));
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
fn a_typed_text_is_copied_as_typed_into_a_buffer_of_its_exact_size() {
    let copy = bounded_wiping_copy("12345 67890").unwrap();

    assert_eq!(copy.as_str(), "12345 67890");
    assert_eq!(copy.capacity(), "12345 67890".len());
}

#[test]
fn a_typed_text_is_copied_up_to_the_code_input_bound_and_refused_above_it() {
    let at_bound = "1".repeat(MAX_CODE_INPUT_BYTES);
    let above = "1".repeat(MAX_CODE_INPUT_BYTES + 1);

    assert_eq!(
        bounded_wiping_copy(&at_bound).unwrap().len(),
        MAX_CODE_INPUT_BYTES
    );
    assert!(bounded_wiping_copy(&above).is_none());
}

#[test]
fn a_typed_safety_number_is_refused_above_the_code_input_bound() {
    let at_bound = "1".repeat(MAX_CODE_INPUT_BYTES);
    let above = "1".repeat(MAX_CODE_INPUT_BYTES + 1);

    assert_eq!(
        TypedSafetyNumber::new(&at_bound).unwrap().as_str(),
        at_bound
    );
    assert_eq!(
        TypedSafetyNumber::new(&above).err(),
        Some(TypedSafetyNumberError::TooLong)
    );
}

#[test]
fn a_typed_seed_is_not_debug_display_clone_or_serde() {
    assert!(!implements!(TypedSeed: Debug));
    assert!(!implements!(TypedSeed: Display));
    assert!(!implements!(TypedSeed: Clone));
    assert!(!implements!(TypedSeed: Serialize));
    assert!(!implements!(TypedSeed: DeserializeOwned));
}

#[test]
fn a_typed_seed_is_refused_above_the_code_input_bound() {
    let at_bound = "a".repeat(MAX_CODE_INPUT_BYTES);
    let above = "a".repeat(MAX_CODE_INPUT_BYTES + 1);

    assert_eq!(
        TypedSeed::new(&at_bound).unwrap().into_text().as_str(),
        at_bound
    );
    assert_eq!(TypedSeed::new(&above).err(), Some(TypedSeedError::TooLong));
}

#[test]
fn the_paper_copy_answer_is_public_data_with_debug_and_no_serde() {
    assert!(implements!(PaperSeedCheck: Debug));
    assert!(!implements!(PaperSeedCheck: Serialize));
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
fn the_place_of_a_message_is_public_data_with_debug_and_no_serde() {
    assert!(implements!(MessagePlace: Debug));
    assert!(!implements!(MessagePlace: Serialize));
    assert!(!implements!(MessagePlace: DeserializeOwned));
}

#[test]
fn the_history_usage_is_public_data_with_debug_and_no_serde() {
    assert!(implements!(HistoryUsage: Debug));
    assert!(!implements!(HistoryUsage: Serialize));
}

#[test]
fn the_retention_setting_is_public_data_with_debug_and_no_serde() {
    assert!(implements!(RetentionSetting: Debug));
    assert!(!implements!(RetentionSetting: Serialize));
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
fn the_names_of_all_contacts_and_the_key_of_a_name_are_not_debug_display_clone_or_serde() {
    assert!(!implements!(ContactNames: Debug));
    assert!(!implements!(ContactNames: Display));
    assert!(!implements!(ContactNames: Clone));
    assert!(!implements!(ContactNames: Serialize));
    assert!(!implements!(ContactNames: DeserializeOwned));
    assert!(!implements!(NameKey: Debug));
    assert!(!implements!(NameKey: Display));
    assert!(!implements!(NameKey: Clone));
    assert!(!implements!(NameKey: Serialize));
    assert!(!implements!(NameKey: DeserializeOwned));
}

#[test]
fn a_message_request_page_name_and_row_are_not_debug_display_clone_or_serde() {
    assert!(!implements!(MessageRequestPage: Debug));
    assert!(!implements!(MessageRequestPage: Display));
    assert!(!implements!(MessageRequestPage: Clone));
    assert!(!implements!(MessageRequestPage: Serialize));
    assert!(!implements!(MessageRequestPage: DeserializeOwned));
    assert!(!implements!(MessageRequestName: Debug));
    assert!(!implements!(MessageRequestName: Display));
    assert!(!implements!(MessageRequestName: Clone));
    assert!(!implements!(MessageRequestName: Serialize));
    assert!(!implements!(MessageRequestName: DeserializeOwned));
    assert!(!implements!(MessageRequestRow: Debug));
    assert!(!implements!(MessageRequestRow: Display));
    assert!(!implements!(MessageRequestRow: Clone));
    assert!(!implements!(MessageRequestRow: Serialize));
    assert!(!implements!(MessageRequestRow: DeserializeOwned));
}

#[test]
fn the_texts_of_a_message_request_are_not_debug_display_clone_or_serde() {
    assert!(!implements!(MessageRequestTexts: Debug));
    assert!(!implements!(MessageRequestTexts: Display));
    assert!(!implements!(MessageRequestTexts: Clone));
    assert!(!implements!(MessageRequestTexts: Serialize));
    assert!(!implements!(MessageRequestTexts: DeserializeOwned));
    assert!(!implements!(MessageRequestText: Debug));
    assert!(!implements!(MessageRequestText: Display));
    assert!(!implements!(MessageRequestText: Clone));
    assert!(!implements!(MessageRequestText: Serialize));
    assert!(!implements!(MessageRequestText: DeserializeOwned));
}

#[test]
fn a_page_and_a_row_of_the_contacts_to_send_to_are_not_debug_display_clone_or_serde() {
    assert!(!implements!(ToSendPage: Debug));
    assert!(!implements!(ToSendPage: Display));
    assert!(!implements!(ToSendPage: Clone));
    assert!(!implements!(ToSendPage: Serialize));
    assert!(!implements!(ToSendPage: DeserializeOwned));
    assert!(!implements!(ToSendRow: Debug));
    assert!(!implements!(ToSendRow: Display));
    assert!(!implements!(ToSendRow: Clone));
    assert!(!implements!(ToSendRow: Serialize));
    assert!(!implements!(ToSendRow: DeserializeOwned));
}

#[test]
fn the_cursor_the_page_size_and_the_counts_of_the_message_requests_are_public_data_with_no_serde() {
    assert!(implements!(MessageRequestCursor: Debug));
    assert!(!implements!(MessageRequestCursor: Serialize));
    assert!(implements!(MessageRequestPageSize: Debug));
    assert!(!implements!(MessageRequestPageSize: Serialize));
    assert!(implements!(DeletedMessageRequests: Debug));
    assert!(!implements!(DeletedMessageRequests: Serialize));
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
    assert!(implements!(KeptText: Debug));
    assert!(!implements!(KeptText: Serialize));
}

#[test]
fn the_answer_of_a_contact_delete_is_public_data_with_debug_and_no_serde() {
    // The delete answers with no value; its refusals name no account, key or row.
    assert!(implements!(SdkError: Debug));
    assert!(!implements!(SdkError: Serialize));
    assert!(implements!(HandleError: Debug));
    assert!(!implements!(HandleError: Serialize));
    assert!(!implements!(HandleError: DeserializeOwned));
}

#[test]
fn a_conversation_page_and_row_are_not_debug_display_clone_or_serde() {
    assert!(!implements!(ConversationPage: Debug));
    assert!(!implements!(ConversationPage: Display));
    assert!(!implements!(ConversationPage: Clone));
    assert!(!implements!(ConversationPage: Serialize));
    assert!(!implements!(ConversationPage: DeserializeOwned));
    assert!(!implements!(ConversationRow: Debug));
    assert!(!implements!(ConversationRow: Display));
    assert!(!implements!(ConversationRow: Clone));
    assert!(!implements!(ConversationRow: Serialize));
    assert!(!implements!(ConversationRow: DeserializeOwned));
}

#[test]
fn the_cursor_the_page_size_and_the_preview_length_of_the_conversations_are_public_data() {
    assert!(implements!(ConversationListCursor: Debug));
    assert!(!implements!(ConversationListCursor: Serialize));
    assert!(implements!(ConversationListPageSize: Debug));
    assert!(!implements!(ConversationListPageSize: Serialize));
    assert!(implements!(PreviewLength: Debug));
    assert!(!implements!(PreviewLength: Serialize));
}

#[test]
fn the_line_about_the_devices_of_a_contact_is_public_data_that_is_never_copied() {
    assert!(implements!(ContactDeviceChange: Debug));
    assert!(!implements!(ContactDeviceChange: Serialize));
    assert!(!implements!(ContactDeviceChange: DeserializeOwned));
    assert!(
        !implements!(ContactDeviceChange: Clone),
        "one list gives one acknowledgement"
    );
}

#[test]
fn the_own_device_notice_types_are_public_data_with_debug_and_no_serde() {
    assert!(implements!(OwnDeviceChange: Debug));
    assert!(!implements!(OwnDeviceChange: Serialize));
    assert!(!implements!(OwnDeviceChange: DeserializeOwned));
    assert!(implements!(OwnDeviceChangeId: Debug));
    assert!(!implements!(OwnDeviceChangeId: Serialize));
    assert!(!implements!(OwnDeviceChangeId: DeserializeOwned));
    assert!(implements!(NoticeAnswer: Debug));
    assert!(!implements!(NoticeAnswer: Serialize));
}
