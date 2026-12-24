// SPDX-License-Identifier: AGPL-3.0-only
//! The bounds of the history at the profile: what each store refusal is for a caller, which bound
//! the pre-check of a send names, and what the usage says. The rules of the bounds are in
//! `pigeon-core` and their enforcement in `pigeon-store`.

use pigeon_core::history::{
    charge::Scope,
    settings::{HistorySettings, HistoryValues},
};
use pigeon_crypto::{account::AccountId as CryptoAccountId, mothers};
use pigeon_proto::payload_envelope::MAX_TEXT_BYTES;
use pigeon_store::error::{HistoryError, StoreError};

use crate::{
    Profile,
    error::SdkError,
    identifiers::AccountId as SdkAccountId,
    profile::{HistoryWriteError, environment::ProfileEnvironment},
};

const MIB: u64 = 1024 * 1024;

/// How many of the longest texts take more than 4 MiB of one conversation.
const LONG_ROWS: usize = 70;

fn account_a() -> CryptoAccountId {
    *mothers::account_keys_a().unwrap().account_id()
}

fn account_b() -> CryptoAccountId {
    *mothers::account_keys_b().unwrap().account_id()
}

fn profile_in(folder: &tempfile::TempDir) -> Profile {
    Profile::open_or_create_in(
        &folder.path().join("profile.db"),
        b"history bound test password",
        mothers::provisioning_a(),
        &ProfileEnvironment::for_open(),
    )
    .unwrap()
}

fn bounds(profile_bytes: u64, conversation_bytes: u64) -> HistorySettings {
    HistorySettings::new(HistoryValues {
        profile_bytes,
        conversation_bytes,
    })
    .unwrap()
}

#[test]
fn a_store_refusal_at_a_bound_is_the_error_of_its_scope_and_never_unavailable() {
    let refused =
        |scope| HistoryWriteError::from(StoreError::History(HistoryError::HistoryFull(scope)));

    assert_eq!(
        refused(Scope::Conversation),
        HistoryWriteError::ConversationFull
    );
    assert_eq!(refused(Scope::Profile), HistoryWriteError::ProfileFull);
}

#[test]
fn the_pre_check_names_the_bound_a_text_would_pass_and_a_lowered_bound_deletes_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    let text = "x".repeat(MAX_TEXT_BYTES);
    for _ in 0..LONG_ROWS {
        assert_eq!(
            profile.record_sent_text(&account_a(), text.as_bytes()),
            None
        );
    }
    assert_eq!(
        profile.check_history_room(account_b().as_bytes(), Some(1)),
        Ok(())
    );
    let held = profile.history_usage(&account_a()).unwrap();

    profile.set_history_bounds_for_test(bounds(4 * MIB, 2 * MIB));

    assert_eq!(
        profile.check_history_room(account_a().as_bytes(), Some(1)),
        Err(SdkError::HistoryWrite(HistoryWriteError::ConversationFull)),
        "the conversation is checked first"
    );
    assert_eq!(
        profile.check_history_room(account_b().as_bytes(), Some(1)),
        Err(SdkError::HistoryWrite(HistoryWriteError::ProfileFull)),
        "an empty conversation is refused by the profile bound"
    );
    let usage = profile.history_usage(&account_a()).unwrap();
    assert_eq!(usage.conversation_charged(), held.conversation_charged());
    assert_eq!(usage.profile_charged(), held.profile_charged());
    let page = profile.history_page(&account_a(), None, 100).unwrap();
    assert_eq!(page.messages().len(), LONG_ROWS, "every row is still there");
}

#[test]
fn the_usage_is_the_charged_bytes_of_the_conversation_and_of_the_profile_with_both_bounds() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    assert_eq!(profile.record_sent_text(&account_a(), b"a"), None);
    assert_eq!(profile.record_sent_text(&account_a(), b"bb"), None);
    assert_eq!(profile.record_sent_text(&account_b(), b"c"), None);

    let usage = profile.history_usage(&account_a()).unwrap();

    // Each row is its 26 header bytes, its text, 1 024 bytes of overhead and the pointer of the
    // row (1 024 of overhead, 43 fixed bytes and one entry of 17).
    assert_eq!(usage.conversation_charged(), 2_135 + 2_136);
    assert_eq!(usage.profile_charged(), 2_135 + 2_136 + 2_135);
    assert_eq!(usage.conversation_bound(), 32 * MIB);
    assert_eq!(usage.profile_bound(), 64 * MIB);
    let stranger = *mothers::account_keys_c().unwrap().account_id();
    assert_eq!(
        profile
            .history_usage(&stranger)
            .unwrap()
            .conversation_charged(),
        0
    );
}

#[test]
fn deleting_a_conversation_empties_it_alone_and_deleting_it_again_succeeds() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    assert_eq!(profile.record_sent_text(&account_a(), b"a"), None);
    assert_eq!(profile.record_sent_text(&account_a(), b"bb"), None);
    assert_eq!(profile.record_sent_text(&account_b(), b"c"), None);
    let deleted = SdkAccountId::from_crypto(account_a());

    assert_eq!(profile.delete_history(&deleted), Ok(()));

    let emptied = profile.history_page(&account_a(), None, 100).unwrap();
    assert!(emptied.messages().is_empty(), "the conversation is gone");
    let kept = profile.history_page(&account_b(), None, 100).unwrap();
    assert_eq!(kept.messages().len(), 1, "another conversation stays");
    assert_eq!(profile.delete_history(&deleted), Ok(()), "already empty");
}

#[test]
fn deleting_a_full_conversation_makes_room_for_a_send_again() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    let text = "x".repeat(MAX_TEXT_BYTES);
    for _ in 0..LONG_ROWS {
        assert_eq!(
            profile.record_sent_text(&account_a(), text.as_bytes()),
            None
        );
    }
    profile.set_history_bounds_for_test(bounds(64 * MIB, 2 * MIB));
    assert_eq!(
        profile.check_history_room(account_a().as_bytes(), Some(1)),
        Err(SdkError::HistoryWrite(HistoryWriteError::ConversationFull))
    );

    profile
        .delete_history(&SdkAccountId::from_crypto(account_a()))
        .unwrap();

    assert_eq!(
        profile.check_history_room(account_a().as_bytes(), Some(1)),
        Ok(())
    );
}
