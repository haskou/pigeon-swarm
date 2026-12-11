// SPDX-License-Identifier: AGPL-3.0-only
//! The two history commands over a profile that was made and never published, and the line that
//! a full history adds to a failed send. The rows themselves, with real contacts, are tested in
//! `pigeon-sdk`; here the entries are run with what they read and print.

use pigeon_crypto::mothers;
use pigeon_sdk::{ContactCard, RetentionSetting, error::SdkError, profile::HistoryWriteError};
use pigeon_test_support::files;

use super::{
    CONVERSATION_FULL_TEXT, CommandError, PROFILE_FULL_TEXT, delete_history, history_full_text,
    history_retention, retention_line,
};
use crate::{
    args::{DeleteHistoryArgs, HistoryRetentionArgs, ProfileArgs},
    notice_support,
};

const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

fn profile_args(directory: &tempfile::TempDir) -> ProfileArgs {
    ProfileArgs {
        profile: directory.path().join("offline.db"),
        password_file: None,
    }
}

fn setting(rows: u32) -> RetentionSetting {
    RetentionSetting::new(rows).unwrap()
}

#[test]
fn history_retention_stores_the_count_and_says_it_and_off_clears_it_and_says_it() {
    let (directory, profile) = notice_support::unpublished_profile();
    let mut output = Vec::new();
    let keep = |rows| HistoryRetentionArgs {
        profile: profile_args(&directory),
        keep: Some(setting(rows)),
    };

    history_retention(&keep(250), &profile, &mut output).unwrap();

    assert_eq!(profile.history_retention(), Ok(Some(setting(250))));
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "history retention: the newest 250 rows of each conversation are kept\n"
    );

    let off = HistoryRetentionArgs {
        profile: profile_args(&directory),
        keep: None,
    };
    let mut output = Vec::new();
    history_retention(&off, &profile, &mut output).unwrap();

    assert_eq!(profile.history_retention(), Ok(None));
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "history retention: off, every row is kept\n"
    );
}

#[test]
fn the_retention_line_names_the_count_or_says_off() {
    assert_eq!(
        retention_line(Some(setting(100))),
        "history retention: the newest 100 rows of each conversation are kept"
    );
    assert_eq!(
        retention_line(None),
        "history retention: off, every row is kept"
    );
}

#[test]
fn delete_history_refuses_a_card_path_without_a_file_and_writes_nothing() {
    let (directory, profile) = notice_support::unpublished_profile();
    let args = DeleteHistoryArgs {
        profile: profile_args(&directory),
        to: directory.path().join("no-such.card"),
    };
    let mut output = Vec::new();

    let result = delete_history(&args, &profile, &mut output);

    assert!(
        matches!(result, Err(CommandError::File { .. })),
        "{result:?}"
    );
    assert!(
        output.is_empty(),
        "nothing is printed for a card that cannot be read"
    );
}

#[test]
fn delete_history_refuses_the_card_of_an_account_the_profile_holds_no_contact_of() {
    let (directory, profile) = notice_support::unpublished_profile();
    let stranger = notice_support::sdk_account_of(&mothers::account_keys_b().unwrap());
    let card = ContactCard::new(&stranger, &[NODE.to_owned()]).unwrap();
    let path = directory.path().join("stranger.card");
    files::write(&path, card.encode()).unwrap();
    let args = DeleteHistoryArgs {
        profile: profile_args(&directory),
        to: path,
    };
    let mut output = Vec::new();

    let result = delete_history(&args, &profile, &mut output);

    assert!(
        matches!(result, Err(CommandError::NotAContact)),
        "{result:?}"
    );
    assert!(output.is_empty(), "nothing is printed for a refused card");
}

fn refused_send(refusal: HistoryWriteError) -> CommandError {
    CommandError::Sdk(SdkError::HistoryWrite(refusal))
}

#[test]
fn a_full_conversation_names_delete_history_alone() {
    let text = history_full_text(&refused_send(HistoryWriteError::ConversationFull)).unwrap();

    assert_eq!(text, CONVERSATION_FULL_TEXT);
    assert!(text.contains("delete-history"), "{text}");
    assert!(!text.contains("history-retention"), "{text}");
}

#[test]
fn a_full_profile_names_delete_history_and_retention_and_where_retention_frees_room() {
    let text = history_full_text(&refused_send(HistoryWriteError::ProfileFull)).unwrap();

    assert_eq!(text, PROFILE_FULL_TEXT);
    assert!(text.contains("delete-history"), "{text}");
    assert!(text.contains("history-retention"), "{text}");
    assert!(
        text.contains("only in a conversation that holds more rows than that count"),
        "{text}"
    );
}

#[test]
fn a_history_refusal_is_found_whether_the_sdk_error_or_the_refusal_itself_is_given() {
    let sdk = SdkError::HistoryWrite(HistoryWriteError::ConversationFull);

    assert_eq!(history_full_text(&sdk), Some(CONVERSATION_FULL_TEXT));
    assert_eq!(
        history_full_text(&HistoryWriteError::ProfileFull),
        Some(PROFILE_FULL_TEXT)
    );
}

#[test]
fn a_damaged_or_unavailable_history_and_other_failures_add_no_line() {
    for refusal in [HistoryWriteError::Damaged, HistoryWriteError::Unavailable] {
        assert_eq!(history_full_text(&refused_send(refusal)), None);
    }
    assert_eq!(history_full_text(&CommandError::NotDelivered), None);
}
