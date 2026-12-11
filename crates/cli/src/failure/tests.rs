// SPDX-License-Identifier: AGPL-3.0-only
//! The lines of a failed command: the chain of the error is printed, every
//! cause once.

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_platform::{error_chain::chain_text, keystore::KeyLossReason};
use pigeon_sdk::{ProfileError, error::SdkError, profile::HistoryWriteError};

use super::lines;
use crate::{commands::CommandError, profile::RESTORE_TEXT};

#[test]
fn a_cause_that_is_the_source_of_the_error_follows_its_text_once() {
    let error = CommandError::File {
        path: "card.bin".to_owned(),
        source: std::io::Error::other("disk gone"),
    };
    assert_eq!(chain_text(&error), "cannot access card.bin: disk gone");
}

#[test]
fn a_key_store_failure_prints_its_chain_once_and_then_its_own_line() {
    let refused = ProfileError::from(LocalProtectionError::Factor(FactorError::KeyLost(
        KeyLossReason::KeyMissing,
    )));
    let cause = refused.to_string();
    let error = CommandError::GateUnavailable(refused);
    let printed = lines(&error);
    assert_eq!(
        printed,
        [
            format!("nothing was signed: {cause}"),
            RESTORE_TEXT.to_owned()
        ]
    );
    assert_eq!(printed[0].matches(&cause).count(), 1, "{printed:?}");
}

#[test]
fn a_wrong_password_prints_no_refusal_of_the_key_wraps() {
    assert_eq!(
        lines(&CommandError::WrongPassword),
        ["the password is wrong; nothing was signed"]
    );
}

#[test]
fn a_send_refused_for_a_full_history_prints_its_chain_once_and_then_the_line_that_frees_room() {
    let error = CommandError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ProfileFull));
    let printed = lines(&error);

    assert_eq!(printed.len(), 2, "{printed:?}");
    assert_eq!(printed[0], "the chat history is full");
    assert!(printed[1].contains("delete-history"), "{printed:?}");
    assert!(printed[1].contains("history-retention"), "{printed:?}");

    let conversation =
        CommandError::Sdk(SdkError::HistoryWrite(HistoryWriteError::ConversationFull));
    let printed = lines(&conversation);
    assert_eq!(printed[0], "the chat history of the conversation is full");
    assert!(printed[1].contains("delete-history"), "{printed:?}");
    assert!(!printed[1].contains("history-retention"), "{printed:?}");
}
