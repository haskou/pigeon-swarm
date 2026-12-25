// SPDX-License-Identifier: AGPL-3.0-only
//! The state of the link for every pair of what the two sources gave.

use std::time::Duration;

use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::SourceRead;
use pigeon_sdk::error::TransportError;

use super::Sources;
use crate::backend::chat::timing::SILENT_AFTER;
use crate::port::chat::LinkState;

/// Every state of a source, a silence at both sides of the limit, and whether it
/// counts as one that gives nothing.
fn states() -> Vec<(SourceRead, bool)> {
    let silent = |waited| SourceRead::NoAnswer { waited };
    vec![
        (SourceRead::NotRead, false),
        (SourceRead::Answered, false),
        (silent(Duration::ZERO), false),
        (silent(SILENT_AFTER), false),
        (silent(SILENT_AFTER + Duration::from_nanos(1)), true),
        // The computer slept: the time of the sleep counts too.
        (silent(Duration::MAX), true),
        (SourceRead::Failed(TransportError::TimedOut), true),
        (
            SourceRead::Failed(TransportError::Rejected(ErrorCode::Denied)),
            true,
        ),
    ]
}

#[test]
fn every_pair_of_the_two_sources_gives_one_state_and_the_mailbox_decides_first() {
    for (mailbox, no_mailbox) in states() {
        for (first_messages, no_first_messages) in states() {
            let wanted = match (no_mailbox, no_first_messages) {
                (true, _) => LinkState::Unreachable,
                (false, true) => LinkState::Partly,
                (false, false) => LinkState::Connected,
            };
            let sources = Sources {
                mailbox: mailbox.clone(),
                first_messages,
            };
            assert_eq!(sources.link(), wanted, "{sources:?}");
        }
    }
}

#[test]
fn only_an_answered_mailbox_answered_and_only_a_failed_one_failed() {
    for (mailbox, _) in states() {
        let answered = mailbox == SourceRead::Answered;
        let failed = matches!(mailbox, SourceRead::Failed(_));
        for (first_messages, _) in states() {
            let sources = Sources {
                mailbox: mailbox.clone(),
                first_messages,
            };
            assert_eq!(sources.mailbox_answered(), answered, "{sources:?}");
            assert_eq!(sources.mailbox_failed(), failed, "{sources:?}");
        }
    }
}
