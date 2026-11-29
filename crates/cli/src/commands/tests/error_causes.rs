// SPDX-License-Identifier: AGPL-3.0-only
//! Every command error that wraps another error names only its own level in its
//! `Display` and keeps the wrapped error as its `source`, so the chain printer
//! shows the cause once (`docs/guide/cli.md`, "Exit codes").

use std::{error::Error as _, io};

use pigeon_crypto::error::SeedError;
use pigeon_sdk::{LinkingError, RecoveryError, error::SdkError, linking::StepFourError};

use crate::commands::{CommandError, linking::LinkingFailure};

/// Asserts the text of `error` alone and the text of its one `source`.
fn pinned(error: &dyn std::error::Error, display: &str, cause: &str) {
    assert_eq!(error.to_string(), display);
    assert_eq!(
        error.source().map(ToString::to_string).as_deref(),
        Some(cause)
    );
}

#[test]
fn a_failed_write_to_standard_output_names_itself_and_leaves_the_cause_to_the_source() {
    pinned(
        &CommandError::Output(io::Error::other("the pipe is closed")),
        "cannot write the message to standard output",
        "the pipe is closed",
    );
}

#[test]
fn an_unreachable_node_names_itself_and_leaves_the_cause_to_the_source() {
    pinned(
        &CommandError::NodeUnreachable(SdkError::OwnRecordsNotPublished),
        "cannot reach the node; nothing was signed",
        &SdkError::OwnRecordsNotPublished.to_string(),
    );
}

#[test]
fn a_refused_seed_names_itself_and_leaves_the_cause_to_the_source() {
    let error = CommandError::SeedRefused(RecoveryError::Seed(SeedError::WrongLength));
    pinned(
        &error,
        "the recovery seed was refused before any node was asked and nothing was created; a \
         seed is 64 characters, or 80 with the check letters that `create-identity` shows, so \
         compare it with the paper copy and type it again",
        &SeedError::WrongLength.to_string(),
    );
}

#[test]
fn a_linking_that_ended_with_a_cause_names_itself_and_leaves_the_cause_to_the_source() {
    let ended = LinkingError::Ended.to_string();
    let wiped = "not linked; everything received was wiped and nothing was written";
    let table = [
        (
            LinkingFailure::NotPublished(LinkingError::Ended),
            "no code was shown",
            ended.clone(),
        ),
        (
            LinkingFailure::NewDeviceFailed(LinkingError::Ended),
            wiped,
            ended.clone(),
        ),
        (
            LinkingFailure::MailboxUnavailable(SdkError::OwnRecordsNotPublished),
            "nothing was sent",
            SdkError::OwnRecordsNotPublished.to_string(),
        ),
        (
            LinkingFailure::CodeRefused(LinkingError::Ended),
            "nothing was sent",
            ended,
        ),
        (
            LinkingFailure::NotTheAuthorizedAccount(StepFourError::NotTheAuthorizedAccount),
            "nothing was signed",
            StepFourError::NotTheAuthorizedAccount.to_string(),
        ),
        (
            LinkingFailure::ReplyRefused(LinkingError::ReplyKeyKnown),
            "The recovery seed was already sent to that device and cannot be recalled: if it is \
             not your device, follow SE-01 (seed exposure: make a new account). Nothing was \
             listed",
            LinkingError::ReplyKeyKnown.to_string(),
        ),
        (
            LinkingFailure::ListingUnsettled(StepFourError::OutcomeUnknown),
            "not linked. A device list that lists the new device may have reached a node: the \
             next device list this device signs revokes that key (revoke-device or \
             publish-device-list)",
            StepFourError::OutcomeUnknown.to_string(),
        ),
    ];
    for (failure, display, cause) in table {
        pinned(&failure, display, &cause);
    }
}

#[test]
fn a_code_that_may_be_live_names_itself_and_leaves_the_end_that_caused_it_to_the_source() {
    let ended = CommandError::from(LinkingFailure::NewDeviceFailed(LinkingError::Ended));
    let failure = LinkingFailure::InvitationMayBeLive {
        cause: Box::new(ended),
    };
    pinned(
        &failure,
        "the node did not confirm that the code was withdrawn, so it may still work until its 2 \
         minutes end",
        "not linked; everything received was wiped and nothing was written",
    );
    let cause = failure.source().expect("the end is the source");
    assert_eq!(
        cause.source().map(ToString::to_string),
        Some(LinkingError::Ended.to_string()),
        "the end's own cause follows it, once"
    );
}
