// SPDX-License-Identifier: AGPL-3.0-only
//! What one linking-only read of the own mailbox means for the wait of
//! `approve-link`: only a reply that the linking handler took ends the wait or
//! goes on to the listing, a full page that hides the reply ends it with its
//! own line, and a transport error or a dropped blob is read again.

use pigeon_sdk::{
    LinkingError,
    error::{SdkError, TransportError},
    linking::ReplyEvent,
};

use crate::commands::{
    CommandError,
    linking::{LinkingFailure, ReplyRead, reply_read},
};

fn failure(read: Result<Option<ReplyEvent>, SdkError>) -> LinkingFailure {
    match reply_read(read) {
        Err(CommandError::Linking(failure)) => failure,
        other => panic!("not a linking failure: {other:?}"),
    }
}

#[test]
fn a_held_reply_goes_on_to_the_listing() {
    assert_eq!(
        reply_read(Ok(Some(ReplyEvent::Held))).unwrap(),
        ReplyRead::Held
    );
}

#[test]
fn nothing_new_a_dropped_blob_and_a_transport_error_are_read_again() {
    for read in [
        Ok(None),
        Ok(Some(ReplyEvent::Dropped)),
        Err(SdkError::Transport(TransportError::TimedOut)),
    ] {
        assert_eq!(reply_read(read).unwrap(), ReplyRead::Nothing);
    }
}

#[test]
fn the_refusal_of_the_new_device_and_a_reply_that_breaks_a_rule_end_the_wait() {
    assert!(matches!(
        failure(Ok(Some(ReplyEvent::Cancelled))),
        LinkingFailure::NewDeviceRefused
    ));
    assert!(matches!(
        failure(Err(SdkError::Linking(LinkingError::ReplyKeyKnown))),
        LinkingFailure::ReplyRefused(LinkingError::ReplyKeyKnown)
    ));
}

/// The bound of the one case in which a linking-only read cannot tell whether
/// the reply came: the wait ends at once, with a line that names `receive`.
#[test]
fn a_full_page_without_a_linking_blob_ends_the_wait_with_its_own_line() {
    assert!(matches!(
        failure(Err(SdkError::OwnMailboxPageFull)),
        LinkingFailure::OwnMailboxFull
    ));
    let line = CommandError::from(LinkingFailure::OwnMailboxFull).to_string();
    assert!(line.contains("Run `receive`"), "{line}");
}

#[test]
fn any_other_error_of_the_read_is_an_end_after_the_send() {
    let removed = reply_read(Err(SdkError::OwnDeviceRemoved)).unwrap_err();
    assert!(
        matches!(
            removed,
            CommandError::Linking(LinkingFailure::FailedAfterSend(_))
        ),
        "{removed:?}"
    );
}
