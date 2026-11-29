// SPDX-License-Identifier: AGPL-3.0-only
//! The text and the cause chain of the transport errors that wrap a cause.

use std::{error::Error as _, io};

use pigeon_crypto::mailbox_proof::MailboxProofError;

use super::{LinkingError, ReplyError, TransportCause, TransportError};

/// An adapter error that has a cause of its own, to tell the levels apart.
#[derive(Debug, thiserror::Error)]
#[error("the adapter level")]
struct Adapter(#[source] io::Error);

fn adapter() -> Adapter {
    Adapter(io::Error::other("the socket level"))
}

#[test]
fn a_build_failure_names_itself_and_leaves_the_adapter_error_to_the_source() {
    let error = TransportError::build(adapter());
    assert_eq!(error.to_string(), "cannot build the transport");
    assert_eq!(
        error.source().map(ToString::to_string),
        Some("the adapter level".to_owned())
    );
}

#[test]
fn a_connect_failure_names_itself_and_leaves_the_adapter_error_to_the_source() {
    let error = TransportError::connect(adapter());
    assert_eq!(error.to_string(), "cannot connect to the node");
    assert_eq!(
        error.source().map(ToString::to_string),
        Some("the adapter level".to_owned())
    );
}

#[test]
fn a_request_failure_names_itself_and_leaves_the_adapter_error_to_the_source() {
    let error = TransportError::request(adapter());
    assert_eq!(error.to_string(), "the request failed");
    assert_eq!(
        error.source().map(ToString::to_string),
        Some("the adapter level".to_owned())
    );
}

#[test]
fn the_chain_of_a_failure_shows_the_adapter_error_and_its_own_cause_once() {
    let error = TransportError::connect(adapter());
    let cause = error.source().expect("the failure keeps its cause");
    assert_eq!(
        cause.source().map(ToString::to_string),
        Some("the socket level".to_owned()),
        "the held error's own cause follows it, and the holder adds no level"
    );
}

#[test]
fn the_held_error_is_reachable_by_its_type() {
    let cause = TransportCause::new(adapter());
    assert!(cause.inner().downcast_ref::<Adapter>().is_some());
    assert!(cause.inner().downcast_ref::<io::Error>().is_none());
}

#[test]
fn a_cause_equals_its_clone_and_no_other_cause() {
    let cause = TransportCause::new(adapter());
    assert_eq!(cause, cause.clone());
    assert_ne!(cause, TransportCause::new(adapter()));
}

#[test]
fn a_proof_failure_names_itself_and_leaves_the_proof_error_to_the_source() {
    let error = TransportError::Proof(MailboxProofError::Internal);
    assert_eq!(error.to_string(), "cannot build the proof");
    assert_eq!(
        error.source().map(ToString::to_string),
        Some(MailboxProofError::Internal.to_string())
    );
}

#[test]
fn an_unwritable_reply_names_itself_and_leaves_the_reply_error_to_the_source() {
    let error = LinkingError::ReplyNotWritable(ReplyError::Truncated);
    assert_eq!(error.to_string(), "the linking reply could not be written");
    assert_eq!(
        error.source().map(ToString::to_string),
        Some(ReplyError::Truncated.to_string())
    );
}
