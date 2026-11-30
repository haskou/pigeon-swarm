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

/// An error that wraps a cause names only its own level in its `Display` and
/// keeps the cause as its `source`, so a chain printer shows it once.
#[test]
fn an_error_that_wraps_a_cause_names_itself_and_leaves_the_cause_to_the_source() {
    let build = TransportError::build(adapter());
    let connect = TransportError::connect(adapter());
    let request = TransportError::request(adapter());
    let proof = TransportError::Proof(MailboxProofError::Internal);
    let reply = LinkingError::ReplyNotWritable(ReplyError::Truncated);
    let table: [(&str, &dyn std::error::Error, &str, String); 5] = [
        (
            "a_build_failure_names_itself_and_leaves_the_adapter_error_to_the_source",
            &build,
            "cannot build the transport",
            "the adapter level".to_owned(),
        ),
        (
            "a_connect_failure_names_itself_and_leaves_the_adapter_error_to_the_source",
            &connect,
            "cannot connect to the node",
            "the adapter level".to_owned(),
        ),
        (
            "a_request_failure_names_itself_and_leaves_the_adapter_error_to_the_source",
            &request,
            "the request failed",
            "the adapter level".to_owned(),
        ),
        (
            "a_proof_failure_names_itself_and_leaves_the_proof_error_to_the_source",
            &proof,
            "cannot build the proof",
            MailboxProofError::Internal.to_string(),
        ),
        (
            "an_unwritable_reply_names_itself_and_leaves_the_reply_error_to_the_source",
            &reply,
            "the linking reply could not be written",
            ReplyError::Truncated.to_string(),
        ),
    ];
    for (case, error, display, cause) in table {
        assert_eq!(error.to_string(), display, "{case}");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(cause),
            "{case}"
        );
    }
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
