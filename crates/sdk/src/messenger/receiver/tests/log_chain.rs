// SPDX-License-Identifier: AGPL-3.0-only
//! What the receiver logs when a blob does not open or a confirm is not sent:
//! the whole cause chain of the error, so the record or the node answer under
//! it is not dropped. Each test installs the global capture, so each runs in a
//! process of its own.

use pigeon_core::payload::BlobSource;
use pigeon_crypto::error::RecordError;

use super::doubles::{Fixture, Node, ScriptedOpens, Step};
use crate::{
    error::{RecordCause, SdkError, TransportError},
    profile::{ReceiveError, tests::log_capture::Capture},
};

#[tokio::test]
async fn a_blob_refused_for_a_record_logs_the_record_cause_under_the_refusal() {
    let capture = Capture::install();
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = vec![7_u8; 100];
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(
        &blob,
        &[Step::Refuses(|| {
            ReceiveError::Records(SdkError::OwnRecordInvalid(RecordCause(
                RecordError::WrongAccount,
            )))
        })],
    );
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    receiver.poll().await.unwrap();

    let logged = capture.text();
    assert!(
        logged.contains("skipped a blob that does not open"),
        "{logged}"
    );
    let chain = format!(
        "{}: {}",
        SdkError::OwnRecordInvalid(RecordCause(RecordError::WrongAccount)),
        RecordError::WrongAccount
    );
    assert_eq!(logged.matches(&chain).count(), 1, "{logged}");
}

#[tokio::test]
async fn a_confirm_that_was_not_sent_logs_the_node_failure_under_the_request() {
    let capture = Capture::install();
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = vec![7_u8; 100];
    node.put(BlobSource::Mailbox, blob.clone());
    node.answer_next_confirm(Err(TransportError::request(std::io::Error::other(
        "the stream ended",
    ))));
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(|| ReceiveError::PrekeyAlreadySpent)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    receiver.poll().await.unwrap();

    let logged = capture.text();
    assert!(logged.contains("a confirm was not sent"), "{logged}");
    assert_eq!(
        logged
            .matches("the request failed: the stream ended")
            .count(),
        1,
        "{logged}"
    );
}
