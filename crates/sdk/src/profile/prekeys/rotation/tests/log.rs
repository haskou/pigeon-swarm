// SPDX-License-Identifier: AGPL-3.0-only
//! What the step logs about the answer to the kept bundle (spec 3.2.1 rows P2
//! to P4): one warning for an answer that does not confirm, saying which kind,
//! and none for a confirmation. Each test installs the global capture, so each
//! runs in a process of its own.

use super::{Answer, BundleNode, Device, ROTATED};
use crate::profile::tests::log_capture::Capture;

/// The warnings of the rotation step of a published device at the period, with
/// the node answering `answer`.
async fn warnings_of_the_step_answered(answer: Answer) -> Vec<String> {
    let capture = Capture::install();
    let device = Device::published();
    device.at(ROTATED);
    let (result, node) = device.step(BundleNode::answering(answer)).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(node.bundles.len(), 1, "the kept bundle was sent");
    capture.warnings()
}

#[tokio::test]
async fn a_failed_request_is_logged_as_not_confirmed() {
    let warnings = warnings_of_the_step_answered(Answer::TimedOut).await;

    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("was not confirmed"), "{warnings:?}");
}

#[tokio::test]
async fn an_answer_of_another_version_is_logged_as_that() {
    let warnings = warnings_of_the_step_answered(Answer::Version(3)).await;

    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("another version"), "{warnings:?}");
}

#[tokio::test]
async fn a_confirmation_logs_no_warning() {
    let warnings = warnings_of_the_step_answered(Answer::Confirm).await;

    assert_eq!(warnings, Vec::<String>::new());
}

#[tokio::test]
async fn an_answer_that_does_not_decode_logs_the_request_failure_with_its_cause_once() {
    let capture = Capture::install();
    let device = Device::published();
    device.at(ROTATED);
    let (result, _node) = device.step(BundleNode::answering(Answer::Unreadable)).await;
    assert!(result.is_ok(), "{result:?}");

    let logged = capture.text();
    assert!(
        logged.contains("the kept bundle was not confirmed"),
        "{logged}"
    );
    assert_eq!(
        logged
            .matches("the request failed: the answer does not decode")
            .count(),
        1,
        "{logged}"
    );
}
