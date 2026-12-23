// SPDX-License-Identifier: AGPL-3.0-only
//! The status lines of `receive`: each change of the status of
//! the rotation retry (`Messenger::rotation_status`) is one line on standard
//! error, and an unchanged status is none. Included in `commands/recheck.rs`
//! as its test module (`#[path]`, as `notice_support` is shared), so the tests
//! see the private items they drive.
//!
//! The status is a script: the source the loop reads answers the next step of
//! the script on each read, as the scripted wall clock of the SDK tests
//! (`registration::rotation_retry::tests`) answers the next moment, so no test
//! waits 60 seconds. The values are real `PendingRotation`s, built with
//! `PendingRotation::new`, the type `Messenger::rotation_status` returns.

// Test helper functions: the `allow-*-in-tests` keys of `clippy.toml` do not
// reach them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{cell::Cell, io, rc::Rc, time::Duration};

use pigeon_sdk::{NetworkId, PendingRotation, RotationRetryCause};

use super::{report_rotation_status, status_lines};

/// The hexadecimal of `public`, the network of the tests.
const PUBLIC_HEX: &str = "7075626c6963";
/// The hexadecimal of `private`.
const PRIVATE_HEX: &str = "70726976617465";

fn pending(network: &[u8], cause: RotationRetryCause, failed_attempts: u32) -> PendingRotation {
    PendingRotation::new(
        NetworkId::new(network.to_vec()).unwrap(),
        cause,
        failed_attempts,
    )
}

fn public(cause: RotationRetryCause, failed_attempts: u32) -> PendingRotation {
    pending(b"public", cause, failed_attempts)
}

#[test]
fn a_rotation_that_becomes_pending_is_one_line_with_its_network_cause_and_attempts() {
    let lines = status_lines(&[], &[public(RotationRetryCause::NoAnswer, 1)]);

    assert_eq!(
        lines,
        vec![format!(
            "mailbox rotation pending in network {PUBLIC_HEX}: the node did not answer, failed attempts: 1; trying again"
        )]
    );
}

#[test]
fn the_cause_of_a_refusal_for_quota_is_told_apart_from_no_answer() {
    let lines = status_lines(&[], &[public(RotationRetryCause::QuotaExceeded, 2)]);

    assert_eq!(
        lines,
        vec![format!(
            "mailbox rotation pending in network {PUBLIC_HEX}: the node refused it for lack of quota, failed attempts: 2; trying again"
        )]
    );
}

/// The one line of a rotation that waits because of `cause`.
fn line_of(cause: RotationRetryCause) -> Vec<String> {
    status_lines(&[], &[public(cause, 1)])
}

#[test]
fn a_new_key_the_node_refused_is_named_as_refused() {
    assert_eq!(
        line_of(RotationRetryCause::Refused),
        vec![format!(
            "mailbox rotation pending in network {PUBLIC_HEX}: the node refused it, failed attempts: 1; trying again"
        )]
    );
}

#[test]
fn messages_that_are_not_all_delivered_are_named_and_no_contact_is() {
    assert_eq!(
        line_of(RotationRetryCause::GrantMessages),
        vec![format!(
            "mailbox rotation pending in network {PUBLIC_HEX}: the messages to your contacts are not all delivered, failed attempts: 1; trying again"
        )]
    );
}

#[test]
fn a_fault_of_this_device_is_told_apart_from_the_node() {
    assert_eq!(
        line_of(RotationRetryCause::LocalFailure),
        vec![format!(
            "mailbox rotation pending in network {PUBLIC_HEX}: this device could not read or write its data, failed attempts: 1; trying again"
        )]
    );
}

/// The registration and the messages of one mailbox wait apart: the rotation
/// is over only when neither is left.
#[test]
fn a_network_that_still_has_a_waiting_round_gives_no_cleared_line() {
    let before = [
        public(RotationRetryCause::NoAnswer, 1),
        public(RotationRetryCause::GrantMessages, 1),
    ];

    assert_eq!(
        status_lines(&before, &before[1..]),
        Vec::<String>::new(),
        "the messages still wait"
    );
    for left in [&before[1..], &before[..]] {
        assert_eq!(
            status_lines(left, &[]),
            vec![format!(
                "mailbox rotation no longer pending in network {PUBLIC_HEX}"
            )],
            "one line, however many entries it had"
        );
    }
}

#[test]
fn a_status_that_did_not_change_gives_no_line() {
    let status = [public(RotationRetryCause::NoAnswer, 3)];

    assert_eq!(status_lines(&status, &status), Vec::<String>::new());
    assert_eq!(status_lines(&[], &[]), Vec::<String>::new());
}

#[test]
fn another_failed_attempt_and_another_cause_are_each_a_change() {
    let before = [public(RotationRetryCause::NoAnswer, 1)];

    let more_attempts = status_lines(&before, &[public(RotationRetryCause::NoAnswer, 2)]);
    let other_cause = status_lines(&before, &[public(RotationRetryCause::QuotaExceeded, 1)]);

    assert_eq!(more_attempts.len(), 1);
    assert!(
        more_attempts[0].contains("failed attempts: 2"),
        "{more_attempts:?}"
    );
    assert_eq!(other_cause.len(), 1);
    assert!(other_cause[0].contains("lack of quota"), "{other_cause:?}");
}

#[test]
fn a_rotation_that_leaves_the_status_is_one_cleared_line_for_its_network_only() {
    let before = [
        pending(b"private", RotationRetryCause::NoAnswer, 1),
        public(RotationRetryCause::NoAnswer, 1),
    ];
    let after = [pending(b"private", RotationRetryCause::NoAnswer, 1)];

    let lines = status_lines(&before, &after);

    assert_eq!(
        lines,
        vec![format!(
            "mailbox rotation no longer pending in network {PUBLIC_HEX}"
        )]
    );
    assert!(!lines[0].contains(PRIVATE_HEX));
}

#[test]
fn a_new_rotation_and_a_cleared_one_in_the_same_look_are_both_shown_pending_first() {
    let before = [public(RotationRetryCause::NoAnswer, 1)];
    let after = [pending(b"private", RotationRetryCause::QuotaExceeded, 1)];

    let lines = status_lines(&before, &after);

    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains(&format!("pending in network {PRIVATE_HEX}")));
    assert_eq!(
        lines[1],
        format!("mailbox rotation no longer pending in network {PUBLIC_HEX}")
    );
}

/// What the scripted source answers at each read, and the reads so far.
struct Script {
    steps: Vec<Vec<PendingRotation>>,
    reads: Rc<Cell<usize>>,
}

impl Script {
    fn new(steps: Vec<Vec<PendingRotation>>) -> (Self, Rc<Cell<usize>>) {
        let reads = Rc::new(Cell::new(0));
        (
            Self {
                steps,
                reads: Rc::clone(&reads),
            },
            reads,
        )
    }

    /// The next step; the last one repeats.
    fn read(&mut self) -> Vec<PendingRotation> {
        let at = self.reads.get();
        self.reads.set(at + 1);
        self.steps[at.min(self.steps.len() - 1)].clone()
    }
}

/// Completes once the source has been read `count` times.
async fn after_reads(reads: Rc<Cell<usize>>, count: usize) {
    while reads.get() < count {
        tokio::task::yield_now().await;
    }
}

fn text(out: Vec<u8>) -> Vec<String> {
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn the_loop_writes_each_change_once_in_order_whatever_the_number_of_looks() {
    let no_answer = |attempts| vec![public(RotationRetryCause::NoAnswer, attempts)];
    let (mut script, reads) = Script::new(vec![
        vec![],
        no_answer(1),
        no_answer(1),
        no_answer(1),
        no_answer(2),
        no_answer(2),
        vec![],
        vec![],
    ]);
    let mut out = Vec::new();

    report_rotation_status(
        || script.read(),
        &mut out,
        Duration::from_millis(1),
        after_reads(reads, 8),
    )
    .await;

    let lines = text(out);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].contains("failed attempts: 1"), "{lines:?}");
    assert!(lines[1].contains("failed attempts: 2"), "{lines:?}");
    assert_eq!(
        lines[2],
        format!("mailbox rotation no longer pending in network {PUBLIC_HEX}")
    );
}

#[tokio::test]
async fn a_status_that_is_pending_from_the_first_look_is_shown_at_once() {
    let (mut script, reads) = Script::new(vec![vec![public(RotationRetryCause::QuotaExceeded, 1)]]);
    let mut out = Vec::new();

    report_rotation_status(
        || script.read(),
        &mut out,
        Duration::from_millis(1),
        after_reads(reads, 2),
    )
    .await;

    let lines = text(out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("lack of quota"));
}

#[tokio::test]
async fn a_change_that_comes_with_the_end_of_the_command_is_shown_by_the_last_look() {
    // The command ends at once: the first look finds nothing, the last one
    // finds the rotation that the final run left pending.
    let (mut script, _) = Script::new(vec![vec![], vec![public(RotationRetryCause::NoAnswer, 1)]]);
    let mut out = Vec::new();

    report_rotation_status(
        || script.read(),
        &mut out,
        Duration::from_secs(3_600),
        std::future::ready(()),
    )
    .await;

    let lines = text(out);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(&format!("pending in network {PUBLIC_HEX}")));
}

/// An output that cannot be written.
struct Broken;

impl io::Write for Broken {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_line_that_cannot_be_written_does_not_end_the_loop_or_the_command() {
    let (mut script, reads) =
        Script::new(vec![vec![public(RotationRetryCause::NoAnswer, 1)], vec![]]);

    report_rotation_status(
        || script.read(),
        &mut Broken,
        Duration::from_millis(1),
        after_reads(Rc::clone(&reads), 3),
    )
    .await;

    assert!(reads.get() >= 3, "the loop went on after the failed write");
}
