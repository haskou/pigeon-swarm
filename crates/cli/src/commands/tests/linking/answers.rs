// SPDX-License-Identifier: AGPL-3.0-only
//! Tests L3b, L4c and L6c: the three questions of the linking (the check code
//! at B3, the account number at A3 and at B6) take only an exact `yes`; every
//! other answer refuses and reads nothing after its line, so no password is
//! read and no Argon2id runs after it. A deadline ends a question before its
//! line is read and also while the line is awaited, and Ctrl-C ends it the
//! same way.
//!
//! The SDK's linking state is a fake here: the CLI's part is the order of the
//! calls (confirm only after the yes, the refusal for every other answer, the
//! cancel on Ctrl-C) and the wait.

use std::{
    future::{Future, ready},
    time::Duration,
};

use pigeon_sdk::{
    LinkingError,
    linking::{RefusalOutcome, WipeReason},
    linking_code::CheckCode,
};

use super::{Silent, account_number, left_after, not_yes_answers, then_next_line, unread};
use crate::commands::tests::block_on;
use crate::{
    commands::{
        CommandError,
        linking::{
            AcceptedLinking, Interrupt, Lines, LinkingFailure, PendingSide, check_code_confirmed,
            confirm_account_number, confirm_listing_number,
        },
    },
    scripted::Scripted,
};

/// The new device's linking after an acceptance, as a script: what each call
/// did is kept for the assertions.
struct FakeAccepted {
    number: CheckCode,
    /// The deadline checks that pass before the reply cut-off is due.
    due_after: Option<usize>,
    checks: usize,
    confirmed: bool,
    refused: bool,
    cancelled: bool,
}

impl FakeAccepted {
    fn new(due_after: Option<usize>) -> Self {
        Self {
            number: account_number(),
            due_after,
            checks: 0,
            confirmed: false,
            refused: false,
            cancelled: false,
        }
    }

    fn touched_nothing(&self) -> bool {
        !self.confirmed && !self.refused && !self.cancelled
    }
}

impl AcceptedLinking for FakeAccepted {
    fn account_number(&self) -> Option<CheckCode> {
        Some(self.number.clone())
    }

    fn confirm(&mut self) -> Result<(), LinkingError> {
        self.confirmed = true;
        Ok(())
    }

    fn refuse(&mut self) -> impl Future<Output = Result<RefusalOutcome, LinkingError>> {
        self.refused = true;
        ready(Ok(RefusalOutcome::Sent))
    }

    fn cancel(&mut self) -> impl Future<Output = ()> {
        self.cancelled = true;
        ready(())
    }

    fn expire_if_due(&mut self) -> impl Future<Output = Option<WipeReason>> {
        self.checks += 1;
        ready(
            self.due_after
                .is_some_and(|after| self.checks > after)
                .then_some(WipeReason::ReplyTooLate),
        )
    }
}

/// The existing device's pending linking after the send, as a script.
struct FakePending {
    /// The checks that pass before the pending linking times out.
    over_after: Option<usize>,
    checks: usize,
    confirmed: bool,
    ended: bool,
}

impl FakePending {
    const fn new(over_after: Option<usize>) -> Self {
        Self {
            over_after,
            checks: 0,
            confirmed: false,
            ended: false,
        }
    }
}

impl PendingSide for FakePending {
    fn account_number(&mut self) -> impl Future<Output = Option<CheckCode>> {
        ready(Some(account_number()))
    }

    fn confirm(&mut self) -> impl Future<Output = bool> {
        self.confirmed = true;
        ready(true)
    }

    fn end(&mut self) -> impl Future<Output = ()> {
        self.ended = true;
        ready(())
    }

    fn over(&mut self) -> impl Future<Output = bool> {
        self.checks += 1;
        ready(self.over_after.is_some_and(|after| self.checks > after))
    }
}

/// Runs `question` under a bound far above its one tick: a wait that the
/// deadline does not end fails here instead of hanging the test.
async fn bounded<T>(question: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), question)
        .await
        .expect("the deadline ends the wait for the line")
}

fn failure(result: Result<(), CommandError>) -> LinkingFailure {
    match result {
        Err(CommandError::Linking(failure)) => failure,
        other => panic!("not a linking failure: {other:?}"),
    }
}

// ---- B3: the check code ------------------------------------------------------

#[test]
fn only_an_exact_yes_confirms_the_check_code() {
    block_on(async {
        let mut lines = Lines::new(Scripted::piped(&then_next_line(b"yes\n")));
        check_code_confirmed(&mut lines, &mut Interrupt::never())
            .await
            .unwrap();
        assert_eq!(unread(lines).unwrap(), super::NEXT_LINE);

        let mut lines = Lines::new(Scripted::piped(b"yes\r\n"));
        check_code_confirmed(&mut lines, &mut Interrupt::never())
            .await
            .unwrap();
    });
}

#[test]
fn every_other_check_code_answer_refuses_and_reads_no_password() {
    block_on(async {
        for answer in not_yes_answers() {
            let mut lines = Lines::new(Scripted::piped(&then_next_line(&answer)));
            let refused = check_code_confirmed(&mut lines, &mut Interrupt::never()).await;
            assert!(
                matches!(failure(refused), LinkingFailure::CheckCodeNotConfirmed),
                "{answer:?}"
            );
            assert_eq!(unread(lines).unwrap(), left_after(&answer), "{answer:?}");
        }
    });
}

#[test]
fn ctrl_c_at_the_check_code_sends_nothing_and_reads_nothing() {
    block_on(async {
        let mut lines = Lines::new(Scripted::piped(&then_next_line(b"yes\n")));
        let cancelled = check_code_confirmed(&mut lines, &mut Interrupt::already()).await;
        assert!(matches!(
            failure(cancelled),
            LinkingFailure::CancelledBeforeSend
        ));
        assert_eq!(unread(lines).unwrap(), then_next_line(b"yes\n"));
    });
}

/// Ctrl-C that came while nothing waited is still seen afterwards: the
/// existing device asks right after its send, which Ctrl-C does not cut
/// short, and then ends the linking instead of showing the account number.
#[test]
fn a_ctrl_c_that_came_already_is_seen_and_one_that_never_came_is_not() {
    assert!(Interrupt::already().came());
    assert!(!Interrupt::never().came());
}

// ---- A3: the account number on the new device --------------------------------

#[test]
fn the_new_device_confirms_only_after_an_exact_yes() {
    block_on(async {
        let mut linking = FakeAccepted::new(None);
        let mut lines = Lines::new(Scripted::piped(&then_next_line(b"yes\n")));
        let mut notes = Vec::new();
        confirm_account_number(
            &mut linking,
            &mut lines,
            &mut Interrupt::never(),
            &mut notes,
        )
        .await
        .unwrap();
        assert!(linking.confirmed && !linking.refused && !linking.cancelled);
        assert!(
            String::from_utf8(notes)
                .unwrap()
                .contains("Account number: ")
        );
        assert_eq!(unread(lines).unwrap(), super::NEXT_LINE);
    });
}

#[test]
fn every_other_answer_on_the_new_device_refuses_once_and_never_confirms() {
    block_on(async {
        for answer in not_yes_answers() {
            let mut linking = FakeAccepted::new(None);
            let mut lines = Lines::new(Scripted::piped(&then_next_line(&answer)));
            let refused = confirm_account_number(
                &mut linking,
                &mut lines,
                &mut Interrupt::never(),
                &mut Vec::new(),
            )
            .await;
            assert!(
                matches!(
                    failure(refused),
                    LinkingFailure::NewDeviceNumbersNotConfirmed { told: true }
                ),
                "{answer:?}"
            );
            assert!(linking.refused && !linking.confirmed, "{answer:?}");
            assert_eq!(unread(lines).unwrap(), left_after(&answer), "{answer:?}");
        }
    });
}

#[test]
fn a_reply_cut_off_before_the_answer_wipes_without_reading() {
    block_on(async {
        let mut linking = FakeAccepted::new(Some(0));
        let mut lines = Lines::new(Scripted::piped(&then_next_line(b"yes\n")));
        let over = confirm_account_number(
            &mut linking,
            &mut lines,
            &mut Interrupt::never(),
            &mut Vec::new(),
        )
        .await;
        assert!(matches!(failure(over), LinkingFailure::NoReplyInTime));
        assert!(linking.touched_nothing());
        assert_eq!(unread(lines).unwrap(), then_next_line(b"yes\n"));
    });
}

#[test]
fn a_reply_cut_off_while_the_answer_is_awaited_wipes_without_the_line() {
    block_on(async {
        let (silent, keep_open) = Silent::new();
        let mut linking = FakeAccepted::new(Some(1));
        let mut lines = Lines::new(silent);
        let over = bounded(confirm_account_number(
            &mut linking,
            &mut lines,
            &mut Interrupt::never(),
            &mut Vec::new(),
        ))
        .await;
        assert!(matches!(failure(over), LinkingFailure::NoReplyInTime));
        assert!(linking.touched_nothing());
        assert_eq!(
            linking.checks, 2,
            "one check before the read, one at the tick"
        );
        drop(keep_open);
    });
}

#[test]
fn ctrl_c_on_the_new_device_cancels_and_never_confirms() {
    block_on(async {
        let mut linking = FakeAccepted::new(None);
        let mut lines = Lines::new(Scripted::piped(&then_next_line(b"yes\n")));
        let cancelled = confirm_account_number(
            &mut linking,
            &mut lines,
            &mut Interrupt::already(),
            &mut Vec::new(),
        )
        .await;
        assert!(matches!(
            failure(cancelled),
            LinkingFailure::CancelledAfterAcceptance
        ));
        assert!(linking.cancelled && !linking.confirmed && !linking.refused);
        assert_eq!(unread(lines).unwrap(), then_next_line(b"yes\n"));
    });
}

// ---- B6: the account number on the existing device ---------------------------

#[test]
fn the_existing_device_confirms_only_after_an_exact_yes() {
    block_on(async {
        let mut pending = FakePending::new(None);
        let mut lines = Lines::new(Scripted::piped(&then_next_line(b"yes\n")));
        let mut notes = Vec::new();
        confirm_listing_number(
            &mut pending,
            &mut lines,
            &mut Interrupt::never(),
            &mut notes,
        )
        .await
        .unwrap();
        assert!(pending.confirmed && !pending.ended);
        assert!(
            String::from_utf8(notes)
                .unwrap()
                .contains("Account number: ")
        );
        assert_eq!(unread(lines).unwrap(), super::NEXT_LINE);
    });
}

#[test]
fn every_other_answer_on_the_existing_device_ends_the_linking() {
    block_on(async {
        for answer in not_yes_answers() {
            let mut pending = FakePending::new(None);
            let mut lines = Lines::new(Scripted::piped(&then_next_line(&answer)));
            let refused = confirm_listing_number(
                &mut pending,
                &mut lines,
                &mut Interrupt::never(),
                &mut Vec::new(),
            )
            .await;
            assert!(
                matches!(
                    failure(refused),
                    LinkingFailure::ExistingNumbersNotConfirmed
                ),
                "{answer:?}"
            );
            assert!(pending.ended && !pending.confirmed, "{answer:?}");
            assert_eq!(unread(lines).unwrap(), left_after(&answer), "{answer:?}");
        }
    });
}

#[test]
fn the_pending_timeout_before_the_answer_ends_without_reading() {
    block_on(async {
        let mut pending = FakePending::new(Some(0));
        let mut lines = Lines::new(Scripted::piped(&then_next_line(b"yes\n")));
        let over = confirm_listing_number(
            &mut pending,
            &mut lines,
            &mut Interrupt::never(),
            &mut Vec::new(),
        )
        .await;
        assert!(matches!(failure(over), LinkingFailure::NoAnswerAfterSend));
        assert!(!pending.confirmed);
        assert_eq!(unread(lines).unwrap(), then_next_line(b"yes\n"));
    });
}

#[test]
fn the_pending_timeout_while_the_answer_is_awaited_ends_without_the_line() {
    block_on(async {
        let (silent, keep_open) = Silent::new();
        let mut pending = FakePending::new(Some(1));
        let mut lines = Lines::new(silent);
        let over = bounded(confirm_listing_number(
            &mut pending,
            &mut lines,
            &mut Interrupt::never(),
            &mut Vec::new(),
        ))
        .await;
        assert!(matches!(failure(over), LinkingFailure::NoAnswerAfterSend));
        assert!(!pending.confirmed);
        assert_eq!(
            pending.checks, 2,
            "one check before the read, one at the tick"
        );
        drop(keep_open);
    });
}

#[test]
fn ctrl_c_on_the_existing_device_ends_the_linking() {
    block_on(async {
        let mut pending = FakePending::new(None);
        let mut lines = Lines::new(Scripted::piped(&then_next_line(b"yes\n")));
        let cancelled = confirm_listing_number(
            &mut pending,
            &mut lines,
            &mut Interrupt::already(),
            &mut Vec::new(),
        )
        .await;
        assert!(matches!(
            failure(cancelled),
            LinkingFailure::CancelledAfterSend
        ));
        assert!(pending.ended && !pending.confirmed);
        assert_eq!(unread(lines).unwrap(), then_next_line(b"yes\n"));
    });
}
