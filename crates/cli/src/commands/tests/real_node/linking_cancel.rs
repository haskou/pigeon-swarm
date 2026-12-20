// SPDX-License-Identifier: AGPL-3.0-only
//! Ctrl-C on the new device while its code is shown (L6a): the invitation is
//! withdrawn at a real node and the line says whether the node confirmed it. A
//! node that cannot answer the withdraw leaves a code that may still work,
//! and the line says so.

use std::{io, sync::Arc};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::{
    clock::SystemClock, error_chain::chain_text, monotonic::SuspendCountingClock,
};
use pigeon_sdk::{Profile, linking::NewDeviceLinking};

use crate::{
    commands::{
        CommandError,
        linking::{Interrupt, LinkingFailure, inviting_phase, offer, wait_for_an_account},
        tests::block_on,
    },
    notice_support::{PASSWORD, account_with_one_device, reopen},
};

/// A standard output that is closed, as a pipe whose reader left.
struct ClosedPipe;

impl io::Write for ClosedPipe {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

/// The line a failed inviting phase ends with when the node did not confirm
/// the withdraw.
const MAY_STILL_WORK: &str = "may still work until its 2 minutes end";
/// The line the sentence opens when it follows another end of the inviting
/// phase: the cause of that end follows it in the chain.
const MAY_STILL_WORK_LINE: &str = "the node did not confirm that the code was withdrawn, so it \
                                   may still work until its 2 minutes end";

async fn shown_invitation(address: &str) -> NewDeviceLinking<Libp2pConnector> {
    NewDeviceLinking::publish(
        crate::notice_support::connector(),
        &[address.to_owned()],
        Arc::new(SystemClock),
        SuspendCountingClock::process(),
    )
    .await
    .unwrap()
}

/// What `wait_for_an_account` ends with when Ctrl-C is already pressed.
async fn aborted(linking: &mut NewDeviceLinking<Libp2pConnector>) -> LinkingFailure {
    let ended = wait_for_an_account(
        linking,
        &mut Interrupt::already(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .await;
    match ended {
        Err(CommandError::Linking(failure)) => failure,
        other => panic!("expected a linking failure, got {:?}", other.err()),
    }
}

#[test]
fn ctrl_c_with_a_withdraw_the_node_confirmed_says_the_code_no_longer_works() {
    let account = account_with_one_device();
    let profile: Profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let mut linking = shown_invitation(&account.address).await;
        let code = linking.code().unwrap().to_text();
        let failure = aborted(&mut linking).await;
        assert!(
            matches!(failure, LinkingFailure::CancelledWhileInviting),
            "{failure:?}"
        );
        let offered = offer(
            &profile,
            &crate::notice_support::connector(),
            &code,
            &mut Interrupt::never(),
        )
        .await;
        assert!(
            offered.is_err(),
            "the withdrawn code is refused at the node"
        );
    });
}

#[test]
fn ctrl_c_with_a_node_that_cannot_confirm_the_withdraw_says_the_code_may_still_work() {
    let account = account_with_one_device();
    block_on(async {
        let mut linking = shown_invitation(&account.address).await;
        drop(account.node);
        let failure = aborted(&mut linking).await;
        assert!(
            matches!(failure, LinkingFailure::CancelledCodeMayBeLive),
            "{failure:?}"
        );
    });
}

/// The first poll of a network read yields before it ends, and `join!` polls
/// the wait first, so Ctrl-C finds the read in flight. The read is asked to
/// cancel and ends with the withdraw: the code is refused at the node and the
/// line is the node's answer.
#[test]
fn ctrl_c_that_finds_the_read_running_still_withdraws_the_code_at_the_node() {
    let account = account_with_one_device();
    let profile: Profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let mut linking = shown_invitation(&account.address).await;
        let code = linking.code().unwrap().to_text();
        let (mut interrupt, press) = Interrupt::on_demand();
        let (mut out, mut notes) = (Vec::new(), Vec::new());
        let pressed = async {
            press.send(true).unwrap();
        };
        let (ended, ()) = tokio::join!(
            wait_for_an_account(&mut linking, &mut interrupt, &mut out, &mut notes),
            pressed
        );
        assert!(
            matches!(
                ended,
                Err(CommandError::Linking(
                    LinkingFailure::CancelledWhileInviting
                ))
            ),
            "{:?}",
            ended.err()
        );
        let offered = offer(
            &profile,
            &crate::notice_support::connector(),
            &code,
            &mut Interrupt::never(),
        )
        .await;
        assert!(
            offered.is_err(),
            "the withdrawn code is refused at the node"
        );
    });
}

/// What the inviting phase ends with, for a node that is gone and a Ctrl-C
/// that finds the read running or comes before it.
async fn inviting_ended(
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    press: bool,
) -> CommandError {
    let (mut interrupt, sender) = Interrupt::on_demand();
    let (mut out, mut notes) = (Vec::new(), Vec::new());
    let pressed = async {
        if press {
            sender.send(true).unwrap();
        }
    };
    let (ended, ()) = tokio::join!(
        inviting_phase(linking, &mut interrupt, &mut out, &mut notes),
        pressed
    );
    ended.expect_err("the phase ended without an account")
}

#[test]
fn a_read_that_fails_with_the_node_gone_says_the_code_may_still_work() {
    let account = account_with_one_device();
    block_on(async {
        let mut linking = shown_invitation(&account.address).await;
        drop(account.node);
        let ended = inviting_ended(&mut linking, false).await;
        let text = chain_text(&ended);
        assert!(text.starts_with(MAY_STILL_WORK_LINE), "{text}");
        assert!(text.contains(": not linked; "), "{text}");
    });
}

#[test]
fn ctrl_c_during_a_read_with_the_node_gone_says_the_code_may_still_work() {
    let account = account_with_one_device();
    block_on(async {
        let mut linking = shown_invitation(&account.address).await;
        drop(account.node);
        let ended = inviting_ended(&mut linking, true).await;
        let text = chain_text(&ended);
        assert!(text.contains(MAY_STILL_WORK), "{text}");
    });
}

#[test]
fn a_closed_output_after_the_code_was_shown_withdraws_the_invitation() {
    let account = account_with_one_device();
    let profile: Profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let mut linking = shown_invitation(&account.address).await;
        let code = linking.code().unwrap().to_text();
        let ended = inviting_phase(
            &mut linking,
            &mut Interrupt::never(),
            &mut ClosedPipe,
            &mut Vec::new(),
        )
        .await;
        assert!(
            matches!(ended, Err(CommandError::Output(_))),
            "{:?}",
            ended.err()
        );
        let offered = offer(
            &profile,
            &crate::notice_support::connector(),
            &code,
            &mut Interrupt::never(),
        )
        .await;
        assert!(
            offered.is_err(),
            "the withdrawn code is refused at the node"
        );
    });
}

#[test]
fn a_closed_output_with_the_node_gone_says_the_code_may_still_work() {
    let account = account_with_one_device();
    block_on(async {
        let mut linking = shown_invitation(&account.address).await;
        drop(account.node);
        let ended = inviting_phase(
            &mut linking,
            &mut Interrupt::never(),
            &mut ClosedPipe,
            &mut Vec::new(),
        )
        .await;
        let text = chain_text(&ended.expect_err("the output is closed"));
        assert!(text.contains(MAY_STILL_WORK), "{text}");
    });
}
