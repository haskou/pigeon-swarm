// SPDX-License-Identifier: AGPL-3.0-only
//! The gate of `approve-link` over a real profile: the password that confirms
//! the send is read after its prompt, hidden on a terminal, passed to the
//! profile's real Argon2id once, and a wrong one is refused with nothing
//! authorized. The profile is the first device of the account `notice_support`
//! makes at the test cost.

use std::sync::Arc;

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::{
    clock::SystemClock,
    monotonic::{ManualMonotonicClock, SuspendCountingClock},
    terminal::Echo,
};
use pigeon_sdk::{
    Profile,
    linking::{NewDeviceLinking, NodeAddresses, Watch},
};

use crate::{
    commands::{
        CommandError,
        linking::{
            AcceptedLinking, GATE_PROMPT, Interrupt, Lines, LinkingFailure, LiveLinking,
            OwnPending, PendingSide, code_screen, confirm_listing_number, gate, offer, show_code,
        },
        tests::block_on,
    },
    notice_support::{PASSWORD, account_with_one_device, reopen},
    scripted::Scripted,
};

#[test]
fn the_gate_reads_one_hidden_password_after_its_prompt_and_refuses_a_wrong_one() {
    let account = account_with_one_device();
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let mut lines = Lines::new(Scripted::terminal(b"not the password\nyes\n"));
        let mut notes = Vec::new();
        let refused = gate(
            &profile,
            &mut lines,
            true,
            &mut Interrupt::never(),
            &mut notes,
        )
        .await;
        assert!(
            matches!(
                refused,
                Err(CommandError::Linking(LinkingFailure::WrongPassword))
            ),
            "{:?}",
            refused.as_ref().err()
        );
        assert_eq!(notes, format!("{GATE_PROMPT}\n").into_bytes());
        let source = lines.into_inner().unwrap();
        assert_eq!(source.echoes, [Echo::Hidden]);
        assert_eq!(source.rest(), b"yes\n", "one line was read, no more");

        let mut lines = Lines::new(Scripted::piped(format!("{PASSWORD}\n").as_bytes()));
        let mut notes = Vec::new();
        let authorization = gate(
            &profile,
            &mut lines,
            false,
            &mut Interrupt::never(),
            &mut notes,
        )
        .await
        .expect("the right password authorizes the send");
        drop(authorization);
        assert!(notes.is_empty(), "no prompt on a pipe");
    });
}

#[test]
fn ctrl_c_before_the_gate_reads_no_password() {
    let account = account_with_one_device();
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let input = format!("{PASSWORD}\n");
        let mut lines = Lines::new(Scripted::piped(input.as_bytes()));
        let cancelled = gate(
            &profile,
            &mut lines,
            false,
            &mut Interrupt::already(),
            &mut Vec::new(),
        )
        .await;
        assert!(
            matches!(
                cancelled,
                Err(CommandError::Linking(LinkingFailure::CancelledBeforeSend))
            ),
            "{:?}",
            cancelled.as_ref().err()
        );
        assert_eq!(lines.into_inner().unwrap().rest(), input.as_bytes());
    });
}

/// The check code the existing device shows for the pasted code is the one
/// the new device computes for its own invitation.
#[test]
fn the_offer_shows_the_new_devices_check_code() {
    let account = account_with_one_device();
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let invitation = NewDeviceLinking::publish(
            crate::notice_support::connector(),
            std::slice::from_ref(&account.address),
            Arc::new(SystemClock),
            SuspendCountingClock::process(),
        )
        .await
        .unwrap();
        let code = invitation.code().unwrap().to_text();
        let offered = offer(
            &profile,
            &crate::notice_support::connector(),
            &code,
            &mut Interrupt::never(),
        )
        .await
        .unwrap();
        assert_eq!(offered.check_code(), &invitation.check_code().unwrap());
    });
}

/// A refused account number on the existing device ends the pending linking
/// of the profile at once ("the linking is ended"), not only when the
/// process exits: the real send leaves it pending, the refusal leaves none,
/// and the listing's own view of the pending linking (the deadline check of
/// its waits) follows both.
#[test]
fn a_refused_account_number_ends_the_pending_linking_of_the_profile() {
    let account = account_with_one_device();
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let invitation = NewDeviceLinking::publish(
            crate::notice_support::connector(),
            std::slice::from_ref(&account.address),
            Arc::new(SystemClock),
            SuspendCountingClock::process(),
        )
        .await
        .unwrap();
        let code = invitation.code().unwrap().to_text();
        let offered = offer(
            &profile,
            &crate::notice_support::connector(),
            &code,
            &mut Interrupt::never(),
        )
        .await
        .unwrap();
        let mut lines = Lines::new(Scripted::piped(format!("{PASSWORD}\nno\n").as_bytes()));
        let authorization = gate(
            &profile,
            &mut lines,
            false,
            &mut Interrupt::never(),
            &mut Vec::new(),
        )
        .await
        .unwrap();
        Box::pin(profile.send_linking(offered.confirm_displayed_match(), authorization))
            .await
            .unwrap();
        assert!(
            profile.linking().lock().await.pending().is_some(),
            "the send leaves a pending linking"
        );
        assert!(!OwnPending(profile.linking()).over().await);

        let refused = confirm_listing_number(
            &mut OwnPending(profile.linking()),
            &mut lines,
            &mut Interrupt::never(),
            &mut Vec::new(),
        )
        .await;
        assert!(
            matches!(
                refused,
                Err(CommandError::Linking(
                    LinkingFailure::ExistingNumbersNotConfirmed
                ))
            ),
            "{:?}",
            refused.as_ref().err()
        );
        assert!(
            profile.linking().lock().await.pending().is_none(),
            "the refusal ended the linking"
        );
        assert!(
            OwnPending(profile.linking()).over().await,
            "the listing sees the linking over"
        );
    });
}

/// The new device shows its own code on standard output, one line and nothing
/// else, between the two halves of its screen on standard error, which carry
/// the check code of its invitation (section 1).
#[test]
fn the_new_device_shows_its_code_alone_on_standard_output_inside_its_screen() {
    let account = account_with_one_device();
    block_on(async {
        let invitation = NewDeviceLinking::publish(
            crate::notice_support::connector(),
            std::slice::from_ref(&account.address),
            Arc::new(SystemClock),
            SuspendCountingClock::process(),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        let mut notes = Vec::new();
        show_code(&invitation, &mut out, &mut notes).unwrap();
        let code = invitation.code().unwrap().to_text();
        assert_eq!(out, [code.as_bytes(), b"\n"].concat());
        let screen = code_screen(&invitation.check_code().unwrap());
        assert_eq!(
            String::from_utf8(notes).unwrap(),
            format!("{}\n{}", screen.before, screen.after)
        );
    });
}

/// A new device on a stopped monotonic clock whose invitation `profile` really
/// answered (offer, gate, send), polled until it holds the account. A linking
/// the profile still has pending from an earlier call is ended first.
async fn accepted_invitation(
    address: &str,
    profile: &Profile,
    monotonic: &ManualMonotonicClock,
) -> NewDeviceLinking<Libp2pConnector> {
    let mut invitation = NewDeviceLinking::publish(
        crate::notice_support::connector(),
        &[address.to_owned()],
        Arc::new(SystemClock),
        Arc::new(monotonic.clone()),
    )
    .await
    .unwrap();
    profile.linking().lock().await.cancel_pending();
    let code = invitation.code().unwrap().to_text();
    let offered = offer(
        profile,
        &crate::notice_support::connector(),
        &code,
        &mut Interrupt::never(),
    )
    .await
    .unwrap();
    let mut lines = Lines::new(Scripted::piped(format!("{PASSWORD}\n").as_bytes()));
    let authorization = gate(
        profile,
        &mut lines,
        false,
        &mut Interrupt::never(),
        &mut Vec::new(),
    )
    .await
    .unwrap();
    Box::pin(profile.send_linking(offered.confirm_displayed_match(), authorization))
        .await
        .unwrap();
    for _ in 0..200 {
        match Box::pin(invitation.poll()).await.unwrap() {
            Watch::Accepted => return invitation,
            Watch::Waiting => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            other => panic!("the invitation ended: {other:?}"),
        }
    }
    panic!("the account never arrived");
}

/// The account-number step of the new device runs on the SDK's linking:
/// Ctrl-C there wipes the held account (`cancel`), and the step's deadline
/// is the SDK's own, which wipes it once the reply would be late
/// (`expire_if_due`, spec section 3.2 step 3).
#[test]
fn the_account_number_step_wipes_the_held_account_on_ctrl_c_and_at_its_deadline() {
    let account = account_with_one_device();
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    let nodes = NodeAddresses {
        own_node: account.address.clone(),
        reply_node: account.address.clone(),
        directory_nodes: vec![account.address.clone()],
    };
    block_on(async {
        let monotonic = ManualMonotonicClock::stopped();
        let mut invitation = accepted_invitation(&account.address, &profile, &monotonic).await;
        let mut live = LiveLinking {
            linking: &mut invitation,
            nodes: &nodes,
            connector: &crate::notice_support::connector(),
        };
        assert!(live.account_number().is_some());
        live.cancel().await;
        assert!(live.account_number().is_none(), "Ctrl-C wiped the account");

        let monotonic = ManualMonotonicClock::stopped();
        let mut invitation = accepted_invitation(&account.address, &profile, &monotonic).await;
        let mut live = LiveLinking {
            linking: &mut invitation,
            nodes: &nodes,
            connector: &crate::notice_support::connector(),
        };
        assert_eq!(live.expire_if_due().await, None, "not due yet");
        assert!(live.account_number().is_some());
        monotonic.advance(std::time::Duration::from_mins(11));
        assert!(live.expire_if_due().await.is_some(), "the reply is late");
        assert!(
            live.account_number().is_none(),
            "the deadline wiped the account"
        );
    });
}
