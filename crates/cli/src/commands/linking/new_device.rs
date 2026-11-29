// SPDX-License-Identifier: AGPL-3.0-only
//! `link-device`, the new device's side of flow F06 (spec section 3.2,
//! "Linking a device"; ADR 0025 sections 2.6 to 2.8.5), over the SDK's
//! [`NewDeviceLinking`] and [`MemoryDrafter`]. The command holds no protocol,
//! key or seed logic: it shows what the SDK computed, asks the one question,
//! and passes the answer back.
//!
//! The order: the profile path and the new password are checked before any
//! request (no publish token is spent on a run that cannot finish); the
//! invitation is published (N0) and only then is the code shown with its check
//! code; the queue is read until an account arrives (N1 to N7); the account
//! number is shown and must get an exact `yes` before the reply goes; the
//! device waits for its listing (LV12) and only then writes its profile and
//! publishes its keys. Nothing is written to disk before the listing.

use std::{
    future::Future,
    io::{self, Write},
    sync::Arc,
};

use pigeon_platform::{
    clock::SystemClock,
    monotonic::SuspendCountingClock,
    terminal::{SecretLines as _, UnbufferedStdin, hidden_input_supported},
};
use pigeon_sdk::{
    Libp2pConnector, LinkingError, MAX_ONE_TIME_PREKEYS_PER_PUBLISH, Profile,
    linking::{Linked, NewDeviceLinking, NodeAddresses, ReplyOutcome, WaitEnd, Watch},
    linking_code::CheckCode,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    new_device_draft::{MemoryDrafter, publish_new_device_keys},
};
use zeroize::Zeroizing;

use super::{
    LinkingFailure,
    accepted::{AcceptedLinking, confirm_account_number},
    refusal::{cancelled_while_inviting, wiped, with_the_withdrawal},
    screens::{RESTARTED_LINE, code_screen, grants_pending_line, linked_line},
    wait::{Interrupt, Lines, or_interrupt},
};
use crate::{
    args::LinkDeviceArgs,
    commands::{CommandError, check_password_can_be_hidden},
    profile::{new_profile_password, profile_environment},
};

/// `link-device`: links this device to an account and writes its profile at
/// `--profile` once the account lists it. Standard output gets the code and the
/// result line; standard error everything else.
///
/// # Errors
/// [`CommandError::Linking`] for every way the linking ends without a link
/// (each with its own line); the profile and password errors of
/// `create-identity` before anything is published.
pub fn link_device(args: &LinkDeviceArgs) -> Result<(), CommandError> {
    let mut stdin = UnbufferedStdin::new().map_err(CommandError::Terminal)?;
    check_password_can_be_hidden(stdin.is_terminal(), hidden_input_supported())?;
    let drafter = drafter_for(args, &mut stdin)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut interrupt = Interrupt::catch();
        let linking = publish(&args.node, &mut interrupt).await?;
        Box::pin(run(
            args,
            &drafter,
            linking,
            Lines::new(stdin),
            &mut interrupt,
        ))
        .await
    })
}

/// The drafter of the new profile, with its password: refused when the path
/// is taken or the password cannot be set (A0), before any request.
fn drafter_for(
    args: &LinkDeviceArgs,
    stdin: &mut UnbufferedStdin,
) -> Result<MemoryDrafter, CommandError> {
    let password: Zeroizing<Vec<u8>> =
        new_profile_password(&args.profile, args.first_run, stdin, &mut io::stderr())?;
    let text = std::str::from_utf8(&password).map_err(|_| LinkingFailure::PasswordUnusable)?;
    let environment = profile_environment().with_first_run_choice(args.first_run);
    Ok(MemoryDrafter::new(text, environment).map_err(|_| LinkingFailure::PasswordUnusable)?)
}

/// Publishes the invitation at `node` (N0).
async fn publish(
    node: &str,
    interrupt: &mut Interrupt,
) -> Result<NewDeviceLinking<Libp2pConnector>, LinkingFailure> {
    // The wait of the linking is timed on the clock that counts a suspend
    // (ADR 0025 section 2.8.5): a laptop that sleeps through the 12 minutes
    // ends the wait. One clock for this process, started here.
    let monotonic = Arc::new(SuspendCountingClock::start());
    let nodes = [node.to_owned()];
    let published =
        NewDeviceLinking::publish(Libp2pConnector, &nodes, Arc::new(SystemClock), monotonic);
    or_interrupt(published, interrupt)
        .await
        .ok_or(LinkingFailure::CancelledWhileInviting)?
        .map_err(LinkingFailure::NotPublished)
}

/// Everything after the publication: the code, the account, the answer, the
/// reply, the listing and the profile.
async fn run(
    args: &LinkDeviceArgs,
    drafter: &MemoryDrafter,
    mut linking: NewDeviceLinking<Libp2pConnector>,
    mut lines: Lines<UnbufferedStdin>,
    interrupt: &mut Interrupt,
) -> Result<(), CommandError> {
    let addresses = NodeAddresses {
        own_node: args.node.clone(),
        reply_node: args.node.clone(),
        directory_nodes: vec![args.node.clone()],
    };
    let mut out = io::stdout();
    let mut notes = io::stderr();
    Box::pin(inviting_phase(
        &mut linking,
        interrupt,
        &mut out,
        &mut notes,
    ))
    .await?;
    let mut accepted = LiveLinking {
        linking: &mut linking,
        nodes: &addresses,
    };
    confirm_account_number(&mut accepted, &mut lines, interrupt, &mut notes).await?;
    Box::pin(reply(&mut linking, drafter, &addresses, interrupt)).await?;
    let linked = wait_for_the_listing(&mut linking, interrupt).await?;
    activate(args, drafter, *linked, &mut out, &mut notes).await
}

/// The inviting phase: shows the code and waits for an account. The one exit
/// of every way it fails: the invitation is withdrawn once and, when the node
/// did not confirm it, the line says that the code may still work.
pub(in crate::commands) async fn inviting_phase(
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    interrupt: &mut Interrupt,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let ended = match show_code(linking, out, notes) {
        Ok(()) => wait_for_an_account(linking, interrupt, out, notes).await,
        Err(error) => Err(error),
    };
    match ended {
        Ok(()) => Ok(()),
        // A phase that ended by its own wipe finds nothing open here.
        Err(error) => Err(with_the_withdrawal(error, linking.cancel().await)),
    }
}

/// Writes the code (standard output) and its screen (standard error).
pub(in crate::commands) fn show_code(
    linking: &NewDeviceLinking<Libp2pConnector>,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let code = linking
        .code()
        .map_err(LinkingFailure::NewDeviceFailed)?
        .to_text();
    let check_code = linking
        .check_code()
        .map_err(LinkingFailure::NewDeviceFailed)?;
    let screen = code_screen(&check_code);
    writeln!(notes, "{}", screen.before)?;
    out.write_all(code.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(CommandError::Output)?;
    notes.write_all(screen.after.as_bytes())?;
    notes.flush()?;
    Ok(())
}

/// Reads the invitation's queue until an account is accepted (N1 to N7). A
/// restarted invitation shows its new code; the expiry, a second account and
/// a cancel end the linking with everything wiped by the SDK. Ctrl-C, while a
/// read or the pause between two reads runs, withdraws the invitation at the
/// node and wipes (N8); the line it ends with says whether the node confirmed
/// the withdraw. Only the cancel it ends with is its own: the failure of a read
/// is withdrawn by [`inviting_phase`]. A read that Ctrl-C finds running is not
/// dropped: it is asked to cancel through the SDK's cancel handle and ends with
/// the withdraw, so the line is the node's answer to it.
pub(in crate::commands) async fn wait_for_an_account(
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    interrupt: &mut Interrupt,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    while !interrupt.came() {
        let cancel = linking.cancel_handle();
        let polled = cancellable(Box::pin(linking.poll()), cancel, interrupt).await;
        let watch = match polled {
            Ok(watch) => watch,
            // `inviting_phase` withdraws the invitation and reports the answer.
            Err(error) => return Err(LinkingFailure::NewDeviceFailed(error).into()),
        };
        match watch {
            Watch::Accepted => return Ok(()),
            Watch::Waiting => {
                let pause = tokio::time::sleep(MIN_RECEIVE_POLL_INTERVAL);
                if or_interrupt(pause, interrupt).await.is_none() {
                    break;
                }
            }
            Watch::Restarted => {
                writeln!(notes, "{RESTARTED_LINE}")?;
                show_code(linking, out, notes)?;
            }
            Watch::Expired => return Err(LinkingFailure::CodeExpired.into()),
            Watch::AnotherDeviceAnswered => {
                return Err(LinkingFailure::AnotherDeviceAnswered.into());
            }
            Watch::Cancelled(withdrawal) => return Err(cancelled_while_inviting(withdrawal).into()),
        }
    }
    Err(cancelled_while_inviting(linking.cancel().await).into())
}

/// The accepted linking as the account-number step sees it.
pub(in crate::commands) struct LiveLinking<'linking> {
    pub(in crate::commands) linking: &'linking mut NewDeviceLinking<Libp2pConnector>,
    pub(in crate::commands) nodes: &'linking NodeAddresses,
}

impl AcceptedLinking for LiveLinking<'_> {
    fn account_number(&self) -> Option<CheckCode> {
        self.linking.account_number()
    }

    fn confirm(&mut self) -> Result<(), LinkingError> {
        self.linking.confirm_account_number()
    }

    async fn refuse(&mut self) -> Result<pigeon_sdk::linking::RefusalOutcome, LinkingError> {
        self.linking
            .numbers_differ(&Libp2pConnector, self.nodes)
            .await
    }

    async fn cancel(&mut self) {
        // An account was accepted: N7 closed the invitation, or the node's own
        // expiry removes it (the close is best effort and logged), so this step
        // has no withdraw to report.
        let _withdrawal = self.linking.cancel().await;
    }

    async fn expire_if_due(&mut self) -> Option<pigeon_sdk::linking::WipeReason> {
        self.linking.expire_if_due().await
    }
}

/// Runs `work` on the linking; Ctrl-C asks the linking to wipe itself at its
/// next step, and `work` then ends with that wipe.
async fn cancellable<T>(
    work: impl Future<Output = T>,
    cancel: pigeon_sdk::linking::CancelHandle,
    interrupt: &mut Interrupt,
) -> T {
    tokio::pin!(work);
    tokio::select! {
        biased;
        () = interrupt.wait() => {
            cancel.cancel();
            work.await
        }
        value = &mut work => value,
    }
}

/// Sends the one reply after the user's yes (R3, the keys, the seal, the put).
async fn reply(
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    drafter: &MemoryDrafter,
    nodes: &NodeAddresses,
    interrupt: &mut Interrupt,
) -> Result<(), LinkingFailure> {
    let cancel = linking.cancel_handle();
    let sent = cancellable(
        Box::pin(linking.send_reply(&Libp2pConnector, drafter, nodes)),
        cancel,
        interrupt,
    )
    .await;
    match sent {
        Ok(ReplyOutcome::Sent) => Ok(()),
        Ok(ReplyOutcome::Wiped(reason)) => Err(wiped(reason, true)),
        Err(error) => {
            let _withdrawal = linking.cancel().await;
            Err(LinkingFailure::NewDeviceFailed(error))
        }
    }
}

/// Waits for the account's `DeviceList` to list this device (LV12).
async fn wait_for_the_listing(
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    interrupt: &mut Interrupt,
) -> Result<Box<Linked>, LinkingFailure> {
    let cancel = linking.cancel_handle();
    let ended = cancellable(Box::pin(linking.wait(&Libp2pConnector)), cancel, interrupt).await;
    match ended {
        Ok(WaitEnd::Linked(linked)) => Ok(linked),
        Ok(WaitEnd::Wiped(reason)) => Err(wiped(reason, true)),
        Err(error) => {
            let _withdrawal = linking.cancel().await;
            Err(LinkingFailure::NewDeviceFailed(error))
        }
    }
}

/// Writes the profile from the listing, publishes the device's bundle and
/// one-time prekeys, and says which device this is. A refused activation ends
/// the linking: the draft is wiped, and the files the activation could not
/// remove are told to the user (ADR 0025 R19) before the refusal.
async fn activate(
    args: &LinkDeviceArgs,
    drafter: &MemoryDrafter,
    linked: Linked,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let device = linked.device_id();
    // Argon2id runs to open the new profile: off the runtime's workers.
    let activated =
        tokio::task::block_in_place(|| drafter.activate(&linked, &args.profile.profile));
    let profile = match activated {
        Ok(profile) => profile,
        Err(reason) => {
            tokio::task::block_in_place(|| wipe_after_a_refusal(drafter, linked, notes));
            return Err(LinkingFailure::activation_failed(device, reason).into());
        }
    };
    tracing::info!("profile created");
    publish_new_device_keys(
        &linked,
        &profile,
        &Libp2pConnector,
        &args.node,
        MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
        &SystemClock,
    )
    .await
    .map_err(|reason| LinkingFailure::KeysNotPublished { device, reason })?;
    let fingerprint = own_fingerprint(&profile)?;
    writeln!(out, "{}", linked_line(device, &fingerprint)).map_err(CommandError::Output)?;
    if let Some(line) = grants_pending_line(profile.grants_pending()?) {
        writeln!(notes, "{line}")?;
    }
    Ok(())
}

/// Wipes the draft of a refused activation, the seed first, and tells the user, one line per
/// path, of the files that the wipe could not clear.
fn wipe_after_a_refusal(drafter: &MemoryDrafter, linked: Linked, notes: &mut impl Write) {
    let (_, _, provisioning, draft) = linked.into_parts();
    drop(provisioning);
    let report = drafter.wipe(draft);
    for left in report.iter() {
        let name = left.database_path().file_name().unwrap_or_default();
        let line = LinkingFailure::leftover_line(left.class(), left.profile_directory(), name);
        // The refusal is what the command fails with: a standard error that cannot be written
        // has nowhere to tell more.
        let _unreported = writeln!(notes, "{line}");
    }
}

/// The fingerprint of this device's own key, from the one read of the own
/// device rows (the row `devices` shows with `(this device)`).
fn own_fingerprint(profile: &Profile) -> Result<String, CommandError> {
    let rows = profile.own_device_rows()?;
    rows.iter()
        .find(|row| row.is_this_device())
        .map(|row| row.fingerprint().to_string())
        .ok_or(CommandError::Linking(LinkingFailure::NewDeviceFailed(
            LinkingError::NewDeviceOutOfOrder,
        )))
}
