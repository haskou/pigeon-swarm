// SPDX-License-Identifier: AGPL-3.0-only
//! Step 3 on the new device (spec section 3.2; ADR 0025 sections 2.8.3 and
//! 2.8.4, rule A6): the account that arrived is shown as its account number,
//! and only an exact `yes` confirms it. Every other answer, the end of input
//! and a failed read send the reply of kind "refused" once and wipe; the
//! reply cut-off (10 minutes after the acceptance) and Ctrl-C wipe while the
//! question waits, without waiting for the line.
//!
//! The step works on [`AcceptedLinking`], so that its order is tested on a
//! scripted linking; `link-device` gives it the SDK's `NewDeviceLinking`.

use std::{
    future::Future,
    io::{Read, Write},
};

use pigeon_sdk::{
    LinkingError,
    linking::{RefusalOutcome, WipeReason},
    linking_code::CheckCode,
};

use super::{
    LinkingFailure,
    refusal::{refusal_told, wiped},
    screens::new_device_account_number,
    wait::{Deadline, Interrupt, Lines, Waited, race},
};
use crate::commands::{CommandError, revoke_device::answer};

/// The new device's linking once an account was accepted, as step 3 uses it;
/// its deadline is the SDK's `expire_if_due`.
pub trait AcceptedLinking {
    /// The account number to show, while the account is held and unanswered.
    fn account_number(&self) -> Option<CheckCode>;

    /// Records the user's yes (`confirm_account_number`).
    ///
    /// # Errors
    /// The SDK's refusal when no account is held.
    fn confirm(&mut self) -> Result<(), LinkingError>;

    /// The user did not say yes: the reply of kind "refused" once, then the
    /// wipe (`numbers_differ`).
    fn refuse(&mut self) -> impl Future<Output = Result<RefusalOutcome, LinkingError>>;

    /// Withdraws and wipes (`cancel`).
    fn cancel(&mut self) -> impl Future<Output = ()>;

    /// Wipes when the reply cut-off or the hard cap passed (`expire_if_due`).
    fn expire_if_due(&mut self) -> impl Future<Output = Option<WipeReason>>;
}

/// The deadline of step 3: the SDK's own check, which wipes when it is over.
struct ReplyCutOff<'linking, L>(&'linking mut L);

impl<L: AcceptedLinking> Deadline for ReplyCutOff<'_, L> {
    type End = WipeReason;

    async fn check(&mut self) -> Option<WipeReason> {
        self.0.expire_if_due().await
    }
}

/// Shows the account number on `notes` and waits for the answer on `lines`.
/// `Ok` only after an exact `yes`, with the confirmation recorded.
///
/// # Errors
/// [`LinkingFailure::NewDeviceNumbersNotConfirmed`] for every other answer
/// (after the refusal was sent, or not); the failure of the wipe reason when
/// the deadline passed; [`LinkingFailure::CancelledAfterAcceptance`] for
/// Ctrl-C; [`CommandError::Terminal`] when standard error cannot be written.
pub async fn confirm_account_number<L, S>(
    linking: &mut L,
    lines: &mut Lines<S>,
    interrupt: &mut Interrupt,
    notes: &mut impl Write,
) -> Result<(), CommandError>
where
    L: AcceptedLinking,
    S: Read + Send + 'static,
{
    let Some(number) = linking.account_number() else {
        return Err(LinkingFailure::NewDeviceFailed(LinkingError::NewDeviceOutOfOrder).into());
    };
    notes.write_all(new_device_account_number(&number).as_bytes())?;
    notes.flush()?;
    let answered = race(
        || lines.read(|source| answer::confirmed(source)),
        interrupt,
        &mut ReplyCutOff(linking),
    )
    .await;
    match answered {
        Waited::Read(Some(Ok(()))) => {
            linking.confirm().map_err(LinkingFailure::NewDeviceFailed)?;
            Ok(())
        }
        Waited::Read(Some(Err(_)) | None) => {
            let told = linking.refuse().await.as_ref().is_ok_and(refusal_told);
            Err(LinkingFailure::NewDeviceNumbersNotConfirmed { told }.into())
        }
        Waited::Over(reason) => Err(wiped(reason, true).into()),
        Waited::Interrupted => {
            linking.cancel().await;
            Err(LinkingFailure::CancelledAfterAcceptance.into())
        }
    }
}
