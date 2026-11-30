// SPDX-License-Identifier: AGPL-3.0-only
//! Every way a linking command ends without a link, each with its own line
//! (spec section 3.2, "Linking a device"; ADR 0025 sections 2.7 to 2.8.5). The
//! line goes to standard error after `pigeon-cli: `, and the command exits 1
//! (`docs/guide/cli.md`, "Exit codes"). The typed refusals of the SDK keep
//! their own text; what is added says what the refusal left behind: nothing
//! sent, nothing listed (with the seed already sent), nothing written.
//!
//! Every match over an SDK outcome here lists each variant: a new variant must
//! get its line before this compiles. No variant carries input bytes, a
//! password, a code or a key: only SDK errors and counts.

use std::{
    ffi::{OsStr, OsString},
    path::Path,
};

use pigeon_sdk::{
    DeviceId, LinkingError, ProfileError, SendError,
    error::SdkError,
    linking::{NotSent, RefusalOutcome, StepFourError, WipeReason, Withdrawal},
    new_device_draft::{ActivationError, LeftoverClass, PublishKeysError},
};

use super::screens::SENT_NOTE;
use crate::commands::CommandError;

/// Why a linking command ended without a link.
#[derive(Debug, thiserror::Error)]
pub enum LinkingFailure {
    /// The new device could not publish its invitation (N0): no code exists.
    #[error("no code was shown")]
    NotPublished(#[source] LinkingError),
    /// The password of the new profile cannot be set (it is not text, or the
    /// drafter refused it), so no profile can take it.
    #[error("the password of the new profile cannot be used; no code was shown")]
    PasswordUnusable,
    /// The code expired, with its grace, before an existing device sent its
    /// account (`Watch::Expired`).
    #[error(
        "not linked: the code expired before an existing device sent its account; nothing was \
         received"
    )]
    CodeExpired,
    /// Two different accounts answered the invitation (N6).
    #[error(
        "not linked: {}; nothing was accepted",
        LinkingError::AnotherDeviceAnswered
    )]
    AnotherDeviceAnswered,
    /// The read of the invitation's queue failed: everything was wiped.
    #[error("not linked; everything received was wiped and nothing was written")]
    NewDeviceFailed(#[source] LinkingError),
    /// Ctrl-C on the new device while its code was shown.
    #[error(
        "cancelled: nothing was received; the code no longer works (at the latest when its 2 \
         minutes end)"
    )]
    CancelledWhileInviting,
    /// Ctrl-C on the new device while its code was shown, and the node did not
    /// confirm the withdraw: the code lives until the invitation's own expiry
    /// (spec section 3.8.5, lifetime table, row "Invitation": 2 minutes; section
    /// 3.2 step 1).
    #[error(
        "cancelled: nothing was received; the node did not confirm that the code was withdrawn, \
         so it may still work until its 2 minutes end"
    )]
    CancelledCodeMayBeLive,
    /// Any other end of the inviting phase (`cause`) after which the node did
    /// not confirm the withdraw either: the code may still work until its
    /// expiry (2 minutes, as for [`LinkingFailure::CancelledCodeMayBeLive`]).
    #[error(
        "the node did not confirm that the code was withdrawn, so it may still work until its 2 \
         minutes end"
    )]
    InvitationMayBeLive {
        /// What ended the inviting phase.
        #[source]
        cause: Box<CommandError>,
    },
    /// Ctrl-C on the new device after an account arrived.
    #[error("cancelled: everything received was wiped and nothing was written")]
    CancelledAfterAcceptance,
    /// The user of the new device did not confirm the account number (A3 not
    /// yes); `told` says whether the reply of kind "refused" reached the
    /// existing device.
    #[error(
        "not linked: the account numbers were not confirmed; everything received was wiped and \
         nothing was written. {}",
        if *.told { "The existing device was told." } else { "The existing device ends the linking within 10 minutes." }
    )]
    NewDeviceNumbersNotConfirmed {
        /// The reply of kind "refused" was put.
        told: bool,
    },
    /// No reply went within 10 minutes of the acceptance (LV10), or the reply
    /// was cut off.
    #[error(
        "not linked: no answer within 10 minutes; everything received was wiped and nothing was \
         written"
    )]
    NoReplyInTime,
    /// The account did not list this device within 12 minutes (LV12).
    #[error(
        "not linked: the existing device did not list this device within 12 minutes; everything \
         received was wiped and nothing was written"
    )]
    NotListedInTime,
    /// A verified newer list revokes this device's key.
    #[error(
        "not linked: the account's device list revokes this device's key; everything received \
         was wiped"
    )]
    KeyRevoked,
    /// R3: the device that sent the account is not an active device of it.
    #[error(
        "not linked: the device that sent the account is not an active device of it; \
         everything received was wiped"
    )]
    InitiatorNotActive,
    /// The account lists this device, but its profile could not be written
    /// (ADR 0025 R11).
    #[error(
        "the account lists this device as device {}: revoke device {} from the existing device \
         (revoke-device) and link again. Its profile could not be written and everything \
         received was wiped",
        .device.get(), .device.get()
    )]
    NotActivated {
        /// The id the listing gave.
        device: DeviceId,
        /// Why the activation failed.
        #[source]
        reason: ActivationError,
    },
    /// The account lists this device and its profile is written, but it was not opened
    /// (`ActivationError::NotOpened`, `ActivationError::WrittenUnsynced`; ADR 0025 R19): the
    /// profile is the one of a listed device, so it is opened again, never revoked.
    #[error(
        "this device is linked as device {} and its profile is written, but it was not opened; \
         open it again with the same --profile path and password",
        .device.get()
    )]
    WrittenNotOpened {
        /// The id the listing gave.
        device: DeviceId,
        /// Why the profile was not opened.
        #[source]
        reason: ActivationError,
    },
    /// The profile is written, but the bundle and prekeys were not published.
    #[error(
        "this device is linked as device {} and its profile is written, but its keys were not \
         published",
        .device.get()
    )]
    KeysNotPublished {
        /// The id of this device.
        device: DeviceId,
        /// Why the publication failed.
        #[source]
        reason: PublishKeysError,
    },
    /// The existing device could not open its own mailbox: after the gate,
    /// before the send.
    #[error("nothing was sent")]
    MailboxUnavailable(#[source] SdkError),
    /// The code, or the offer made from it (E1 to E7), was refused.
    #[error("nothing was sent")]
    CodeRefused(#[source] LinkingError),
    /// The check code was not confirmed (E8).
    #[error("not sent: the check code was not confirmed; nothing was sent")]
    CheckCodeNotConfirmed,
    /// The gate refused the password. The refusal of the key wraps is not
    /// kept: it would tell a wrong password from an edited key file.
    #[error("the password is wrong; nothing was sent")]
    WrongPassword,
    /// The gate could not be used: a key store that cannot answer or a lost
    /// key (the key store line follows from the source), or another error of
    /// the profile, whose text follows the line.
    #[error("nothing was sent")]
    GateUnavailable(#[source] ProfileError),
    /// No password line followed the yes to the check code.
    #[error("no password was read to confirm the send; nothing was sent")]
    NoGatePassword,
    /// The send refused before anything reached the node. The refusal, with its
    /// own cause, follows the line.
    #[error("nothing was sent")]
    NotSent(#[source] SendError),
    /// The send failed at the node: the account may have reached it. The note
    /// comes first so that the refusal, which follows the line, ends it.
    #[error(
        "{note} The send did not finish and the account may have reached the new device",
        note = SENT_NOTE
    )]
    SendUnfinished(#[source] SendError),
    /// Ctrl-C on the existing device before the send.
    #[error("cancelled: nothing was sent")]
    CancelledBeforeSend,
    /// Ctrl-C on the existing device after the send.
    #[error("cancelled: nothing was listed. {note}", note = SENT_NOTE)]
    CancelledAfterSend,
    /// The user of the existing device did not confirm the account number.
    #[error("not linked: the account numbers were not confirmed; nothing was listed. {note}", note = SENT_NOTE)]
    ExistingNumbersNotConfirmed,
    /// The new device said the account numbers differ (A5).
    #[error(
        "not linked: the new device said the account numbers differ; nothing was listed. {note}",
        note = SENT_NOTE
    )]
    NewDeviceRefused,
    /// No answer, or no reply, within 10 minutes of the send (LV10).
    #[error("not linked: no answer within 10 minutes of the send; nothing was listed. {note}", note = SENT_NOTE)]
    NoAnswerAfterSend,
    /// The wait for the reply read a full answer of the own mailbox in which
    /// no blob was the linking handler's: the reply may be behind unread
    /// messages, which stay where they are.
    #[error(
        "not linked: this device's own mailbox holds more unread messages than one read returns, \
         so the reply of the new device cannot be seen; no message was removed. Run `receive` to \
         read them, then link again; nothing was listed. {note}",
        note = SENT_NOTE
    )]
    OwnMailboxFull,
    /// Step four is not for the account the linking was authorized for.
    #[error("nothing was signed")]
    NotTheAuthorizedAccount(#[source] StepFourError),
    /// An error of this device after the send that is no failure of the
    /// linking itself (its store, its own records, a device removed meanwhile,
    /// standard error): nothing was listed, and the seed is out. The error
    /// follows the line, so the note comes first.
    #[error("{note} Nothing was listed", note = SENT_NOTE)]
    FailedAfterSend(#[source] Box<CommandError>),
    /// The reply broke a rule (A2, A3, A7, A8): the linking is over. The note
    /// comes first so that the refusal, which follows the line, ends it.
    #[error("{note} Nothing was listed", note = SENT_NOTE)]
    ReplyRefused(#[source] LinkingError),
    /// The listing failed after a request may have left (A9 failure rule).
    #[error(
        "not linked. A device list that lists the new device may have reached a node: the next \
         device list this device signs revokes that key (revoke-device or publish-device-list)"
    )]
    ListingUnsettled(#[source] StepFourError),
    /// The new device is listed, but its write grants were not stored here.
    #[error(
        "this device cannot write to the new device until its write grants are given again; the \
         new device is listed, but they could not be stored here"
    )]
    GrantsNotStored(#[source] ProfileError),
}

impl LinkingFailure {
    /// The failure of an activation refused with `reason` for the device the listing gave: a
    /// profile that is written (`NotOpened`, `WrittenUnsynced`) is told to be opened again,
    /// never to revoke the device (ADR 0025 R19); a refusal before the write keeps the revoke
    /// line.
    #[must_use]
    pub fn activation_failed(device: DeviceId, reason: ActivationError) -> Self {
        match reason {
            ActivationError::NotOpened(_) | ActivationError::WrittenUnsynced(_) => {
                Self::WrittenNotOpened { device, reason }
            }
            ActivationError::Erased
            | ActivationError::NotTheLinkedDraft
            | ActivationError::NotListed
            | ActivationError::SeedMismatch
            | ActivationError::GrantNetworkNotListed
            | ActivationError::OwnRecordsInvalid(_)
            | ActivationError::AlreadyExists
            | ActivationError::TargetRefused(_)
            | ActivationError::Step(_)
            | ActivationError::Leftover(_)
            | ActivationError::KeyProtection(_) => Self::NotActivated { device, reason },
        }
    }

    /// The one line that tells the user of the files a refused activation left in `directory`
    /// (ADR 0025 R19), by `class`; `file_names` is the list the SDK clears them by
    /// ([`LeftoverFiles::file_names`](pigeon_sdk::new_device_draft::LeftoverFiles::file_names)).
    /// Only a path that was proved a leftover names files to remove: a path that could not be
    /// checked may hold a live profile. Control characters are escaped, so it stays one line.
    #[must_use]
    pub fn leftover_line(
        class: LeftoverClass,
        directory: &Path,
        file_names: &[OsString],
    ) -> String {
        let directory = escaped(directory.as_os_str());
        match class {
            LeftoverClass::NotRemoved => {
                let files = listed(file_names);
                format!(
                    "the files of a device activation that did not finish could not all be \
                     removed from {directory}: remove {files} there, or link this device again \
                     with the same --profile path, which removes them first"
                )
            }
            LeftoverClass::NotChecked => format!(
                "the files of a device activation that did not finish at {directory} could not \
                 be checked (another pigeon may be using this profile path): link this device \
                 again with the same --profile path once it has ended, which removes them first"
            ),
        }
    }
}

/// `names` as one phrase, escaped: `a`, `a and b`, `a, b and c`.
fn listed(names: &[OsString]) -> String {
    let escaped_names: Vec<String> = names.iter().map(|name| escaped(name)).collect();
    match escaped_names.split_last() {
        None => String::new(),
        Some((only, [])) => only.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
    }
}

/// `text` for a terminal line: a control character (a newline, a terminal escape) is written as
/// its escape, so a path cannot end the line or move the cursor.
fn escaped(text: &OsStr) -> String {
    let mut shown = String::new();
    for character in text.to_string_lossy().chars() {
        if character.is_control() {
            shown.extend(character.escape_default());
        } else {
            shown.push(character);
        }
    }
    shown
}

/// `error` of the existing device after the send, told with what it left: a
/// failure of the linking keeps its own line, which says what was sent; any
/// other error becomes [`LinkingFailure::FailedAfterSend`], so every end after
/// the send says that the seed is out.
pub fn after_send(error: impl Into<CommandError>) -> CommandError {
    match error.into() {
        linking @ CommandError::Linking(_) => linking,
        other => LinkingFailure::FailedAfterSend(Box::new(other)).into(),
    }
}

/// Where a refusal of the send leaves the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendStage {
    /// Refused before the provisioning was put: nothing left this device.
    NothingSent,
    /// Refused at the node: the provisioning may be there.
    MayHaveReached,
}

/// Where the send's refusal `error` leaves the account: only a node error can
/// come after the put (`ExistingDevice::send` checks everything else first).
#[must_use]
pub const fn send_stage(error: &SendError) -> SendStage {
    match error {
        SendError::Linking(shared) => shared_send_stage(shared),
        SendError::Authorization(_)
        | SendError::ProfileOfAnotherDevice
        | SendError::OwnDeviceRemoved
        | SendError::OwnKeyStandby
        | SendError::OwnProfileUnreadable { .. }
        | SendError::OwnRecordUnusable
        | SendError::Grants(_)
        | SendError::Payload(_) => SendStage::NothingSent,
    }
}

/// [`send_stage`] of an error the send shares with the other steps.
const fn shared_send_stage(error: &LinkingError) -> SendStage {
    match error {
        LinkingError::Transport(_) => SendStage::MayHaveReached,
        LinkingError::NoNodeAddress
        | LinkingError::Code(_)
        | LinkingError::PeerIdMismatch
        | LinkingError::ClockUnusable
        | LinkingError::Bundle(_)
        | LinkingError::PollIntervalBelowFloor { .. }
        | LinkingError::Ended
        | LinkingError::CodeExpired
        | LinkingError::CodeUnknownOrExpired
        | LinkingError::BundleFromTheFuture
        | LinkingError::BundleTooOld
        | LinkingError::AlreadyProvisioned
        | LinkingError::LinkingInProgress
        | LinkingError::CheckCodeMismatch
        | LinkingError::AnotherDeviceAnswered
        | LinkingError::Provisioning(_)
        | LinkingError::Crypto(_)
        | LinkingError::ReplyUnreadable(_)
        | LinkingError::ReplyClaimNotTemporary
        | LinkingError::ReplyKeyIsTemporary
        | LinkingError::ReplyKeyKnown
        | LinkingError::ReplyGrantForUnknownNetwork
        | LinkingError::NotConfirmed
        | LinkingError::NewDeviceOutOfOrder
        | LinkingError::NewDeviceKeys
        | LinkingError::MailboxRegistrationRefused
        | LinkingError::DeviceListUnavailable
        | LinkingError::ReplyNotWritable(_)
        | LinkingError::NoGrantForTheInitiator => SendStage::NothingSent,
    }
}

/// The failure of a send refused with `error`.
#[must_use]
pub fn send_refused(error: SendError) -> LinkingFailure {
    match send_stage(&error) {
        SendStage::NothingSent => LinkingFailure::NotSent(error),
        SendStage::MayHaveReached => LinkingFailure::SendUnfinished(error),
    }
}

/// What step four's `error` means for the command: `None` for the one error
/// that leaves the linking pending ([`StepFourError::Fetch`]: nothing was
/// consumed, the wait goes on), else the failure to print.
#[must_use]
pub fn step_four_failure(error: StepFourError) -> Option<LinkingFailure> {
    match error {
        StepFourError::Fetch(_) => None,
        StepFourError::NotTheAuthorizedAccount => {
            Some(LinkingFailure::NotTheAuthorizedAccount(error))
        }
        StepFourError::Reply(reply) => Some(LinkingFailure::ReplyRefused(reply)),
        StepFourError::GrantsNotStored(source) => Some(LinkingFailure::GrantsNotStored(source)),
        StepFourError::DeadlineOver
        | StepFourError::DeviceListConflict
        | StepFourError::Refused(_)
        | StepFourError::VersionFloorNotReached
        | StepFourError::StaleNotConfirmed
        | StepFourError::OutcomeUnknown
        | StepFourError::Sdk(_) => Some(LinkingFailure::ListingUnsettled(error)),
    }
}

/// The failure of a new device that the SDK wiped for `reason`; `accepted`
/// says whether an account had arrived (it decides the text of a cancel).
#[must_use]
pub const fn wiped(reason: WipeReason, accepted: bool) -> LinkingFailure {
    match reason {
        WipeReason::Deadline => LinkingFailure::NotListedInTime,
        WipeReason::Revoked => LinkingFailure::KeyRevoked,
        WipeReason::Cancelled if accepted => LinkingFailure::CancelledAfterAcceptance,
        WipeReason::Cancelled => LinkingFailure::CancelledWhileInviting,
        WipeReason::ReplyTooLate => LinkingFailure::NoReplyInTime,
        WipeReason::InitiatorNotActive => LinkingFailure::InitiatorNotActive,
        WipeReason::NumbersDiffer => LinkingFailure::NewDeviceNumbersNotConfirmed { told: false },
    }
}

/// The failure of a Ctrl-C while the code was shown, by what the node said to
/// the withdraw: only a withdraw it did not confirm leaves a code that may
/// still work.
#[must_use]
pub const fn cancelled_while_inviting(withdrawal: Withdrawal) -> LinkingFailure {
    match withdrawal {
        Withdrawal::Unconfirmed => LinkingFailure::CancelledCodeMayBeLive,
        Withdrawal::Confirmed | Withdrawal::NothingOpen => LinkingFailure::CancelledWhileInviting,
    }
}

/// `error` ended the inviting phase and the invitation was withdrawn as
/// `withdrawal` says: a withdraw the node did not confirm is added to the
/// line, so the user is never left with a code that may still work unsaid.
#[must_use]
pub fn with_the_withdrawal(error: CommandError, withdrawal: Withdrawal) -> CommandError {
    match withdrawal {
        Withdrawal::Unconfirmed => LinkingFailure::InvitationMayBeLive {
            cause: Box::new(error),
        }
        .into(),
        Withdrawal::Confirmed | Withdrawal::NothingOpen => error,
    }
}

/// Whether the reply of kind "refused" reached the existing device.
#[must_use]
pub const fn refusal_told(outcome: &RefusalOutcome) -> bool {
    match outcome {
        RefusalOutcome::Sent => true,
        RefusalOutcome::NotSent(NotSent::CutOff(_) | NotSent::Failed(_)) => false,
    }
}
