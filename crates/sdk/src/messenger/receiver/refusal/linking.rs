// SPDX-License-Identifier: AGPL-3.0-only
//! The class of every `LinkingError` the linking handler can end a blob with
//! (the rule is in the module documentation of [`super`]).
//!
//! The handler returns two of them for a blob, `ReplyClaimNotTemporary` (the
//! reply decrypted on the pending session under a header claim other than the
//! all-zero one) and `ReplyUnreadable` (it decrypted and then broke the strict
//! reader); either way the linking is over: the blob can never open and is
//! permanent. The other
//! variants that the bytes of a reply decide (`ReplyKeyIsTemporary`,
//! `ReplyKeyKnown`, `ReplyGrantForUnknownNetwork`, `AnotherDeviceAnswered`) are
//! permanent too. A store, transport, clock, permit or caller variant is local
//! or unreachable from a blob, so it is retryable and the blob is kept.

use super::{Refusal, of_crypto_error};
use crate::linking::LinkingError;

/// The class of `error`.
pub(super) fn of_linking_error(error: &LinkingError) -> Refusal {
    match error {
        LinkingError::ReplyUnreadable(_)
        | LinkingError::ReplyClaimNotTemporary
        | LinkingError::ReplyKeyIsTemporary
        | LinkingError::ReplyKeyKnown
        | LinkingError::ReplyGrantForUnknownNetwork
        | LinkingError::AnotherDeviceAnswered => Refusal::Permanent,
        LinkingError::Crypto(error) => of_crypto_error(*error),
        LinkingError::NoNodeAddress
        | LinkingError::Authorization(_)
        | LinkingError::Code(_)
        | LinkingError::PeerIdMismatch
        | LinkingError::ClockUnusable
        | LinkingError::Bundle(_)
        | LinkingError::Transport(_)
        | LinkingError::PollIntervalBelowFloor { .. }
        | LinkingError::Ended
        | LinkingError::CodeExpired
        | LinkingError::CodeUnknownOrExpired
        | LinkingError::BundleFromTheFuture
        | LinkingError::BundleTooOld
        | LinkingError::AlreadyProvisioned
        | LinkingError::LinkingInProgress
        | LinkingError::CheckCodeMismatch
        | LinkingError::OwnRecordUnusable
        | LinkingError::ProfileOfAnotherDevice
        | LinkingError::OwnDeviceRemoved
        | LinkingError::OwnKeyStandby
        | LinkingError::OwnStandingUnreadable(_)
        | LinkingError::OwnDeviceUnreadable(_)
        | LinkingError::ReceivedGrantsUnreadable
        | LinkingError::OwnCorrespondentsUnreadable(_)
        | LinkingError::Grants(_)
        | LinkingError::Payload(_)
        | LinkingError::Provisioning(_)
        | LinkingError::NotConfirmed
        | LinkingError::NewDeviceOutOfOrder
        | LinkingError::NewDeviceKeys
        | LinkingError::MailboxRegistrationRefused
        | LinkingError::DeviceListUnavailable
        | LinkingError::ReplyNotWritable(_)
        | LinkingError::NoGrantForTheInitiator => Refusal::Retryable,
    }
}
