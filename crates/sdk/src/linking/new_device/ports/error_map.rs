// SPDX-License-Identifier: AGPL-3.0-only
//! The two conversions between the error of the ports of `pigeon-new-device`
//! (a store-free subset) and the larger [`LinkingError`] of this crate.
//!
//! Into the SDK error ([`sdk_error`]) the conversion is total: every port variant has the
//! SDK variant of the same name and the same message. Out of it, the variants
//! that no invitation path can produce are named one by one and end the
//! invitation, which is the safe answer: the machine wipes on every error.

use pigeon_new_device::LinkingError as PortError;

use crate::linking::LinkingError;

/// The SDK error of a port error: total, every variant has the one of the same
/// name and message.
pub(in crate::linking) fn sdk_error(error: PortError) -> LinkingError {
    match error {
        PortError::NoNodeAddress => LinkingError::NoNodeAddress,
        PortError::Code(code) => LinkingError::Code(code),
        PortError::PeerIdMismatch => LinkingError::PeerIdMismatch,
        PortError::ClockUnusable => LinkingError::ClockUnusable,
        PortError::Bundle(bundle) => LinkingError::Bundle(bundle),
        PortError::Transport(transport) => LinkingError::Transport(transport),
        PortError::PollIntervalBelowFloor { minimum } => {
            LinkingError::PollIntervalBelowFloor { minimum }
        }
        PortError::Ended => LinkingError::Ended,
        PortError::CodeExpired => LinkingError::CodeExpired,
        PortError::CodeUnknownOrExpired => LinkingError::CodeUnknownOrExpired,
        PortError::BundleFromTheFuture => LinkingError::BundleFromTheFuture,
        PortError::BundleTooOld => LinkingError::BundleTooOld,
        PortError::AnotherDeviceAnswered => LinkingError::AnotherDeviceAnswered,
        PortError::NotConfirmed => LinkingError::NotConfirmed,
        PortError::NewDeviceOutOfOrder => LinkingError::NewDeviceOutOfOrder,
        PortError::NewDeviceKeys => LinkingError::NewDeviceKeys,
        PortError::MailboxRegistrationRefused => LinkingError::MailboxRegistrationRefused,
        PortError::DeviceListUnavailable => LinkingError::DeviceListUnavailable,
        PortError::NoGrantForTheInitiator => LinkingError::NoGrantForTheInitiator,
    }
}

/// The port error of an SDK linking error that a port returned.
///
/// Every variant that the invitation can produce (`publish_first`,
/// `connect_to_node`, the read, the confirm and the close) is in the subset and
/// keeps its name. The others belong to the existing device's checks, to the
/// reply and to the profile, and no invitation path returns them; they map to
/// [`PortError::Ended`] and name no payload, so no store text and no key can
/// cross the line.
pub(super) fn port_error(error: LinkingError) -> PortError {
    match error {
        LinkingError::NoNodeAddress => PortError::NoNodeAddress,
        LinkingError::Code(code) => PortError::Code(code),
        LinkingError::PeerIdMismatch => PortError::PeerIdMismatch,
        LinkingError::ClockUnusable => PortError::ClockUnusable,
        LinkingError::Bundle(bundle) => PortError::Bundle(bundle),
        LinkingError::Transport(transport) => PortError::Transport(transport),
        LinkingError::PollIntervalBelowFloor { minimum } => {
            PortError::PollIntervalBelowFloor { minimum }
        }
        LinkingError::CodeExpired => PortError::CodeExpired,
        LinkingError::CodeUnknownOrExpired => PortError::CodeUnknownOrExpired,
        LinkingError::BundleFromTheFuture => PortError::BundleFromTheFuture,
        LinkingError::BundleTooOld => PortError::BundleTooOld,
        LinkingError::AnotherDeviceAnswered => PortError::AnotherDeviceAnswered,
        LinkingError::NotConfirmed => PortError::NotConfirmed,
        LinkingError::NewDeviceOutOfOrder => PortError::NewDeviceOutOfOrder,
        LinkingError::NewDeviceKeys => PortError::NewDeviceKeys,
        LinkingError::MailboxRegistrationRefused => PortError::MailboxRegistrationRefused,
        LinkingError::DeviceListUnavailable => PortError::DeviceListUnavailable,
        LinkingError::NoGrantForTheInitiator => PortError::NoGrantForTheInitiator,
        // `Ended` is in the subset. The others are unreachable on the
        // invitation paths: the existing device's checks E1 to E9, the profile,
        // the grants, the payload, the provisioning session and the reply
        // readers are not called by the invitation.
        LinkingError::Ended
        | LinkingError::Authorization(_)
        | LinkingError::AlreadyProvisioned
        | LinkingError::LinkingInProgress
        | LinkingError::CheckCodeMismatch
        | LinkingError::TypedCheckCodeRequired
        | LinkingError::OwnRecordUnusable
        | LinkingError::ProfileOfAnotherDevice
        | LinkingError::OwnDeviceRemoved
        | LinkingError::OwnStandingUnreadable(_)
        | LinkingError::OwnCorrespondentsUnreadable(_)
        | LinkingError::Grants(_)
        | LinkingError::Payload(_)
        | LinkingError::Provisioning(_)
        | LinkingError::Crypto(_)
        | LinkingError::ReplyUnreadable(_)
        | LinkingError::ReplyClaimNotTemporary
        | LinkingError::ReplyKeyIsTemporary
        | LinkingError::ReplyKeyKnown
        | LinkingError::ReplyGrantForUnknownNetwork
        | LinkingError::ReplyNotWritable(_) => PortError::Ended,
    }
}

#[cfg(test)]
mod tests;
