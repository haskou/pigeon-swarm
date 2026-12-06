// SPDX-License-Identifier: AGPL-3.0-only
//! The two conversions between the error of the ports of `pigeon-new-device`
//! (a store-free subset) and the larger [`LinkingError`] of this crate.
//!
//! Into the SDK error ([`sdk_error`], defined in `wire` beside the error, so
//! both sides and the clock reading `now_ms` use it) the conversion is total: every port variant has the
//! SDK variant of the same name and the same message. Out of it, the variants
//! that no port path can produce are named one by one and end the
//! invitation, which is the safe answer: the machine wipes on every error.

use pigeon_new_device::LinkingError as PortError;

use crate::error::{LinkingBundleCause, ProvisioningCause};
use crate::linking::LinkingError;
pub(in crate::linking) use crate::linking::wire::sdk_error;

/// The port error of an SDK linking error that a port returned.
///
/// Every variant that a port can produce (`publish_first`, `connect_to_node`,
/// the read, the confirm and the close, and the sealing of the reply) is in the
/// subset and keeps its name. The others belong to the existing device's
/// checks and to the reply readers, and no port returns them; they map to
/// [`PortError::Ended`] and name no payload, so no store text and no key can
/// cross the line.
pub(super) fn port_error(error: LinkingError) -> PortError {
    match error {
        LinkingError::NoNodeAddress => PortError::NoNodeAddress,
        LinkingError::Code(code) => PortError::Code(code),
        LinkingError::PeerIdMismatch => PortError::PeerIdMismatch,
        LinkingError::ClockUnusable => PortError::ClockUnusable,
        LinkingError::Bundle(LinkingBundleCause(bundle)) => PortError::Bundle(bundle),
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
        LinkingError::Provisioning(ProvisioningCause(session)) => PortError::Provisioning(session),
        LinkingError::ReplyNotWritable(reply) => PortError::ReplyNotWritable(reply),
        // `Ended` is in the subset. The others are unreachable on the port
        // paths: the existing device's checks E1 to E8 and the reply readers
        // are not called by a port of the new device.
        LinkingError::Ended
        | LinkingError::AlreadyProvisioned
        | LinkingError::LinkingInProgress
        | LinkingError::CheckCodeMismatch
        | LinkingError::Crypto(_)
        | LinkingError::ReplyUnreadable(_)
        | LinkingError::ReplyClaimNotTemporary
        | LinkingError::ReplyKeyIsTemporary
        | LinkingError::ReplyKeyKnown
        | LinkingError::ReplyGrantForUnknownNetwork => PortError::Ended,
    }
}

#[cfg(test)]
mod tests;
