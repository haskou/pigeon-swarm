// SPDX-License-Identifier: AGPL-3.0-only
//! The two conversions between the port error and the SDK linking error: no
//! reachable error changes the error a front end sees, and the arms that no
//! invitation path reaches end the invitation.

use std::time::Duration;

use pigeon_crypto::{
    error::CryptoError, identity_records::linking_bundle::error::LinkingBundleError,
    session::linking::error::ProvisioningError,
};
use pigeon_new_device::{LinkingCodeError, LinkingError as PortError, TransportError};
use pigeon_proto::mailbox_v1::ErrorCode;

use super::{port_error, sdk_error};
use crate::{
    error::SdkError,
    linking::{GrantError, LinkingError, ReplyError, payload::PayloadWriteError},
    profile::AuthorizationError,
};

/// One value of every variant of the port error.
fn every_port_error() -> Vec<PortError> {
    vec![
        PortError::NoNodeAddress,
        PortError::Code(LinkingCodeError::NotALinkingCode),
        PortError::Code(LinkingCodeError::InvalidNodeAddress),
        PortError::PeerIdMismatch,
        PortError::ClockUnusable,
        PortError::Bundle(LinkingBundleError::Length),
        PortError::Transport(TransportError::TimedOut),
        PortError::Transport(TransportError::Rejected(ErrorCode::Denied)),
        PortError::PollIntervalBelowFloor {
            minimum: Duration::from_secs(3),
        },
        PortError::Ended,
        PortError::CodeExpired,
        PortError::CodeUnknownOrExpired,
        PortError::BundleFromTheFuture,
        PortError::BundleTooOld,
        PortError::AnotherDeviceAnswered,
        PortError::NotConfirmed,
        PortError::NewDeviceOutOfOrder,
        PortError::NewDeviceKeys,
        PortError::MailboxRegistrationRefused,
        PortError::DeviceListUnavailable,
        PortError::NoGrantForTheInitiator,
        PortError::Provisioning(ProvisioningError::FrameTooLarge),
        PortError::ReplyNotWritable(ReplyError::UnknownVersion),
    ]
}

/// The SDK errors that carry a payload or belong to the existing device, one
/// value of each, which no invitation path returns.
fn every_out_of_subset_error() -> Vec<LinkingError> {
    vec![
        LinkingError::Authorization(AuthorizationError::ForAnotherDevice),
        LinkingError::AlreadyProvisioned,
        LinkingError::LinkingInProgress,
        LinkingError::CheckCodeMismatch,
        LinkingError::OwnRecordUnusable,
        LinkingError::ProfileOfAnotherDevice,
        LinkingError::OwnDeviceRemoved,
        LinkingError::OwnKeyStandby,
        LinkingError::OwnStandingUnreadable(Box::new(SdkError::RegistrationRefused)),
        LinkingError::OwnDeviceUnreadable(Box::new(SdkError::SeedUnreadable)),
        LinkingError::ReceivedGrantsUnreadable,
        LinkingError::OwnCorrespondentsUnreadable(Box::new(SdkError::RegistrationRefused)),
        LinkingError::Grants(GrantError::Duplicate),
        LinkingError::Payload(PayloadWriteError::TooManyEntries),
        LinkingError::Crypto(CryptoError::InvalidDeviceId),
        LinkingError::ReplyUnreadable(ReplyError::UnknownVersion),
        LinkingError::ReplyClaimNotTemporary,
        LinkingError::ReplyKeyIsTemporary,
        LinkingError::ReplyKeyKnown,
        LinkingError::ReplyGrantForUnknownNetwork,
    ]
}

/// Killer: a message of the port error that differs from the SDK variant of
/// the same name would show a front end another text.
#[test]
fn every_port_error_reads_the_same_as_the_sdk_error_of_the_same_name() {
    for port in every_port_error() {
        let sdk = sdk_error(port.clone());
        assert_eq!(sdk.to_string(), port.to_string(), "{port:?}");
    }
}

/// Killer: a port variant that maps to another SDK variant, or an SDK variant
/// that maps back to another port variant, changes the error a front end sees.
/// The value must come back equal in both directions.
#[test]
fn an_error_of_the_subset_comes_back_equal_through_the_sdk_and_back() {
    for port in every_port_error() {
        let sdk = sdk_error(port.clone());
        let back = port_error(sdk.clone());
        assert_eq!(back, port, "port, sdk, port");
        let again = sdk_error(back);
        assert_eq!(again, sdk, "port, sdk, port, sdk");
        assert_eq!(again.to_string(), sdk.to_string());
    }
}

/// Killer: an out-of-subset error that mapped to a variant of the subset
/// other than `Ended` would let the machine carry on after an error it never
/// meant to meet. The machine wipes on every error, so `Ended` is fail-closed.
#[test]
fn an_error_the_invitation_never_returns_ends_the_invitation() {
    for sdk in every_out_of_subset_error() {
        assert_eq!(port_error(sdk.clone()), PortError::Ended, "{sdk:?}");
    }
}
