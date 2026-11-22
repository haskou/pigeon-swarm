// SPDX-License-Identifier: AGPL-3.0-only
//! `publish-device-list` (flow F07, spec section 3.2, "A revocation that no node
//! confirmed"): publishes the device list kept on this
//! device when no node serves it, behind the password gate.
//!
//! The command decides no new revocation: it finishes the ones this device
//! made, so it asks no yes question and the gate is the password. The order is
//! fixed, cheap refusals first: the standing of this device is read from the
//! rows of the SDK (a removed device publishes nothing, ADR 0027 section 2.4; a
//! standby device signs nothing for the account), with no password read and no
//! key derivation; the notice goes to standard error; the password is read,
//! fresh and without echo, and checked by [`Profile::authorize`]; only then is
//! the node contacted and the list reconciled by the SDK, which signs nothing
//! when the node serves what is kept.

use std::io::{Read, Write};

use pigeon_platform::terminal::SecretLines;
use pigeon_sdk::{
    OwnDeviceRow, OwnDeviceState, Profile, UserAuthorization, directory::DirectoryClient,
    error::SdkError, port::DirectoryNode,
};
use tokio::runtime::Handle;

use super::{
    CommandError,
    revoke_device::{confirm_with_password, connect, resolve::refuse_removed},
};
use crate::args::PublishDeviceListArgs;

/// The prompt of the password of the publication, on a terminal only.
const PASSWORD_PROMPT: &str = "Password to publish the device list: ";

/// What standard error says before the password is asked: what the command
/// does and what it does not.
const NOTICE: &str = "This publishes the device list kept on this device: it revokes no device \
                      that this device has not revoked already, and nodes and contacts then \
                      learn every revocation made here.";

/// `publish-device-list`: finishes the kept device list behind the password.
/// Standard output gets the result line, standard error the notice.
///
/// # Errors
/// [`CommandError::Sdk`] with `OwnDeviceRemoved` for a removed device and
/// `OwnKeyStandby` for a standby one (before any password is read);
/// [`CommandError::Input`] when no password line follows;
/// [`CommandError::WrongPassword`]; [`CommandError::GateUnavailable`] for a
/// key store that cannot answer or lost the key; [`CommandError::NodeUnreachable`] (nothing
/// was signed); [`CommandError::DeviceListNotPublished`] for a failure after the
/// authorization.
pub fn publish_device_list<S: Read + SecretLines>(
    args: &PublishDeviceListArgs,
    profile: &Profile,
    stdin: &mut S,
    runtime: &Handle,
) -> Result<(), CommandError> {
    refuse_unless_active(&profile.own_device_rows()?)?;
    let mut notes = std::io::stderr();
    writeln!(notes, "{NOTICE}").and_then(|()| notes.flush())?;
    let authorization = confirm_with_password(profile, stdin, &mut notes, PASSWORD_PROMPT)?;
    let (version, published) = runtime.block_on(async {
        // Before the authorization is spent: a node that cannot be reached
        // signs nothing.
        let mut directory = connect(&args.node).await?;
        publish(profile, authorization, &mut directory).await
    })?;
    report(version, published, &mut std::io::stdout().lock())
}

/// Refuses a removed or a standby device from the rows of the SDK, before any
/// password is read: the SDK refuses them as well (the reconcile checks the
/// standing before it reads the network), and this check only comes earlier.
/// The removed refusal is the one of `resolve` ([`refuse_removed`]).
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] and [`SdkError::OwnKeyStandby`].
pub(in crate::commands) fn refuse_unless_active(rows: &[OwnDeviceRow]) -> Result<(), CommandError> {
    let Some(own) = rows.iter().find(|row| row.is_this_device()) else {
        return Ok(());
    };
    refuse_removed(own)?;
    match own.state() {
        OwnDeviceState::Standby => Err(SdkError::OwnKeyStandby.into()),
        OwnDeviceState::Active | OwnDeviceState::Revoked | OwnDeviceState::Removed => Ok(()),
    }
}

/// Has the SDK reconcile the kept list through `directory`: the version the
/// node serves after the call and whether this call published it. The caller
/// keeps the connect (the seam of the tests that put a fault in front of the
/// node).
///
/// # Errors
/// [`CommandError::DeviceListNotPublished`], with the kept fact of the SDK
/// error.
pub(in crate::commands) async fn publish<N: DirectoryNode>(
    profile: &Profile,
    authorization: UserAuthorization,
    directory: &mut DirectoryClient<N>,
) -> Result<(u64, bool), CommandError> {
    match profile
        .reconcile_device_list(authorization, directory, &[])
        .await
    {
        Ok(reconciled) => Ok((reconciled.version, reconciled.published)),
        Err(error) => {
            tracing::warn!(
                reason = %error,
                "the device list was not confirmed by a node"
            );
            Err(CommandError::DeviceListNotPublished { kept: error.kept() })
        }
    }
}

/// Writes the result line: `published` is whether this run published a list.
pub(in crate::commands) fn report(
    version: u64,
    published: bool,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    if published {
        writeln!(out, "device list published: list version {version}")
    } else {
        writeln!(
            out,
            "the node already serves the device list kept here: list version {version}; \
             nothing was signed"
        )
    }
    .map_err(CommandError::Output)
}
