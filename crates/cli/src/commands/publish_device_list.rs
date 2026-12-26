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
//! only when the node serves what is kept, or a newer list that holds it, and
//! no offered key waits for its revocation.

use std::io::{Read, Write};

use pigeon_platform::{error_chain::chain_text, terminal::SecretLines};
use pigeon_sdk::{
    OwnDeviceRow, Profile, UserAuthorization, directory::DirectoryClient, port::DirectoryNode,
    refuse_signing_unless_allowed,
};
use tokio::runtime::Handle;

use super::{
    CommandError, network,
    revoke_device::{confirm_with_password, connect},
    unreached::write_what_is_left,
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
/// The list goes to the network of the command line and to no other one. Standard output gets the
/// result line, standard error the notice and the networks that still do not know a revocation.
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
    let network = network(&args.network.0)?;
    refuse_unless_active(&profile.own_device_rows()?)?;
    let mut notes = std::io::stderr();
    writeln!(notes, "{NOTICE}").and_then(|()| notes.flush())?;
    let authorization = confirm_with_password(profile, stdin, &mut notes, PASSWORD_PROMPT)?;
    let standing = runtime.block_on(async {
        // Before the authorization is spent: a node that cannot be reached
        // signs nothing.
        let entry = profile.network_entry(&network)?;
        let mut directory = connect(entry, &args.node, args.dial.third_party).await?;
        publish(profile, authorization, &mut directory).await
    })?;
    report(standing, &mut std::io::stdout().lock())?;
    write_what_is_left(profile, &mut notes)
}

/// Refuses a removed or a standby device from the rows of the SDK, before any
/// password is read: the SDK refuses them as well (the reconcile checks the
/// standing before it reads the network), and this check only comes earlier.
/// The refusal is the SDK's one rule ([`refuse_signing_unless_allowed`]), with
/// no device named.
///
/// # Errors
/// `SdkError::OwnDeviceRemoved` and `SdkError::OwnKeyStandby`.
pub(in crate::commands) fn refuse_unless_active(rows: &[OwnDeviceRow]) -> Result<(), CommandError> {
    Ok(refuse_signing_unless_allowed(rows, None)?)
}

/// Whether a run published the list or the node already served it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::commands) enum Publication {
    /// This run signed and published it.
    Published,
    /// The node already served it: nothing was signed.
    AlreadyInPlace,
}

/// The list the node serves after a call, and what the call did about it.
#[derive(Clone, Copy, Debug)]
pub(in crate::commands) struct ListStanding {
    /// The list version the node serves.
    pub(in crate::commands) version: u64,
    /// Whether this call published it.
    pub(in crate::commands) publication: Publication,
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
) -> Result<ListStanding, CommandError> {
    match profile
        .reconcile_device_list(authorization, directory, &[])
        .await
    {
        Ok(reconciled) => Ok(ListStanding {
            version: reconciled.version,
            publication: if reconciled.published {
                Publication::Published
            } else {
                Publication::AlreadyInPlace
            },
        }),
        Err(error) => {
            tracing::warn!(
                reason = %chain_text(&error),
                "the device list was not confirmed by a node"
            );
            Err(CommandError::DeviceListNotPublished { kept: error.kept() })
        }
    }
}

/// Writes the result line: what this run did about the list the node serves.
pub(in crate::commands) fn report(
    standing: ListStanding,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    let version = standing.version;
    match standing.publication {
        Publication::Published => {
            writeln!(out, "device list published: list version {version}")
        }
        Publication::AlreadyInPlace => writeln!(
            out,
            "the node already serves the device list kept here: list version {version}; \
             nothing was signed"
        ),
    }
    .map_err(CommandError::Output)
}
