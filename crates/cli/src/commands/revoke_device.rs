// SPDX-License-Identifier: AGPL-3.0-only
//! `revoke-device` (flow F07, spec section 3.2, "Revoking a device").
//!
//! The order is fixed, cheap refusals first: the key is resolved from the rows of the SDK
//! (`resolve`); the question is shown on standard error; the answer must be exactly `yes`
//! (`answer`); only then is the password read, fresh and without echo, and checked by
//! [`Profile::authorize`], the gate; only then is the node contacted and the list signed, kept and
//! published by the SDK. The password of the unlock never reaches the gate, and the resolved key
//! (never the id) is what goes to the SDK.
//!
//! A failure before the authorization says "nothing was signed"; after it the text follows the kept
//! fact of the SDK error (spec section 3.2, "A revocation that no node confirmed"): a kept
//! revocation of another device names `publish-device-list`, one of this device names another
//! device (a removed device publishes nothing, ADR 0027 section 2.4), and a call that kept nothing
//! says so.

use std::io::{Read, Write};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::{
    error_chain::chain_text,
    terminal::{Echo, SecretLines},
};
use pigeon_sdk::{
    Profile, Revoked, UserAuthorization,
    directory::DirectoryClient,
    node_address::ThirdPartyAddresses,
    port::{DirectoryConnector, DirectoryNode},
};
use tokio::runtime::Handle;
use zeroize::Zeroizing;

use super::{CommandError, connector, publish_device_list::Publication};
use crate::{args::RevokeDeviceArgs, input::read_password_line};

pub(in crate::commands) mod answer;
mod handoff;
pub(in crate::commands) mod question;
pub(in crate::commands) mod resolve;

pub(super) use handoff::hand_off_lines;
#[cfg(test)]
pub(super) use handoff::hand_off_lines_for;
use resolve::{Target, resolve};

/// The prompt of the password of the revocation, on a terminal only.
const PASSWORD_PROMPT: &str = "Password to confirm the revocation: ";

/// What stderr says after this device revoked its own key: nothing else tells
/// it, because a removal this device made raises no notice (D16).
const REMOVED_LINE: &str =
    "pigeon-cli: this device is now removed: it signs and sends nothing for the account.";

/// `revoke-device`: revokes the device `args.device` of the account behind the
/// question and the password. Standard output gets the result line, standard
/// error the question.
///
/// # Errors
/// [`CommandError::Sdk`] with the typed standing error of the SDK for a
/// removed device and for a standby device that names another id;
/// [`CommandError::NoActiveDevice`] for an id with no active key (all before
/// the question); [`CommandError::NotConfirmed`] for an answer that is not
/// `yes`; [`CommandError::Input`] when no password line follows;
/// [`CommandError::WrongPassword`]; [`CommandError::GateUnavailable`] for a
/// key store that cannot answer or lost the key; [`CommandError::NodeUnreachable`] (nothing
/// was signed); [`CommandError::RevocationNotPublished`] and
/// [`CommandError::OwnRevocationNotPublished`] for a failure after the
/// authorization.
pub fn revoke_device<S: Read + SecretLines>(
    args: &RevokeDeviceArgs,
    profile: &Profile,
    stdin: &mut S,
    runtime: &Handle,
) -> Result<(), CommandError> {
    let rows = profile.own_device_rows()?;
    let target = resolve(&rows, args.device)?;
    let mut notes = std::io::stderr();
    notes
        .write_all(question::question(&target).as_bytes())
        .and_then(|()| notes.flush())?;
    answer::confirmed(stdin)?;
    let authorization = confirm_with_password(profile, stdin, &mut notes, PASSWORD_PROMPT)?;
    let revoked = runtime.block_on(async {
        // Before the authorization is spent: a node that cannot be reached
        // signs nothing.
        let mut directory = connect(&args.node, args.dial.third_party).await?;
        publish(profile, authorization, &mut directory, &target).await
    })?;
    let publication = if revoked.published {
        Publication::Published
    } else {
        Publication::AlreadyInPlace
    };
    report(
        &target,
        revoked.version,
        publication,
        &mut std::io::stdout().lock(),
        &mut notes,
    )
}

/// Reads the password of a gated operation (`prompt` names it on a terminal),
/// fresh, and passes it through the gate: the one gate of the commands that
/// sign a device list.
pub(in crate::commands) fn confirm_with_password<S: SecretLines>(
    profile: &Profile,
    stdin: &mut S,
    notes: &mut impl Write,
    prompt: &str,
) -> Result<UserAuthorization, CommandError> {
    let terminal = stdin.is_terminal();
    if terminal {
        notes
            .write_all(prompt.as_bytes())
            .and_then(|()| notes.flush())?;
    }
    let password: Zeroizing<Vec<u8>> = read_password_line(stdin, Echo::Hidden)?;
    if terminal {
        notes.write_all(b"\n")?;
    }
    profile.authorize(&password).map_err(wrong_password)
}

/// What a refusal of the gate ([`Profile::authorize`]) is to the user: the one
/// rule of every command that reads the password of a gated operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::commands) enum GateRefusal {
    /// A refusal of the key wraps: the password is wrong (the SDK names no
    /// finer cause, so every other `Protection` error is told so).
    WrongPassword,
    /// A key store that cannot answer now, or that lost the key: its own
    /// failure, whose source gives the retry or restore line (ADR 0008 section
    /// 2.3 rule 1), never a wrong password.
    KeyStore,
    /// Any other error, which keeps its own text.
    Other,
}

/// The class of a refusal of the gate; the key store is asked first, so a
/// stopped keyring is never told as a wrong password.
pub(in crate::commands) fn gate_refusal(error: &pigeon_sdk::ProfileError) -> GateRefusal {
    if error.key_store_class().is_some() {
        return GateRefusal::KeyStore;
    }
    match error {
        pigeon_sdk::ProfileError::Protection(_) => GateRefusal::WrongPassword,
        _ => GateRefusal::Other,
    }
}

/// A refusal of the gate of a signing command, by its [`gate_refusal`] class.
pub(in crate::commands) fn wrong_password(error: pigeon_sdk::ProfileError) -> CommandError {
    match gate_refusal(&error) {
        GateRefusal::WrongPassword => CommandError::WrongPassword,
        GateRefusal::KeyStore => CommandError::GateUnavailable(error),
        GateRefusal::Other => CommandError::Profile(error),
    }
}

/// Connects to the node of `--node`.
///
/// # Errors
/// [`CommandError::NodeUnreachable`]: nothing was signed.
pub(in crate::commands) async fn connect(
    node: &str,
    third_party: ThirdPartyAddresses,
) -> Result<DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node>, CommandError> {
    let connected = connector(&[node], third_party)
        .connect_directory(node)
        .await
        .map_err(|error| CommandError::NodeUnreachable(error.into()))?;
    Ok(DirectoryClient::new(connected))
}

/// Has the SDK sign, keep and publish through `directory` the revocation of the
/// key of `target`: this device's own key goes to
/// [`Profile::publish_own_key_revocation`], any other key to
/// [`Profile::publish_device_revocation`]. The caller keeps the connect (the
/// seam of the tests that put a fault in front of the node).
///
/// # Errors
/// [`CommandError::RevocationNotPublished`] and
/// [`CommandError::OwnRevocationNotPublished`], with the kept fact of the SDK
/// error.
pub(in crate::commands) async fn publish<N: DirectoryNode>(
    profile: &Profile,
    authorization: UserAuthorization,
    directory: &mut DirectoryClient<N>,
    target: &Target<'_>,
) -> Result<Revoked, CommandError> {
    let device = target.row.device_id().get();
    let own = target.row.is_this_device();
    if own {
        profile
            .publish_own_key_revocation(authorization, directory)
            .await
            .map_err(|error| not_confirmed(true, device, &error, error.kept()))
    } else {
        profile
            .publish_device_revocation(authorization, directory, target.row.key())
            .await
            .map_err(|error| not_confirmed(false, device, &error, error.kept()))
    }
}

/// The error of a revocation that no node confirmed, by the kept fact of the
/// SDK error `cause`, with its whole chain in the log: the text of the user
/// names no cause, so the log is where it stays.
pub(in crate::commands) fn not_confirmed(
    own: bool,
    device: u8,
    cause: &(dyn std::error::Error + 'static),
    kept: bool,
) -> CommandError {
    tracing::warn!(
        reason = %chain_text(cause),
        "the revocation was not confirmed by a node"
    );
    if own {
        CommandError::OwnRevocationNotPublished { device, kept }
    } else {
        CommandError::RevocationNotPublished { device, kept }
    }
}

/// Writes the result: one line on `out` (standard output), and for this
/// device's own key the line on `notes` (standard error) that says what the
/// device does now. `version` is the list version the node serves.
pub(in crate::commands) fn report(
    target: &Target<'_>,
    version: u64,
    publication: Publication,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let device = target.row.device_id().get();
    let what = match publication {
        Publication::Published => "revoked",
        Publication::AlreadyInPlace => "was already revoked",
    };
    writeln!(out, "device {device} {what}: list version {version}")
        .map_err(CommandError::Output)?;
    if target.row.is_this_device() {
        writeln!(notes, "{REMOVED_LINE}").map_err(CommandError::Output)?;
    }
    Ok(())
}
