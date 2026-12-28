// SPDX-License-Identifier: AGPL-3.0-only
//! `revoke-device` (flow F07, spec section 3.2, "Revoking a device").
//!
//! The order is fixed, cheap refusals first: the key is resolved from the rows of the SDK
//! (`resolve`); the question is shown on standard error; the answer must be exactly `yes`
//! (`answer`); only then is the password read, fresh and without echo, and checked by
//! [`Profile::authorize`], the gate; only then is the node contacted, first for the newest identity
//! document of the account, which names its networks, then in each network, and the one list
//! signed, kept and published by the SDK. The networks it did not reach are named after the result
//! line (`unreached`), each with the command that goes on. The password of the unlock never reaches
//! the gate, and the resolved key (never the id) goes to the SDK.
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
    NetworkNodes, OwnExitError, Profile, RevocationError, RevocationReach, UserAuthorization,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    node_address::ThirdPartyAddresses,
    port::{DirectoryConnector, NetworkEntry},
};
use tokio::runtime::Handle;
use zeroize::Zeroizing;

use super::{
    CommandError, connector,
    publish_device_list::Publication,
    unreached::{write_after_a_revocation, write_networks_not_checked},
};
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
/// question and the password, in the networks of the account at the node of
/// `args.node`. Standard output gets the result line, standard error the question
/// and the networks that the revocation did not reach.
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
    let (mut out, mut notes) = (std::io::stdout(), std::io::stderr());
    revoke_device_to(args, profile, stdin, runtime, &mut out, &mut notes)
}

/// [`revoke_device`] with `out` as the standard output and `notes` as the standard error.
pub(super) fn revoke_device_to<S: Read + SecretLines>(
    args: &RevokeDeviceArgs,
    profile: &Profile,
    stdin: &mut S,
    runtime: &Handle,
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let rows = profile.own_device_rows()?;
    let target = resolve(&rows, args.device)?;
    notes
        .write_all(question::question(&target).as_bytes())
        .and_then(|()| notes.flush())?;
    answer::confirmed(stdin)?;
    let authorization = confirm_with_password(profile, stdin, notes, PASSWORD_PROMPT)?;
    let connector = connector(&[&args.node], args.dial.third_party);
    let reach = runtime.block_on(publish(
        profile,
        authorization,
        &connector,
        &args.node,
        &target,
    ))?;
    let publication = if reach.revoked.published {
        Publication::Published
    } else {
        Publication::AlreadyInPlace
    };
    report(&target, reach.revoked.version, publication, out, notes)?;
    let own = target.row.is_this_device();
    write_after_a_revocation(notes, &reach.unreached, own).map_err(CommandError::Output)?;
    if !reach.networks_checked {
        write_networks_not_checked(notes, own).map_err(CommandError::Output)?;
    }
    Ok(())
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

/// Connects to the node of `--node` in the network of `entry`.
///
/// # Errors
/// [`CommandError::NodeUnreachable`]: nothing was signed.
pub(in crate::commands) async fn connect(
    entry: NetworkEntry<'_>,
    node: &str,
    third_party: ThirdPartyAddresses,
) -> Result<DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node>, CommandError> {
    DirectoryClient::connect(&connector(&[node], third_party), entry, node)
        .await
        .map_err(|error| CommandError::NodeUnreachable(error.into()))
}

/// Has the SDK sign, keep and publish the revocation of the key of `target` in
/// the networks of the account, at the node at `node` in each: the networks that the newest
/// document of the account at that node names, joined with the known ones. This device's own
/// key goes to [`Profile::revoke_own_key_in_networks`], any other key to
/// [`Profile::revoke_device_in_networks`].
///
/// # Errors
/// [`CommandError::NodeUnreachable`] when no network was reached, before
/// anything was signed; [`CommandError::RevocationNotPublished`] and
/// [`CommandError::OwnRevocationNotPublished`], with the kept fact of the SDK
/// error.
pub(in crate::commands) async fn publish<C: DirectoryConnector>(
    profile: &Profile,
    authorization: UserAuthorization,
    connector: &C,
    node: &str,
    target: &Target<'_>,
) -> Result<RevocationReach, CommandError> {
    let nodes: Vec<NetworkNodes> = profile
        .newest_account_networks(connector, node)
        .await?
        .into_iter()
        .map(|network| NetworkNodes::new(network, vec![node.to_owned()]))
        .collect();
    let device = target.row.device_id().get();
    if target.row.is_this_device() {
        profile
            .revoke_own_key_in_networks(authorization, connector, &nodes)
            .await
            .map_err(|error| match error {
                OwnExitError::Refused(refused) if is_no_answer(&refused) => {
                    CommandError::NodeUnreachable(refused)
                }
                error => not_confirmed(true, device, &error, error.kept()),
            })
    } else {
        profile
            .revoke_device_in_networks(authorization, connector, &nodes, target.row.key())
            .await
            .map_err(|error| match error {
                RevocationError::Sdk(refused) if is_no_answer(&refused) => {
                    CommandError::NodeUnreachable(refused)
                }
                error => not_confirmed(false, device, &error, error.kept()),
            })
    }
}

/// Whether `error`, from before anything was signed, says that the node gave no answer; an answer
/// that refuses is told as a revocation that was not published.
const fn is_no_answer(error: &SdkError) -> bool {
    matches!(error, SdkError::Transport(cause) if !matches!(cause, TransportError::DirectoryRefused { .. }))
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
