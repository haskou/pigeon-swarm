// SPDX-License-Identifier: AGPL-3.0-only
//! `revoke-device` (flow F07, spec section 3.2, "Revoking a device"; holders
//! SL-PS1266-HOLD and SL-HOLD-1266).
//!
//! The order is fixed, cheap refusals first: the key is resolved from the rows
//! of the SDK (`resolve`); the question is shown on standard error; the
//! answer is read (`answer`) and must be exactly `yes`; only then is the
//! password read, fresh and without echo, and checked by
//! [`Profile::authorize`], which is the gate (PS-401); only then is the node
//! contacted and the list signed, kept and published by the SDK. The password
//! of the unlock never reaches the gate, and the resolved key (never the id)
//! is what goes to the SDK.
//!
//! What is said when it fails: before the authorization, "nothing was signed";
//! after it, the keep may have happened and the publication not (holder
//! SL-HOLD-1266 3A and 3B), and the text says so without promising a retry
//! that the standing of the device would refuse.

use std::io::{Read, Write};

use pigeon_platform::terminal::{Echo, SecretLines};
use pigeon_sdk::{
    Libp2pConnector, Profile, Revoked, UserAuthorization, directory::DirectoryClient,
    port::DirectoryConnector,
};
use tokio::runtime::Handle;
use zeroize::Zeroizing;

use super::CommandError;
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
/// [`CommandError::WrongPassword`]; [`CommandError::NodeUnreachable`] (nothing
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
    let authorization = confirm_with_password(profile, stdin, &mut notes)?;
    let revoked = runtime.block_on(publish(profile, authorization, &args.node, &target))?;
    report(
        &target,
        (revoked.version, revoked.published),
        &mut std::io::stdout().lock(),
        &mut notes,
    )
}

/// Reads the password of the revocation, fresh, and passes it through the gate.
fn confirm_with_password<S: SecretLines>(
    profile: &Profile,
    stdin: &mut S,
    notes: &mut impl Write,
) -> Result<UserAuthorization, CommandError> {
    let terminal = stdin.is_terminal();
    if terminal {
        notes
            .write_all(PASSWORD_PROMPT.as_bytes())
            .and_then(|()| notes.flush())?;
    }
    let password: Zeroizing<Vec<u8>> = read_password_line(stdin, Echo::Hidden)?;
    if terminal {
        notes.write_all(b"\n")?;
    }
    profile.authorize(&password).map_err(wrong_password)
}

/// A refusal of the gate. Only a refusal of the key wraps says the password is
/// wrong: the SDK gives no finer name to the cause, so every `Protection` error
/// is shown so, and the error stays as the source for the key store text.
fn wrong_password(error: pigeon_sdk::ProfileError) -> CommandError {
    match error {
        pigeon_sdk::ProfileError::Protection(_) => CommandError::WrongPassword(error),
        other => CommandError::Profile(other),
    }
}

/// Connects to the node and has the SDK sign, keep and publish the revocation
/// of the key of `target`: this device's own key goes to
/// [`Profile::publish_own_key_revocation`], any other key to
/// [`Profile::publish_device_revocation`].
async fn publish(
    profile: &Profile,
    authorization: UserAuthorization,
    node: &str,
    target: &Target<'_>,
) -> Result<Revoked, CommandError> {
    // Before the authorization is spent: a node that cannot be reached signs
    // nothing.
    let connected = Libp2pConnector
        .connect_directory(node)
        .await
        .map_err(|error| CommandError::NodeUnreachable(error.into()))?;
    let mut directory = DirectoryClient::new(connected);
    let device = target.row.device_id().get();
    let own = target.row.is_this_device();
    let result = if own {
        profile
            .publish_own_key_revocation(authorization, &mut directory)
            .await
            .map_err(|error| error.to_string())
    } else {
        profile
            .publish_device_revocation(authorization, &mut directory, target.row.key())
            .await
            .map_err(|error| error.to_string())
    };
    result.map_err(|reason| {
        tracing::warn!(reason, "the revocation was not confirmed by a node");
        if own {
            CommandError::OwnRevocationNotPublished { device }
        } else {
            CommandError::RevocationNotPublished { device }
        }
    })
}

/// Writes the result: one line on `out` (standard output), and for this
/// device's own key the line on `notes` (standard error) that says what the
/// device does now. `(version, published)` is the version the node serves and whether this
/// run published it.
pub(in crate::commands) fn report(
    target: &Target<'_>,
    (version, published): (u64, bool),
    out: &mut impl Write,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let device = target.row.device_id().get();
    let what = if published {
        "revoked"
    } else {
        "was already revoked"
    };
    writeln!(out, "device {device} {what}: list version {version}")
        .map_err(CommandError::Output)?;
    if target.row.is_this_device() {
        writeln!(notes, "{REMOVED_LINE}").map_err(CommandError::Output)?;
    }
    Ok(())
}
