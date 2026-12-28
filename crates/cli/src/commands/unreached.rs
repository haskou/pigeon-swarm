// SPDX-License-Identifier: AGPL-3.0-only
//! What the commands say of the networks that do not know a revocation yet (ADR 0025 section 10):
//! `revoke-device` and `publish-device-list` after their result line, `devices` with its rows and
//! `receive` at its end. The networks and what each waits for come from the SDK, which reads them
//! from the profile, so a later command and a restart say the same. A network shows as the
//! hexadecimal of its id, as `--network` takes it. No text says that a device is removed
//! everywhere: it is not while one line of these is shown.

use std::io::{self, Write};

use pigeon_sdk::{
    NetworkId, Profile, UnreachedNetwork, UnreachedReason, error::SdkError, lowercase_hex,
};

use super::CommandError;

/// What the networks named before it still allow the revoked device.
const STILL_READS: &str = "Until they do, it can still read there who is in the network, and \
     contacts there can still send it messages.";

/// What stands for the lines of the networks when the profile cannot name them.
const NOT_READ: &str = "The networks that do not know a revocation yet could not be read, so a \
     revoked device may still have access in any network of the account. Run pigeon-cli \
     publish-device-list --profile <PROFILE> --node <NODE> --network <NETWORK> once for each \
     network.";

/// Writes to `notes` which known networks a revocation did not reach: nothing when each has it.
/// `own` is true for the revocation of the key of this device, which can try nothing again.
///
/// # Errors
/// The error of `notes`.
pub(super) fn write_after_a_revocation(
    notes: &mut impl Write,
    unreached: &[UnreachedNetwork],
    own: bool,
) -> io::Result<()> {
    if unreached.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = unreached.iter().map(name_of).collect();
    let names = names.join(", ");
    if own {
        return writeln!(
            notes,
            "This device is removed. These networks do not know it yet: {names}. {STILL_READS} \
             Open another device of the account: it learns the removal and tells these networks. \
             If no other device is active, recover the account with the recovery seed. The \
             recovered device can tell the public network only, not a private one."
        );
    }
    writeln!(
        notes,
        "The device is removed. These networks do not know it yet: {names}. {STILL_READS}"
    )?;
    write_waiting(notes, unreached)
}

/// Writes to `notes` that the revocation could not check the networks of the account, so one that
/// another device joined may lack it and have no name here. `own` as in
/// [`write_after_a_revocation`].
///
/// # Errors
/// The error of `notes`.
pub(super) fn write_networks_not_checked(notes: &mut impl Write, own: bool) -> io::Result<()> {
    let next = if own {
        "Open another device of the account: it reads them and tells the networks that are left."
            .to_owned()
    } else {
        let public = lowercase_hex(NetworkId::public().as_bytes());
        format!(
            "Run pigeon-cli receive with --network {public} later: it reads them, and pigeon-cli \
             devices then names each network that is left. If this device no longer uses that \
             network, run pigeon-cli use-network with --network {public} first."
        )
    };
    writeln!(
        notes,
        "The networks of the account could not be checked. If another device of the account joined \
         a network that this device does not know, that network does not know the removal. {next}"
    )
}

/// Writes one line to `out` for each network that does not know a revocation yet, with the command
/// that goes on there.
///
/// # Errors
/// The error of `out`.
pub(super) fn write_waiting(
    out: &mut impl Write,
    unreached: &[UnreachedNetwork],
) -> io::Result<()> {
    for network in unreached {
        let name = name_of(network);
        let next = match network.waits_for {
            UnreachedReason::Password => format!(
                "needs your password: run pigeon-cli publish-device-list --profile <PROFILE> \
                 --node <NODE> --network {name}"
            ),
            UnreachedReason::AnotherDevice => {
                "waiting for another device of the account, which tells it once it is open"
                    .to_owned()
            }
            UnreachedReason::NetworkNotInUse => format!(
                "this device no longer uses it: run pigeon-cli publish-device-list --profile \
                 <PROFILE> --node <NODE> --network {name}"
            ),
            // The next check, and a reason that a later SDK adds, which waits as well.
            _ => format!("waiting: pigeon-cli receive with --network {name} tries again"),
        };
        writeln!(out, "revocation not known in network {name}: {next}")?;
    }
    Ok(())
}

/// Writes to `notes` the networks that still wait after a command that may have reached some, or
/// that they could not be read: the command did its work, so that changes no result.
///
/// # Errors
/// [`CommandError::Output`] when `notes` cannot be written.
pub(super) fn write_what_is_left(
    profile: &Profile,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    write_left(profile.networks_without_revocation(), notes)
}

/// [`write_what_is_left`] with what the profile gave.
fn write_left(
    left: Result<Vec<UnreachedNetwork>, SdkError>,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    match left {
        Ok(unreached) => write_waiting(notes, &unreached).map_err(CommandError::Output),
        Err(error) => {
            tracing::warn!(
                error = %pigeon_platform::error_chain::chain_text(&error),
                "the networks without a revocation could not be read"
            );
            writeln!(notes, "{NOT_READ}").map_err(CommandError::Output)
        }
    }
}

fn name_of(network: &UnreachedNetwork) -> String {
    lowercase_hex(network.network.as_bytes())
}

#[cfg(test)]
mod tests;
