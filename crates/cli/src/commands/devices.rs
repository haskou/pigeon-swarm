// SPDX-License-Identifier: AGPL-3.0-only
//! `devices` (flow F07, spec section 3.2, "Revoking a device"): one line per
//! device key of the account, from the one read of the own device rows of the
//! SDK ([`Profile::own_device_rows`]). The command computes no state: the id,
//! the state and the mark come from the row, and the key shows only as its
//! [`pigeon_sdk::DeviceFingerprint`] (spec section 3.13.8). After the rows, one
//! line per network whose mailbox rotation is not finished, from the one
//! read-only read of the SDK ([`Profile::rotations_not_finished`]): it names the
//! network and nothing else. Standard output only; no node is contacted and
//! nothing is signed or written.

use std::io::{self, Write};

use pigeon_sdk::{NetworkId, OwnDeviceRow, Profile};

use super::CommandError;
use crate::hex;

/// Decides whether the password of `devices` and `revoke-device` can be typed:
/// a terminal needs a platform that reads a terminal without echo
/// (`hidden_input_supported`, false on a Windows console today). Without it the
/// password would be shown as typed, so the command is refused before it asks
/// for it; a pipe is always fine.
///
/// # Errors
/// [`CommandError::HiddenPasswordUnsupported`] for a terminal that cannot be
/// read without echo.
pub fn check_password_can_be_hidden(
    stdin_is_terminal: bool,
    hidden_input_supported: bool,
) -> Result<(), CommandError> {
    if stdin_is_terminal && !hidden_input_supported {
        Err(CommandError::HiddenPasswordUnsupported)
    } else {
        Ok(())
    }
}

/// `devices`: prints one line per device key of the account on standard
/// output, then one line per network whose mailbox rotation is not finished.
/// Both reads happen before the first line is written, so a failed read leaves
/// standard output empty.
///
/// # Errors
/// [`CommandError::Sdk`] when the rows or the rotations cannot be read;
/// [`CommandError::Output`] when standard output cannot be written.
pub fn list_devices(profile: &Profile) -> Result<(), CommandError> {
    let rows = profile.own_device_rows()?;
    let unfinished = profile.rotations_not_finished()?;
    let mut out = io::stdout().lock();
    write_rows(&mut out, &rows)
        .and_then(|()| write_unfinished_rotations(&mut out, &unfinished))
        .map_err(CommandError::Output)
}

/// Writes the row lines of `rows` to `out`.
pub(super) fn write_rows(out: &mut impl Write, rows: &[OwnDeviceRow]) -> io::Result<()> {
    for row in rows {
        writeln!(out, "{}", row_line(row))?;
    }
    Ok(())
}

/// The one text of a row: `device <id>  fingerprint <XXXX-XXXX-XXXX-XXXX>
/// <state>` and `  (this device)` on the row of this device. The question of
/// `revoke-device` shows the same line.
pub(super) fn row_line(row: &OwnDeviceRow) -> String {
    let mark = if row.is_this_device() {
        "  (this device)"
    } else {
        ""
    };
    format!(
        "device {}  fingerprint {}  {}{mark}",
        row.device_id().get(),
        row.fingerprint(),
        row.state()
    )
}

/// Writes the line of each network in `unfinished`: the mailbox rotation of an
/// own-device revocation has not finished there and goes on at the next
/// `receive`, which is the command that runs it. The network shows as the
/// hexadecimal of its id, as `--network` takes it; nothing else about the
/// rotation is shown (no key, no mailbox id, no version, no deadline).
pub(super) fn write_unfinished_rotations(
    out: &mut impl Write,
    unfinished: &[NetworkId],
) -> io::Result<()> {
    for network in unfinished {
        writeln!(
            out,
            "mailbox rotation not finished in network {}: it continues at the next receive",
            hex::encode(network.as_bytes())
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/devices_rotation/mod.rs"]
mod tests;
