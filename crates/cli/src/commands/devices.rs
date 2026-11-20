// SPDX-License-Identifier: AGPL-3.0-only
//! `devices` (flow F07, spec section 3.2, "Revoking a device"): one line per
//! device key of the account, from the one read of the own device rows of the
//! SDK ([`Profile::own_device_rows`]). The command computes no state: the id,
//! the state and the mark come from the row, and the key shows only as its
//! [`pigeon_sdk::DeviceFingerprint`] (spec section 3.13.8). Standard output
//! only; no node is contacted and nothing is signed.

use std::io::{self, Write};

use pigeon_sdk::{OwnDeviceRow, Profile};

use super::CommandError;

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
/// output.
///
/// # Errors
/// [`CommandError::Sdk`] when the rows cannot be read;
/// [`CommandError::Output`] when standard output cannot be written.
pub fn list_devices(profile: &Profile) -> Result<(), CommandError> {
    let rows = profile.own_device_rows()?;
    write_rows(&mut io::stdout().lock(), &rows).map_err(CommandError::Output)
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
