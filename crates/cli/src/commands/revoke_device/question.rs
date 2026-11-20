// SPDX-License-Identifier: AGPL-3.0-only
//! The question of `revoke-device` (holders SL-PS1266-HOLD item 1f, its amend
//! of SL-PS1390, and SL-HOLD-1266 item 3A): the row to revoke with its full
//! fingerprint and its mark, how to check it, what a revocation does and does
//! not stop, and the line that asks for `yes`. It promises nothing a
//! revocation cannot keep: none of the words "refus", "reject", "no longer
//! accepted", "every message", "all messages" (PS-025 criterion 2).

use std::fmt::Write as _;

use super::resolve::Target;
use crate::{
    commands::devices::row_line,
    notices::{REMOVED_NOTE, REVOKE_LATENCY_NOTE},
};

/// What the question says about the seed a removed device still holds
/// (SL-HOLD-1266 3A).
const OWN_SEED_NOTE: &str = "It keeps the recovery seed under the password of this profile \
     until the profile is deleted: whoever opens the profile can give the account a new device.";

/// What it says when the revocation leaves the account without an active
/// device.
const LAST_DEVICE_NOTE: &str = "No other device of the account is active: after this, only \
     pigeon-cli recover with the recovery seed gives the account a device again.";

/// The text of the question, ending with the line that asks for the answer.
pub(in crate::commands) fn question(target: &Target<'_>) -> String {
    let device = target.row.device_id().get();
    let mut text = String::from("Revoke this device of the account?\n");
    let _ = writeln!(text, "  {}", row_line(target.row));
    for standby in &target.standby {
        let _ = writeln!(
            text,
            "  device {}  fingerprint {}  standby, takes id {device} after this",
            standby.device_id().get(),
            standby.fingerprint()
        );
    }
    let _ = writeln!(
        text,
        "Check this fingerprint on the Devices row of the device you mean (pigeon-cli devices). \
         The key of a revoked device can never be used for this account again; a device that \
         holds the recovery seed can come back with a new key: then follow SE-01 (seed \
         exposure: make a new account)."
    );
    let _ = writeln!(text, "{REVOKE_LATENCY_NOTE}");
    if target.row.is_this_device() {
        let _ = writeln!(text, "This is the device you are using now.");
        let _ = writeln!(text, "{REMOVED_NOTE}");
        let _ = writeln!(text, "{OWN_SEED_NOTE}");
        if target.no_other_active {
            let _ = writeln!(text, "{LAST_DEVICE_NOTE}");
        }
    }
    let _ = writeln!(text, "Type yes to revoke device {device}:");
    text
}
