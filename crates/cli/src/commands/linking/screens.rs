// SPDX-License-Identifier: AGPL-3.0-only
//! The screens of the two linking commands, word for word (spec section 3.2,
//! "Linking a device", steps 1 to 4). Every question, note and warning goes to
//! standard error; standard output carries only the code (new device) and the
//! result line.
//!
//! Three 16-symbol values appear and must not be taken for one another: the
//! check code and the account number are labelled and shown in four groups
//! separated by spaces, the device fingerprint is hyphenated and shown only
//! after the listing, for later recognition (spec section 3.13.8 rule 4: no
//! screen asks the user to type or compare it). No other form of a key is shown.

use std::fmt::Write as _;

use pigeon_sdk::{
    DeviceFingerprint, DeviceId, linking::ProvisioningReceipt, linking_code::CheckCode,
    profile::GrantsPending,
};

/// The warning before the code is read on the existing device: a code someone
/// else sent is how an attacker gets the account.
pub const PASTE_WARNING: &str =
    "Never paste a code someone sent you: paste only the code that your own new device shows now.";

/// The warning on both devices before the account goes: the seed travels with it.
pub const SEED_WARNING: &str = "Linking sends this account's recovery seed to the new device. The \
                                seed is the whole account: never give it to anyone, and only a \
                                new account takes it back.";

/// What the existing device says whenever a linking fails after the send: the
/// seed cannot be called back.
pub const SENT_NOTE: &str = "The recovery seed was already sent to that device and cannot be \
                             recalled: if it is not your device, follow SE-01 (seed exposure: \
                             make a new account).";

/// The prompt of the code on a terminal.
pub const CODE_PROMPT: &str = "Paste the linking code from the new device and press Enter:";

/// The prompt of the password that confirms the send, on a terminal.
pub const GATE_PROMPT: &str = "Password to send your account: ";

/// The line the new device writes before its code when the node lost the
/// invitation and a new one was published.
pub const RESTARTED_LINE: &str =
    "The node lost the invitation: the old code no longer works. New code:";

/// The check code or the account number in four groups of four, with its label.
fn labelled(label: &str, value: &CheckCode) -> String {
    format!("{label}: {}", value.to_display_text())
}

/// The lines of the new device around its code (step 1): the heading before
/// the code, and what follows it on standard error.
pub struct CodeScreen {
    /// Written to standard error before the code.
    pub before: &'static str,
    /// Written to standard error after the code, every line ended.
    pub after: String,
}

/// The screen of the new device while its code is shown (step 1).
#[must_use]
pub fn code_screen(check_code: &CheckCode) -> CodeScreen {
    CodeScreen {
        before: "Linking code (valid for 2 minutes, for one device):",
        after: format!(
            "{}\n\
             On your existing device run pigeon-cli approve-link and paste this code. Send only \
             if the check code it shows is the same in all four groups.\n\
             {SEED_WARNING}\n\
             Waiting for the existing device. Press Ctrl-C to cancel and withdraw the code.\n",
            labelled("Check code", check_code)
        ),
    }
}

/// The question of the new device once an account arrived (step 3).
#[must_use]
pub fn new_device_account_number(account_number: &CheckCode) -> String {
    format!(
        "An existing device sent its account to this device.\n\
         {}\n\
         Compare all four groups with the account number on the existing device.\n\
         Type yes if they are the same:\n",
        labelled("Account number", account_number)
    )
}

/// The question of the existing device before anything is sent (step 2): the
/// check code of the fetched bundle, never of the pasted text.
#[must_use]
pub fn send_question(check_code: &CheckCode) -> String {
    format!(
        "Send your account to this device?\n\
         {}\n\
         Compare all four groups with the check code on the new device.\n\
         {SEED_WARNING}\n\
         Type yes if the new device shows the same check code:\n",
        labelled("Check code", check_code)
    )
}

/// The lines of the existing device after the send (step 2): what the receipt
/// says was not carried. Never silent about it, and no line says that grants
/// follow: this version does not send the ones that did not fit.
#[must_use]
pub fn sent_lines(receipt: &ProvisioningReceipt) -> String {
    let mut lines = String::from("Account sent to the new device.\n");
    if receipt.correspondents_not_carried > 0 {
        let _ = writeln!(
            lines,
            "{} contacts were not carried: accept each of them again on the new device.",
            receipt.correspondents_not_carried
        );
    }
    if receipt.grants_pending > 0 {
        lines.push_str(&grants_not_sent(
            &receipt.grants_pending.to_string(),
            "the new device",
        ));
        lines.push('\n');
    }
    lines
}

/// The sentence about the write grants that did not fit the account transfer
/// (spec sections 3.2 step 4 and 3.8.11): `count` names how many, `device` the
/// device that reaches each of those contacts by a first message.
fn grants_not_sent(count: &str, device: &str) -> String {
    format!(
        "{count} write grants did not fit the account transfer and this version does not send \
         them: {device} reaches each of those contacts by a first message, and the contact's \
         answer gives the grant again."
    )
}

/// The question of the existing device after the send (step 3).
#[must_use]
pub fn existing_account_number(account_number: &CheckCode) -> String {
    format!(
        "The new device shows the account number once it has received the account.\n\
         {}\n\
         Compare all four groups with the account number on the new device.\n\
         Type yes if they are the same:\n",
        labelled("Account number", account_number)
    )
}

/// The result line of the existing device (standard output) once it listed the
/// new device, and the note that says where that fingerprint shows again.
#[must_use]
pub fn listed_lines(
    device: DeviceId,
    fingerprint: &DeviceFingerprint,
    version: u64,
) -> (String, &'static str) {
    (
        format!(
            "device {} linked: fingerprint {fingerprint}, device list version {version}",
            device.get()
        ),
        "The new device shows this fingerprint on its own row of pigeon-cli devices.",
    )
}

/// The result line of the new device (standard output) once it is listed and
/// its profile is written.
#[must_use]
pub fn linked_line(device: DeviceId, fingerprint: &str) -> String {
    format!(
        "linked: this device is device {} of the account, fingerprint {fingerprint}",
        device.get()
    )
}

/// The line of the new device about the grants the transfer did not carry
/// (spec section 3.2 step 4: it says when grants are missing), from the count
/// the profile keeps; `None` when every grant came.
#[must_use]
pub fn grants_pending_line(pending: GrantsPending) -> Option<String> {
    match pending {
        GrantsPending::Complete => None,
        GrantsPending::Arriving { received, expected } => Some(grants_not_sent(
            &expected.saturating_sub(received).to_string(),
            "this device",
        )),
        // `Incomplete` (the count cannot be read), and every kind a later SDK
        // adds (the enum is `non_exhaustive`): missing grants, never none.
        _ => Some(grants_not_sent("Some", "this device")),
    }
}
