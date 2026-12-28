// SPDX-License-Identifier: AGPL-3.0-only
//! `end-network` and `use-network`: the end of the use of one network on this device and a new use
//! of it (ADR 0021 section 2.6.2, "The end of the use of a network"). Each is one change of the
//! profile: no node is asked, nothing is signed, and no contact is told by it.

use std::{fmt::Write as _, io::Write};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{NetworkUse, NetworkUseEnded, Profile, error::SdkError, lowercase_hex};

use super::{CommandError, network};
use crate::args::{EndNetworkArgs, UseNetworkArgs};

/// `end-network`: ends the use of the network of `args` on this device and says on `output` what
/// ended and what did not change. A network this device does not use is said to be so, and nothing
/// is changed.
///
/// # Errors
/// [`CommandError::InvalidNetwork`]; [`CommandError::RevocationWaits`] while a removed device may
/// still have access to the network, unless `args` says to go on; [`CommandError::Sdk`] for a
/// profile that cannot be written. Nothing is changed in any of them. [`CommandError::Output`]
/// when the output cannot be written, after the change.
pub fn end_network(
    args: &EndNetworkArgs,
    profile: &Profile,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    let network = network(&args.network.0)?;
    let name = lowercase_hex(network.as_bytes());
    let text = match profile.end_network(&network, args.even_if_revocation_waits) {
        Ok(ended) => ended_text(&name, &ended),
        Err(SdkError::NetworkNotInUse) => {
            format!("network {name}: this device does not use it; nothing was changed\n")
        }
        Err(SdkError::RevocationWaits { record_unreadable }) => {
            return Err(CommandError::RevocationWaits {
                network: name,
                record_unreadable,
            });
        }
        Err(error) => return Err(error.into()),
    };
    output
        .write_all(text.as_bytes())
        .map_err(CommandError::Output)
}

/// What `end-network` says of the use of the network `name` that ended.
fn ended_text(name: &str, ended: &NetworkUseEnded) -> String {
    let mut text = format!(
        "network {name}: this device no longer uses it\n\
         unsent texts deleted: {}\n\
         copies of messages ended: {}\n\
         No node and no contact was told. Contacts may still write to this device there, and it \
         does not read it. Other devices of this account are not changed.\n",
        ended.unsent_texts, ended.copies
    );
    if ended.networks_left == 0 {
        text.push_str("This device now uses no network and receives no messages.\n");
    }
    if ended.revocation_waits {
        // Writing to a `String` cannot fail.
        let _ = writeln!(
            text,
            "A removed device may still have access to network {name}. Run publish-device-list \
             with a node of that network to finish."
        );
    }
    text
}

/// `use-network`: takes the network of `args` back into use after `end-network` and says so on
/// `output`. A network whose use was not ended is said to be so, and nothing is changed.
///
/// # Errors
/// [`CommandError::InvalidNetwork`]; [`CommandError::Sdk`] with `OwnDeviceRemoved` for a device
/// that was removed from its account, and for a profile that cannot be written: nothing is changed.
/// [`CommandError::Output`] when the output cannot be written, after the change.
pub fn use_network(
    args: &UseNetworkArgs,
    profile: &Profile,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    let network = network(&args.network.0)?;
    let name = lowercase_hex(network.as_bytes());
    let used = profile.use_network_again(&network, &SystemClock)?;
    match used {
        NetworkUse::Again => writeln!(
            output,
            "network {name}: this device uses it again. Run receive to open its mailbox. Contacts \
             are told after that."
        ),
        NetworkUse::WasNotEnded => writeln!(
            output,
            "network {name}: its use was not ended on this device; nothing was changed"
        ),
    }
    .map_err(CommandError::Output)
}

#[cfg(test)]
mod tests;
