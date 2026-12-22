// SPDX-License-Identifier: AGPL-3.0-only
//! The builders of `devices` and `revoke-device` (flow F07).
//!

use clap::{Arg, Command, value_parser};
use pigeon_sdk::DeviceId;

use super::{id, single_node, with_profile};

/// The profile arguments of the two commands, with a help text of their own: the
/// shared one names the flags of other commands, and these two take no other.
fn device_profile(command: Command) -> Command {
    with_profile(command)
        .mut_arg(id::PROFILE, |argument| {
            argument.help(
                "The profile database file of this device; `create-identity` and `recover` \
                 make it, and it opens with the password alone",
            )
        })
        .mut_arg(id::PASSWORD_FILE, |argument| {
            argument.help(
                "Read the password that opens the profile from the first line of this file \
                 instead of from standard input; the file must be readable by its owner only \
                 (mode 600). It never confirms a revocation",
            )
        })
}

pub(super) fn devices() -> Command {
    device_profile(Command::new("devices"))
        .about("List the devices of the account: id, fingerprint, state, and which one is this")
}

pub(super) fn revoke_device() -> Command {
    device_profile(Command::new("revoke-device"))
        .about("Revoke one device of the account, by its device id")
        .arg(single_node(
            "A node that holds the account's records: a multiaddr ending in `/p2p/<peer-id>`. \
             The new device list is published there",
        ))
        .arg(
            Arg::new(id::DEVICE)
                .long("device")
                .value_name("DEVICE")
                .help("The device id (1 to 127) of the row `devices` shows")
                .required(true)
                .value_parser(device_id),
        )
}

pub(super) fn publish_device_list() -> Command {
    device_profile(Command::new("publish-device-list"))
        .about("Publish the device list kept on this device, when no node serves it yet")
        .arg(single_node(
            "A node that holds the account's records: a multiaddr ending in `/p2p/<peer-id>`. \
             The kept device list is published there",
        ))
}

pub(super) fn resend_first_publication() -> Command {
    device_profile(Command::new("resend-first-publication"))
        .about(
            "Send again the first records that `create-identity` signed and kept and that no \
             node confirmed",
        )
        .long_about(
            "Send again the first records that `create-identity` signed and kept and that no \
             node confirmed.\n\nSigns nothing and reads no seed: the same signed bytes go to the \
             node they are signed for, on one connection, after the profile checked that they \
             are its own. Every other command that opens such a profile stops and names this \
             one. Opens the profile with the password alone, like `send`.",
        )
        .arg(
            Arg::new(id::NODE)
                .long("node")
                .value_name("NODE")
                .help(
                    "Another address of the node the first records are signed for: a multiaddr \
                     ending in `/p2p/<peer-id>` of that node. Without it, the address of the \
                     first publication",
                )
                .value_parser(value_parser!(String)),
        )
}

/// Reads a device id: a number from 1 to 127.
fn device_id(text: &str) -> Result<DeviceId, String> {
    let number = text
        .parse::<u8>()
        .map_err(|_| "the device id must be a number from 1 to 127".to_owned())?;
    DeviceId::new(number).map_err(|_| "the device id must be from 1 to 127".to_owned())
}
