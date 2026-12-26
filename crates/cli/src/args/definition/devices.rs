// SPDX-License-Identifier: AGPL-3.0-only
//! The builders of the commands about devices: those of the account and those of a contact.

use clap::{Arg, Command, value_parser};
use pigeon_sdk::DeviceId;

use super::{GOT_IT_ADDED, GOT_IT_REMOVED, id, single_network_id, single_node, with_profile};
use crate::{
    args::AccountIdBytes,
    hex::{self, HexError},
};

/// The profile arguments of a command that opens the profile of this device, with a help text of
/// their own: the shared one names the flags of other commands.
pub(super) fn device_profile(command: Command) -> Command {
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
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network to publish in, as the hexadecimal of its id (1 to 255 bytes): \
                     the list goes to no other one",
                )
                .required(true)
                .value_parser(single_network_id),
        )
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

/// `contact-devices`: the lines of one contact, or the end of the one the user saw.
pub(super) fn contact_devices() -> Command {
    device_profile(Command::new("contact-devices"))
        .about("Show the device changes of a contact that you have not seen, or end one line")
        .long_about(
            "Show the device changes of a contact that you have not seen, or end one line.\n\n\
             Without `--got-it` it prints one line with the number of devices that were removed \
             from the account and one with the number that were added, and ends nothing. With \
             `--got-it` and `--count` it ends the line of that kind, only when the number is the \
             one the line has now: a change that came after you read the line does not end with \
             it. Give the number of the line you just read. Contacts no node and sends nothing.",
        )
        .arg(
            Arg::new(id::ACCOUNT)
                .long("account")
                .value_name("ACCOUNT")
                .help(
                    "The account id of the contact, 64 hexadecimal digits, as `receive` prints it",
                )
                .required(true)
                .value_parser(account_id),
        )
        .arg(
            Arg::new(id::GOT_IT)
                .long("got-it")
                .value_name("KIND")
                .help("You saw the line of this kind: end it")
                .requires(id::COUNT)
                .value_parser([GOT_IT_REMOVED, GOT_IT_ADDED]),
        )
        .arg(
            Arg::new(id::COUNT)
                .long("count")
                .value_name("N")
                .help("The number of devices the line you saw was printed with")
                .requires(id::GOT_IT)
                .value_parser(value_parser!(u32)),
        )
}

/// Why the text of `--account` is no account id.
#[derive(Debug, thiserror::Error)]
enum AccountIdError {
    /// Not hexadecimal text.
    #[error(transparent)]
    Hex(#[from] HexError),
    /// Hexadecimal text of another length.
    #[error("an account id has 64 hexadecimal digits")]
    Length,
}

/// Reads an account id: 64 hexadecimal digits of either case.
fn account_id(text: &str) -> Result<AccountIdBytes, AccountIdError> {
    <[u8; 32]>::try_from(hex::decode(text)?)
        .map(AccountIdBytes)
        .map_err(|_| AccountIdError::Length)
}

/// Reads a device id: a number from 1 to 127.
fn device_id(text: &str) -> Result<DeviceId, String> {
    let number = text
        .parse::<u8>()
        .map_err(|_| "the device id must be a number from 1 to 127".to_owned())?;
    DeviceId::new(number).map_err(|_| "the device id must be from 1 to 127".to_owned())
}
