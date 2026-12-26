// SPDX-License-Identifier: AGPL-3.0-only
//! The builders of the two linking commands (flow F06, spec section 3.2,
//! "Linking a device"): `link-device` on the new device, `approve-link` on the
//! existing one. No argument carries a password, the code, the check code or an
//! answer, and none reads the environment.

use clap::{Arg, ArgAction, Command};

use super::{id, single_network_id, single_node, with_profile};

/// The help of `--password-file`: the owner-only rule per platform.
const OWNER_ONLY_RULE: &str = "the file must be readable and writable only by its owner (mode \
                               600 on Unix); Windows builds refuse to start for now; on macOS \
                               a file whose access list (extended ACL) may give access to others, \
                               or cannot be read, is refused: use a file in a private folder of \
                               your own, or ask the administrator of this computer";

pub(super) fn link_device() -> Command {
    with_profile(Command::new("link-device"))
        .mut_arg(id::PROFILE, |argument| {
            argument.help(
                "The profile database file this device makes once the account lists it; it \
                 must not exist yet. Nothing is written before the listing",
            )
        })
        .mut_arg(id::PASSWORD_FILE, |argument| {
            argument.help(format!(
                "Read the password of the new profile from the first line of this file instead \
                 of from standard input; {OWNER_ONLY_RULE}"
            ))
        })
        .about(
            "Link this device to an account: show a linking code and its check code, then \
             confirm the account number the existing device shows",
        )
        .long_about(
            "Link this device to an account: show a linking code and its check code, then \
             confirm the account number the existing device shows.\n\n\
             Standard input is the password of the new profile (unless `--password-file` \
             supplies it), then `yes` once the account number matches the one on the existing \
             device. The code goes to standard output, everything else to standard error. The \
             profile is written only once the account lists this device.",
        )
        .arg(single_node(
            "The node that keeps the invitation and this device's mailbox, and takes the reply \
             to the existing device: a multiaddr ending in `/p2p/<peer-id>`. Give the existing \
             device the same node",
        ))
        .arg(
            Arg::new(id::PASSWORD_ONLY)
                .long("password-only")
                .help(
                    "When the system key store is there but cannot answer now (a locked \
                     keyring), make the profile with the password alone instead of stopping. A \
                     store that answers is still used",
                )
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn approve_link() -> Command {
    with_profile(Command::new("approve-link"))
        .mut_arg(id::PROFILE, |argument| {
            argument.help(
                "The profile database file of this device; `create-identity` and `recover` \
                 make it, and it opens with the password alone",
            )
        })
        .mut_arg(id::PASSWORD_FILE, |argument| {
            argument.help(format!(
                "Read the password that opens the profile from the first line of this file \
                 instead of from standard input; {OWNER_ONLY_RULE}. It never confirms the send"
            ))
        })
        .about(
            "Send this account to a new device: paste its linking code, compare the check code, \
             confirm with the password, then compare the account number",
        )
        .long_about(
            "Send this account to a new device: paste its linking code, compare the check code, \
             confirm with the password, then compare the account number.\n\n\
             Standard input is, in this order: the password that opens the profile (unless \
             `--password-file` supplies it), the linking code the new device shows, `yes` once \
             the check code matches, the password again, and `yes` once the account number \
             matches. The account, recovery seed included, is sent only after the second \
             password.",
        )
        .arg(single_node(
            "The node that keeps this device's own mailbox, where the new device replies, and \
             takes the new device list: a multiaddr ending in `/p2p/<peer-id>`. The same node as \
             the new device's `--node`",
        ))
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network of this device's own mailbox, as the hexadecimal of its id (1 to \
                     255 bytes); linking runs through the public network only for now, 7075626c6963",
                )
                .required(true)
                .value_parser(single_network_id),
        )
}
