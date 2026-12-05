// SPDX-License-Identifier: AGPL-3.0-only
//! The builders of the messaging commands: `send`, `resend` and `receive`.

use clap::{Arg, ArgAction, Command, value_parser};

use super::{id, node_list, path_arg, single_network_id, with_profile};

pub(super) fn send() -> Command {
    with_profile(Command::new("send"))
        .about(
            "Encrypt the message from standard input for the contact card and store it in the \
             contact's mailbox",
        )
        .long_about(
            "Encrypt the message from standard input for the contact card and store it in the \
             contact's mailbox.\n\n\
             Also registers an inbox of its own on `--node`, so the contact can write back to \
             the card written by `--card-out`. The message goes to every active device of the \
             contact: into the mailbox it granted to this device (ADR 0021 section 2.5), or \
             else into its intro queue (section 2.7). The command fails when a device could not \
             be reached.",
        )
        .arg(node_list())
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network of this device's own mailbox, as the hexadecimal of its id (1 to \
                     255 bytes)",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::TO, "to", "TO")
                .help("Contact card of the recipient (written by the recipient's `--card-out`)")
                .required(true),
        )
        .arg(
            path_arg(id::CARD_OUT, "card-out", "CARD_OUT")
                .help("Where to write this device's own contact card (public data)"),
        )
}

pub(super) fn resend() -> Command {
    with_profile(Command::new("resend"))
        .about(
            "Send again the copies that no node took for the account of the contact card, and \
             say how many left",
        )
        .long_about(
            "Send again the copies that no node took for the account of the contact card, in the \
             order they were queued, and say how many left.\n\n\
             A message whose copies were queued because no node answered (see `send`) stays \
             queued in the profile; this command, and `send` to the same card, send it again. \
             Standard input is the password line (unless `--password-file` supplies it) and \
             nothing else. The command fails while a copy is still queued.",
        )
        .arg(node_list())
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network the copies were sent in, as the hexadecimal of its id (1 to 255 \
                     bytes)",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::TO, "to", "TO")
                .help(
                    "Contact card of the recipient: the account whose copies are sent again and \
                     the nodes to ask",
                )
                .required(true),
        )
}

pub(super) fn receive() -> Command {
    with_profile(Command::new("receive"))
        .about(
            "Register an inbox on `--node`, write the contact card, wait for one message and \
             print it (or check it with `--expect-stdin`)",
        )
        .arg(node_list())
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network of the mailbox, as the hexadecimal of its id (1 to 255 bytes). \
                     The device keeps one mailbox, with keys of its own, per network",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::CARD_OUT, "card-out", "CARD_OUT")
                .help("Where to write the contact card (public data) once the inbox is ready")
                .required(true),
        )
        .arg(
            Arg::new(id::TIMEOUT_SECS)
                .long("timeout-secs")
                .value_name("TIMEOUT_SECS")
                .help("Seconds to wait for a message")
                .value_parser(value_parser!(u64))
                .default_value("60"),
        )
        .arg(
            Arg::new(id::EXPECT_STDIN)
                .long("expect-stdin")
                .help(
                    "Treat the rest of standard input as the expected message: print `payload \
                     matches` and exit 0 on equality, fail otherwise, and never print the \
                     message itself",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(path_arg(id::EXPECT_SENDER, "expect-sender", "CARD").help(
            "Contact card of the account the message must come from: its device list is \
                 fetched from the card's node first, so this run confirms the sender; a \
                 message from another sender, or whose sender is not confirmed, fails with \
                 nothing on standard output",
        ))
}
