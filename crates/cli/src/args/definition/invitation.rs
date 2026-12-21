// SPDX-License-Identifier: AGPL-3.0-only
//! The builder of `accept-invitation`: the invitation is a path or `-`, never text. The value
//! parser takes any path, because a refusal of `clap` would repeat the value; the command refuses
//! the invitation prefix itself (`input::invitation`).

use clap::{Arg, Command, ValueHint, value_parser};
use pigeon_sdk::MAX_INVITATION_TEXT_BYTES;
use std::path::PathBuf;

use super::{id, single_network_id, with_profile};

pub(super) fn accept_invitation() -> Command {
    with_profile(Command::new("accept-invitation"))
        .about(
            "Keep the admission token of a public invitation, read from a file or from standard \
             input, for the network it names",
        )
        .long_about(format!(
            "Keep the admission token of a public invitation, read from a file or from standard \
             input, for the network it names.\n\n\
             The invitation text holds the token, so it is never an argument: give the path of a \
             file that holds it, or `-` to read it from standard input, after the password line \
             unless `--password-file` supplies the password. A command line that holds the \
             invitation prefix in any argument, in any case, is refused before anything is parsed or \
             any file is looked at. At most {MAX_INVITATION_TEXT_BYTES} bytes are read. \
             The token is kept in the profile for the node that issued the invitation and is \
             sent once, with the first registration of the mailbox at that node. Contacts no \
             node. Delete the file afterwards: it still holds the token.",
        ))
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network the invitation is for, as the hexadecimal of its id (1 to 255 \
                     bytes)",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            Arg::new(id::INVITATION)
                .value_name("PATH")
                .help("The file that holds the invitation, or `-` for standard input")
                .required(true)
                .value_parser(value_parser!(PathBuf))
                .value_hint(ValueHint::AnyPath),
        )
}
