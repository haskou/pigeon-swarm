// SPDX-License-Identifier: AGPL-3.0-only
//! The builders of `end-network` and `use-network`: the profile and one network, and for the first
//! the switch that goes on while a revocation waits.

use clap::{Arg, ArgAction, Command};

use super::{id, single_network_id, with_profile};

pub(super) fn end_network() -> Command {
    with_profile(Command::new("end-network"))
        .about("End the use of one network on this device: it reads and sends nothing there")
        .long_about(
            "End the use of one network on this device: it reads and sends nothing there.\n\n\
             The texts for that network that were never sent are deleted, and the copies that wait \
             for a node or for an acknowledgement end. Contacts, the history and every other \
             network stay. No node is asked and no contact is told: contacts may still write to \
             this device there, and it does not read it. `use-network` uses the network again. \
             The command is refused while a device removed from the account may still have access \
             to the network, because no node there has taken the device list yet.",
        )
        .arg(network("The network whose use ends"))
        .arg(
            Arg::new(id::EVEN_IF_REVOCATION_WAITS)
                .long("even-if-revocation-waits")
                .help(
                    "End it also while a removed device may still have access to the network; \
                     `publish-device-list` with a node of that network can still finish it",
                )
                .action(ArgAction::SetTrue),
        )
}

pub(super) fn use_network() -> Command {
    with_profile(Command::new("use-network"))
        .about("Use a network again whose use `end-network` ended on this device")
        .long_about(
            "Use a network again whose use `end-network` ended on this device.\n\n\
             The same mailbox comes back with a new write permission. Nothing that the end deleted \
             or ended comes back. No node is asked: run `receive` in that network afterwards, which \
             opens the mailbox, reads what contacts wrote meanwhile and tells them.",
        )
        .arg(network("The network to use again"))
}

/// `--network`, whose help begins with `what`.
fn network(what: &str) -> Arg {
    Arg::new(id::NETWORK)
        .long("network")
        .value_name("NETWORK")
        .help(format!(
            "{what}, as the hexadecimal of its id (1 to 255 bytes)"
        ))
        .required(true)
        .value_parser(single_network_id)
}
