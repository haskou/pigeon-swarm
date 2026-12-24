// SPDX-License-Identifier: AGPL-3.0-only
//! The builders of the identity commands (`create-identity`, `recover`, `answer-change`).

use clap::{Arg, ArgAction, Command, value_parser};

use super::{
    ANSWER_MINE, ANSWER_NOT_MINE, id, network_id, one_time_prekeys, single_node, with_profile,
};

pub(super) fn create_identity() -> Command {
    with_profile(Command::new("create-identity"))
        .about(
            "Create a new identity: make a seed, show it once, ask for one group of it back, \
             create the profile, then publish the identity records and one-time prekeys on \
             `--node`",
        )
        .long_about(
            "Create a new identity: make a seed, show it once, ask for one group of it back, \
             create the profile, then publish the identity records and one-time prekeys on \
             `--node`.\n\n\
             Takes nothing on standard input but the password line (unless `--password-file` \
             supplies it) and the retyped group. The seed goes to standard output once and no \
             command shows it again: write it down. A standard output that is not a terminal \
             is refused unless `--allow-non-terminal-seed-output` is given.",
        )
        .arg(single_node(
            "Node that takes the identity: a multiaddr ending in `/p2p/<peer-id>`",
        ))
        .arg(
            Arg::new(id::NETWORKS)
                .long("network")
                .value_name("NETWORKS")
                .help(
                    "A network the identity enters, as the hexadecimal of its id (1 to 255 \
                     bytes). Repeat the flag for several. The node takes a new identity only if \
                     it lists a network that the node serves",
                )
                .required(true)
                .action(ArgAction::Append)
                .value_parser(network_id),
        )
        .arg(one_time_prekeys())
        .arg(
            Arg::new(id::ALLOW_NON_TERMINAL_SEED_OUTPUT)
                .long("allow-non-terminal-seed-output")
                .help(
                    "Write the seed to a standard output that is not a terminal (a pipe, a \
                     file). Without this flag the command refuses before it asks for the \
                     password",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(password_only())
}

/// `--password-only`: the explicit choice of tier T2 when the system key store
/// is there but cannot answer now (ADR 0008 section 2.3 rule 3). It never
/// lowers a store that answers, and without a store the profile is on T2
/// anyway.
fn password_only() -> Arg {
    Arg::new(id::PASSWORD_ONLY)
        .long("password-only")
        .help(
            "When the system key store is there but cannot answer now (a locked keyring), make \
             the profile with the password alone instead of stopping. A store that answers is \
             still used",
        )
        .action(ArgAction::SetTrue)
}

pub(super) fn recover() -> Command {
    with_profile(Command::new("recover"))
        .about(
            "Recover an existing account on this device from its recovery seed: find the \
             account on `--node`, show it, make the profile, list this device in a new \
             `DeviceList` and publish its bundle and one-time prekeys",
        )
        .long_about(
            "Recover an existing account on this device from its recovery seed: find the \
             account on `--node`, show it, make the profile, list this device in a new \
             `DeviceList` and publish its bundle and one-time prekeys.\n\n\
             The only command that reads a seed. Standard input is the password line (unless \
             `--password-file` supplies it), then the seed line. The profile keeps the seed \
             sealed in itself, so every later `send` and `receive` needs the password alone.\n\n\
             A recovery that stopped after this device's `DeviceList` may have reached the node \
             leaves its profile unconfirmed. `--finish` settles it (the device is listed and its \
             keys are published) and `--give-up` revokes the device and removes the profile; \
             both read the password and the seed again.\n\n\
             A recovery whose `DeviceList` the node already shows, but whose bundle or \
             one-time prekeys are missing, is ended by `--resume`: it sends the bundle and the \
             prekeys, the same signed bytes again when an earlier attempt had started, and signs no \
             device list. It reads the password and the seed again.",
        )
        .arg(single_node(
            "A node that holds the account's records: a multiaddr ending in `/p2p/<peer-id>`. \
             The device list and the bundle are published there",
        ))
        .arg(one_time_prekeys())
        .arg(
            Arg::new(id::FINISH)
                .long("finish")
                .help(
                    "Settle the unconfirmed profile that an earlier recovery left at \
                     `--profile`: list this device and publish its keys",
                )
                .action(ArgAction::SetTrue)
                .conflicts_with_all([id::GIVE_UP, id::RESUME]),
        )
        .arg(
            Arg::new(id::GIVE_UP)
                .long("give-up")
                .help(
                    "Give up the profile that an earlier recovery left at `--profile`: revoke \
                     this device's key and remove the profile. A profile whose publication is \
                     stuck beyond the re-sign window, or whose device was removed from the \
                     account, is shown first and removed only with `--accept-data-loss`",
                )
                .action(ArgAction::SetTrue)
                // `requires` on the accept flag is satisfied by the default `false`
                // of a switch, so the dependency is declared from this side: a
                // switch that was given has the value "true".
                .required_if_eq(id::ACCEPT_DATA_LOSS, "true")
                .conflicts_with_all([id::FINISH, id::RESUME]),
        )
        .arg(
            Arg::new(id::ACCEPT_DATA_LOSS)
                .long("accept-data-loss")
                .help(
                    "Only with `--give-up`: accept that the profile that was shown (its \
                     publication is stuck beyond the re-sign window, or its device was removed \
                     from the account) is removed with the data it holds. Without it the command \
                     prints what would be removed and stops with nothing signed or sent",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new(id::RESUME)
                .long("resume")
                .help(
                    "Publish the bundle and the one-time prekeys of the profile an earlier \
                     recovery left at `--profile`, once the node lists this device: the same \
                     signed bytes again when an earlier attempt had started; it signs no device \
                     list",
                )
                .action(ArgAction::SetTrue)
                .conflicts_with_all([id::FINISH, id::GIVE_UP]),
        )
        .arg(password_only().conflicts_with_all([id::FINISH, id::GIVE_UP, id::RESUME]))
}

pub(super) fn answer_change() -> Command {
    with_profile(Command::new("answer-change"))
        .about("Answer one own-device change that the profile reported: `mine` or `not-mine`")
        .long_about(
            "Answer one own-device change that the profile reported: `mine` (\"I did this on \
             another of my devices\") or `not-mine`.\n\n\
             The answer is local: nothing is signed, revoked or sent, and the account does not \
             change. It is the only way to end a notice; there is no dismiss. Opens the profile \
             with the password alone, like `send`: the password is the first line of standard \
             input, or the first line of `--password-file`.",
        )
        .arg(
            Arg::new(id::CHANGE)
                .long("change")
                .value_name("CHANGE")
                .help("The change id the notice printed: `own-device notice (change N)`")
                .required(true)
                .value_parser(value_parser!(u64)),
        )
        .arg(
            Arg::new(id::ANSWER)
                .long("answer")
                .value_name("ANSWER")
                .help(
                    "`mine` if you made the change on another of your devices, `not-mine` if \
                     you did not (someone else then holds the recovery seed)",
                )
                .required(true)
                .value_parser([ANSWER_MINE, ANSWER_NOT_MINE]),
        )
}
