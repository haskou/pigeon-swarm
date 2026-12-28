// SPDX-License-Identifier: AGPL-3.0-only
//! The command line as `clap` builder values: every command, argument,
//! default and value parser is built here and in the modules below, with no
//! derive (see [`super::builder`] for why).
//!
//! The help text is the text the derive made from the doc comments of
//! [`super::Config`]; `tests/integration/node_surface.rs` pins it byte for byte,
//! with the rest of the definition (groups, actions, delimiters, hints).

mod policy;
mod serving;

use clap::{Arg, ArgGroup, Command as ClapCommand, value_parser};

use super::{
    admission_token_command, builder::option, data_plane::DataPlaneArgs, dial_policy::DialArgs,
    directory_budgets::DirectoryBudgetArgs, handle_limits::HandleArgs, id,
    identity_admission::IdentityAdmissionArgs, intro::IntroArgs, invitation_command,
    invitation_source, mailbox_admission::MailboxAdmissionArgs, mailbox_budgets::MailboxBudgetArgs,
    mailbox_jobs::MailboxJobArgs, member_forwarding::MemberForwardingArgs, network_member_command,
    node_proof::NodeProofArgs, notify_limits::NotifyArgs, object_command,
    peer_cache::PeerCacheArgs, port_range::PortRangeArgs, private_networks::PrivateNetworkArgs,
    relay::RelayArgs, verification_limits::VerificationArgs, write::WriteArgs,
};

/// The whole program: `pigeon-node` and its `health`, `admission-token`, `network-member`,
/// `object`, `invitation create` and `operator-key create` commands.
pub(super) fn command() -> ClapCommand {
    ClapCommand::new("pigeon-node")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Pigeon Swarm node")
        .group(ArgGroup::new("Config").multiple(true))
        .group(
            ArgGroup::new("IdentityAdmissionArgs")
                .multiple(true)
                .args([id::ALLOW_NEW_IDENTITIES, id::MAX_IDENTITIES]),
        )
        .group(ArgGroup::new("IntroArgs").multiple(true))
        .group(
            ArgGroup::new("LinkingArgs")
                .multiple(true)
                .args([id::LINKING_PUBLISH_PER_HOUR, id::LINKING_PUBLISH_BURST]),
        )
        .group(
            ArgGroup::new("WriteArgs")
                .multiple(true)
                .args([id::PUT_REPLAY_WINDOW_SECS]),
        )
        .group(ArgGroup::new("VerificationArgs").multiple(true).args([
            id::MAX_CONCURRENT_RECORD_VERIFICATIONS,
            id::MAX_QUEUED_RECORD_VERIFICATIONS,
            id::MAX_DIRECTORY_JOBS,
            id::MAX_CONCURRENT_PUBLISHES_PER_PREFIX,
        ]))
        .group(ArgGroup::new("HandleArgs").multiple(true).args([
            id::MAX_CLOCK_SKEW_SECS,
            id::MAX_HANDLE_ACCOUNTS_PER_FULL_HANDLE_KEY,
            id::MAX_HANDLE_ACCOUNTS_PER_NAME_KEY,
            id::MAX_HANDLE_RECORDS_PER_ACCOUNT,
            id::MAX_HANDLE_SHARE_PERCENT,
            id::RESERVED_HANDLE_NAMES,
        ]))
        .group(ArgGroup::new("MailboxJobArgs").multiple(true).args([
            id::MAX_MAILBOX_REGISTER_JOBS,
            id::MAX_MAILBOX_WRITE_JOBS,
            id::MAX_MAILBOX_READ_JOBS,
            id::REGISTER_BURST_PER_PREFIX,
            id::REGISTERS_PER_HOUR_PER_PREFIX,
        ]))
        .group(
            ArgGroup::new("MailboxBudgetArgs")
                .multiple(true)
                .args([id::MAILBOX_READ_BUDGET_MIB, id::MAILBOX_RESPONSE_BUDGET_MIB]),
        )
        .group(ArgGroup::new("DirectoryBudgetArgs").multiple(true).args([
            id::DIRECTORY_READ_BUDGET_MIB,
            id::DIRECTORY_RESPONSE_BUDGET_MIB,
        ]))
        .group(
            ArgGroup::new("PortRangeArgs")
                .multiple(true)
                .args([id::PORT_RANGE_START, id::PORT_RANGE_END]),
        )
        .group(PrivateNetworkArgs::group())
        .group(
            ArgGroup::new("NotifyArgs")
                .multiple(true)
                .args([id::MAX_NOTIFY_STREAMS]),
        )
        .group(
            ArgGroup::new("NodeProofArgs")
                .multiple(true)
                .args([id::ACCEPTED_POW_DIFFICULTY, id::PROOF_DEADLINE_SECS]),
        )
        .group(
            ArgGroup::new("PeerCacheArgs")
                .multiple(true)
                .args([id::PEER_CACHE_ENTRIES]),
        )
        .group(
            ArgGroup::new("DialArgs")
                .multiple(true)
                .args([id::ALLOW_INTERNAL_ADDRESSES]),
        )
        .groups(carried_data_groups())
        .args(serving::arguments())
        .args(MailboxAdmissionArgs::arguments())
        .args(IdentityAdmissionArgs::arguments())
        .args(policy::prekey_arguments())
        .args(IntroArgs::arguments())
        .args(WriteArgs::arguments())
        .args(VerificationArgs::arguments())
        .args(HandleArgs::arguments())
        .args(MailboxJobArgs::arguments())
        .args(MailboxBudgetArgs::arguments())
        .args(DirectoryBudgetArgs::arguments())
        .args(PortRangeArgs::arguments())
        .args(PrivateNetworkArgs::arguments())
        .args(NotifyArgs::arguments())
        .args(NodeProofArgs::arguments())
        .args(PeerCacheArgs::arguments())
        .args(DialArgs::arguments())
        .args(RelayArgs::arguments())
        .args(DataPlaneArgs::arguments())
        .args(MemberForwardingArgs::arguments())
        .args(status_arguments())
        .arg(invitation_source::argument())
        .subcommands(subcommands())
}

/// The groups of what the node carries or stores for others.
fn carried_data_groups() -> [ArgGroup; 3] {
    [
        RelayArgs::group(),
        DataPlaneArgs::group(),
        MemberForwardingArgs::group(),
    ]
}

/// The commands beside running the node.
fn subcommands() -> [ClapCommand; 6] {
    [
        health(),
        admission_token_command::definition(),
        network_member_command::definition(),
        object_command::definition(),
        invitation_command::definition(),
        operator_key(),
    ]
}

/// `pigeon-node health`: it takes no argument of its own, only the global flags.
fn health() -> ClapCommand {
    ClapCommand::new("health").about(
        "Exit 0 only when the node on `--data-dir` is listening and its store is writable; otherwise print why on stderr and exit 1. Meant for container healthchecks (the image has no shell): see `crate::health`",
    )
}

/// `pigeon-node operator-key create`: the host command of the operator key file
/// (ADR 0031 section 5.1 rule 3). It takes only the global flags.
fn operator_key() -> ClapCommand {
    ClapCommand::new("operator-key")
        .about("Commands on the operator key file (`--operator-key-file`)")
        .subcommand_required(true)
        .subcommand(ClapCommand::new("create").about(
            "Make the operator key file at `--operator-key-file`: 32 random bytes, mode 0600, \
             outside the data directory; an existing file is never replaced. Run it on the host, \
             never inside the serving node; it takes no lock of the data directory",
        ))
}

/// How often the status is refreshed and when `health` calls it stale; both
/// are global, so `health` reads them too.
fn status_arguments() -> [Arg; 2] {
    [
        option(
            id::STATUS_INTERVAL_SECS,
            "status-interval-secs",
            "STATUS_INTERVAL_SECS",
            "PIGEON_STATUS_INTERVAL_SECS",
            "Seconds between refreshes of the health status the node publishes",
        )
        .value_parser(value_parser!(u64))
        .global(true)
        .default_value("5"),
        option(
            id::STATUS_MAX_AGE_SECS,
            "status-max-age-secs",
            "STATUS_MAX_AGE_SECS",
            "PIGEON_STATUS_MAX_AGE_SECS",
            "Seconds after which `health` treats an unrefreshed status as stale; it must \
             exceed `--status-interval-secs`, or a healthy node would flap",
        )
        .value_parser(value_parser!(u64))
        .global(true)
        .default_value("15"),
    ]
}
