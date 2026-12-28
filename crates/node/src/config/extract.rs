// SPDX-License-Identifier: AGPL-3.0-only
//! Reads [`Config`] out of the `clap` matches that [`super::definition`]
//! describes.
//!
//! A value `clap` already parsed and checked is moved out by its identifier.
//! A miss here means the definition and this reader disagree, which the parse
//! tests of [`super`] catch; it is reported as a `clap` error, never a panic.

use std::{num::NonZeroU32, path::PathBuf};

use clap::ArgMatches;
use libp2p::Multiaddr;

use super::{
    Command, Config, PeerAddr, admission_token_command,
    builder::{ExtractError, optional, repeated, required},
    data_plane::DataPlaneArgs,
    dial_policy::DialArgs,
    directory_budgets::DirectoryBudgetArgs,
    handle_limits::HandleArgs,
    id,
    identity_admission::IdentityAdmissionArgs,
    intro::IntroArgs,
    invitation_command, invitation_source,
    mailbox_admission::MailboxAdmissionArgs,
    mailbox_budgets::MailboxBudgetArgs,
    mailbox_jobs::MailboxJobArgs,
    member_forwarding::MemberForwardingArgs,
    network_member_command,
    node_proof::NodeProofArgs,
    notify_limits::NotifyArgs,
    object_command,
    peer_cache::PeerCacheArgs,
    port_range::PortRangeArgs,
    private_networks::PrivateNetworkArgs,
    relay::RelayArgs,
    verification_limits::VerificationArgs,
    write::WriteArgs,
};

/// The subcommand the user typed, if any.
fn command(matches: &mut ArgMatches) -> Result<Option<Command>, ExtractError> {
    let Some((name, mut inner)) = matches.remove_subcommand() else {
        return Ok(None);
    };
    match name.as_str() {
        "health" => Ok(Some(Command::Health)),
        "admission-token" => admission_token_command::command(inner).map(Some),
        "network-member" => Ok(Some(Command::NetworkMember(
            network_member_command::command(inner)?,
        ))),
        "object" => Ok(Some(Command::Object(object_command::command(inner)?))),
        "invitation" => Ok(Some(Command::InvitationCreate(
            invitation_command::command(inner)?,
        ))),
        "operator-key" => {
            let inner_name = inner.remove_subcommand().map(|(name, _)| name);
            match inner_name.as_deref() {
                Some("create") => Ok(Some(Command::OperatorKeyCreate)),
                _ => Err(ExtractError::UnknownCommand),
            }
        }
        _ => Err(ExtractError::UnknownCommand),
    }
}

/// The whole configuration.
pub(super) fn config(matches: &mut ArgMatches) -> Result<Config, ExtractError> {
    Ok(Config {
        command: command(matches)?,
        listen: repeated::<Multiaddr>(matches, id::LISTEN)?,
        peers: repeated::<PeerAddr>(matches, id::PEERS)?,
        data_dir: required::<PathBuf>(matches, id::DATA_DIR)?,
        operator_key_file: optional::<PathBuf>(matches, id::OPERATOR_KEY_FILE)?,
        max_total_bytes: required::<u64>(matches, id::MAX_TOTAL_BYTES)?,
        max_blobs_per_mailbox: required::<u32>(matches, id::MAX_BLOBS_PER_MAILBOX)?,
        invitation_file: invitation_source::from_matches(matches)?,
        redial_secs: required::<u64>(matches, id::REDIAL_SECS)?,
        request_timeout_secs: required::<u64>(matches, id::REQUEST_TIMEOUT_SECS)?,
        idle_timeout_secs: required::<u64>(matches, id::IDLE_TIMEOUT_SECS)?,
        challenge_ttl_secs: required::<u64>(matches, id::CHALLENGE_TTL_SECS)?,
        max_challenges: required::<usize>(matches, id::MAX_CHALLENGES)?,
        max_challenges_per_peer: required::<usize>(matches, id::MAX_CHALLENGES_PER_PEER)?,
        max_challenges_per_prefix: required::<usize>(matches, id::MAX_CHALLENGES_PER_PREFIX)?,
        max_incoming_connections: required::<u32>(matches, id::MAX_INCOMING_CONNECTIONS)?,
        max_parked_request_buckets: required::<u32>(matches, id::MAX_PARKED_REQUEST_BUCKETS)?,
        max_pending_incoming: required::<u32>(matches, id::MAX_PENDING_INCOMING)?,
        max_pending_quic_incoming: required::<u32>(matches, id::MAX_PENDING_QUIC_INCOMING)?,
        max_waiting_quic_incoming: required::<u32>(matches, id::MAX_WAITING_QUIC_INCOMING)?,
        max_connections_per_peer: required::<u32>(matches, id::MAX_CONNECTIONS_PER_PEER)?,
        max_incoming_per_prefix: required::<u32>(matches, id::MAX_INCOMING_PER_PREFIX)?,
        max_pending_per_prefix: required::<u32>(matches, id::MAX_PENDING_PER_PREFIX)?,
        max_pending_per_ipv6_48: required::<u32>(matches, id::MAX_PENDING_PER_IPV6_48)?,
        max_incoming_per_ipv6_48: required::<u32>(matches, id::MAX_INCOMING_PER_IPV6_48)?,
        max_pending_per_ipv6_32: required::<u32>(matches, id::MAX_PENDING_PER_IPV6_32)?,
        max_incoming_per_ipv6_32: required::<u32>(matches, id::MAX_INCOMING_PER_IPV6_32)?,
        peer_reserved_slots: required::<u32>(matches, id::PEER_RESERVED_SLOTS)?,
        handshake_timeout_secs: required::<u32>(matches, id::HANDSHAKE_TIMEOUT_SECS)?,
        max_streams_per_connection: required::<u32>(matches, id::MAX_STREAMS_PER_CONNECTION)?,
        ipv4_prefix_bits: required::<u8>(matches, id::IPV4_PREFIX_BITS)?,
        ipv6_prefix_bits: required::<u8>(matches, id::IPV6_PREFIX_BITS)?,
        requests_per_second: required::<NonZeroU32>(matches, id::REQUESTS_PER_SECOND)?,
        request_burst: required::<NonZeroU32>(matches, id::REQUEST_BURST)?,
        mailbox_admission: MailboxAdmissionArgs::from_matches(matches)?,
        identity_admission: IdentityAdmissionArgs::from_matches(matches)?,
        prekey_requester_per_hour: required::<u32>(matches, id::PREKEY_REQUESTER_PER_HOUR)?,
        prekey_requester_burst: required::<u32>(matches, id::PREKEY_REQUESTER_BURST)?,
        prekey_target_per_hour: required::<u32>(matches, id::PREKEY_TARGET_PER_HOUR)?,
        max_one_time_prekeys_per_device: required::<u32>(
            matches,
            id::MAX_ONE_TIME_PREKEYS_PER_DEVICE,
        )?,
        intro: IntroArgs::from_matches(matches)?,
        write: WriteArgs::from_matches(matches)?,
        verification: VerificationArgs::from_matches(matches)?,
        handles: HandleArgs::from_matches(matches)?,
        mailbox_jobs: MailboxJobArgs::from_matches(matches)?,
        mailbox_budgets: MailboxBudgetArgs::from_matches(matches)?,
        directory_budgets: DirectoryBudgetArgs::from_matches(matches)?,
        port_range: PortRangeArgs::from_matches(matches)?,
        private: PrivateNetworkArgs::from_matches(matches)?,
        notify: NotifyArgs::from_matches(matches)?,
        node_proof: NodeProofArgs::from_matches(matches)?,
        peer_cache: PeerCacheArgs::from_matches(matches)?,
        dial: DialArgs::from_matches(matches)?,
        relay: RelayArgs::from_matches(matches)?,
        data_plane: DataPlaneArgs::from_matches(matches)?,
        forwarding: MemberForwardingArgs::from_matches(matches)?,
        status_interval_secs: required::<u64>(matches, id::STATUS_INTERVAL_SECS)?,
        status_max_age_secs: required::<u64>(matches, id::STATUS_MAX_AGE_SECS)?,
    })
}
