// SPDX-License-Identifier: AGPL-3.0-only
//! Node configuration: CLI flags with environment fallbacks.
//!
//! No address of our own is baked in: listen addresses default to "any
//! interface, a port from the configured range" (`--port-range-start`,
//! `--port-range-end`) and peers come only from the operator.

use std::{
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::PathBuf,
    time::Duration,
};

use clap::{ArgMatches, CommandFactory, FromArgMatches, Parser};
use libp2p::{Multiaddr, PeerId};
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::identity_records::NetworkId;

mod admission_token_command;
mod builder;
pub mod command_lock;
mod connection_limits;
mod data_plane;
mod definition;
mod dial_policy;
mod directory_budgets;
mod extract;
mod handle_limits;
mod id;
mod identity_admission;
mod intro;
mod invitation_command;
mod invitation_source;
mod linking;
mod mailbox_admission;
mod mailbox_budgets;
mod mailbox_jobs;
mod member_forwarding;
mod network_id;
mod network_member_command;
mod node_proof;
mod notify_limits;
mod object_command;
pub mod operator_key;
mod peer_cache;
mod port_range;
mod private_networks;
mod relay;
mod stored_shares;
mod verification_limits;
mod write;

/// The default of `--max-total-bytes`: 1 GiB. The handle share is a percent of the
/// value in force (ADR 0030 section 2.2), and the tests of the share take it of this one.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 1 << 30;

pub use connection_limits::{MAX_PARKED_REQUEST_BUCKETS_CAP, MAX_STREAMS_PER_CONNECTION};
pub use data_plane::{DataPlaneArgs, DataPlaneError, DataPlaneLimits};
pub use dial_policy::DialArgs;
pub use directory_budgets::{DirectoryBudgetArgs, DirectoryBudgets, DirectoryBudgetsError};
pub use handle_limits::HandleArgs;
pub use identity_admission::{IdentityAdmissionArgs, IdentityAdmissionError};
pub use intro::IntroArgs;
pub use invitation_source::InvitationSource;
pub use mailbox_admission::{MailboxAdmissionArgs, MailboxAdmissionError, MailboxAdmissionMode};
pub use mailbox_budgets::{MailboxBudgetArgs, MailboxBudgets, MailboxBudgetsError};
pub use mailbox_jobs::{
    MailboxJobArgs, MailboxJobLimits, MailboxJobLimitsError, READ_SLOT_BYTES, REGISTER_SLOT_BYTES,
    WRITE_SLOT_BYTES,
};
pub use member_forwarding::MemberForwardingArgs;
pub use node_proof::{NodeProofArgs, NodeProofError, NodeProofPolicy};
pub use notify_limits::{NotifyArgs, NotifyLimits, NotifyLimitsError};
pub(crate) use object_command::object_root;
pub use peer_cache::PeerCacheArgs;
pub use port_range::{
    DEFAULT_PORT_RANGE_END, DEFAULT_PORT_RANGE_START, HIGHEST_PORT, LOWEST_PORT, PortRange,
    PortRangeArgs, PortRangeError,
};
pub use private_networks::{
    MAX_PRIVATE_PEERS, PrivateNetwork, PrivateNetworkArgs, PrivateNetworksError,
};
pub use relay::{RelayArgs, RelayClient, RelayClientError};
pub use stored_shares::{SetLimits, SetLimitsError};
pub use verification_limits::VerificationArgs;
pub use write::WriteArgs;

use crate::{
    admission_cli::AdmissionCommand,
    challenge::ChallengeLimits,
    connection_gate::PrefixLengthError,
    directory::PublishShareError,
    intro::sweep::{ExpirySweepInterval, SweepIntervalError},
    invitation_cli::InvitationRequest,
    network_member_cli::MemberCommand,
    object_cli::ObjectCommand,
    peer_cache::pinned_peer,
    records::{
        prekeys::{PrekeyLimits, PrekeyLimitsError},
        verification_gate::{VerificationLimits, VerificationLimitsError},
    },
    registry::AdmissionPolicy,
    request_limiter::RequestRate,
};

/// Largest `--challenge-ttl-secs`: ADR 0021 section 10, row "Read
/// challenge limits", and section 2.0.
pub const MAX_CHALLENGE_TTL_SECS: u64 = 300;

/// Largest `--request-timeout-secs`: ADR 0021 section 2.14. The request holds and both
/// read-budget holds last as long as this timeout (threat model 2.9), so it
/// has a bound.
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 120;

/// Largest `--max-challenges`: ADR 0021 section 10, row "Read challenge
/// limits", and section 2.0.
pub const MAX_CHALLENGES_CAP: usize = 262_144;

/// The `Multiaddr` of a peer to dial, plus the `PeerId` it must authenticate as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAddr {
    /// Full address, ending in `/p2p/<peer-id>`.
    pub addr: Multiaddr,
    /// The peer id taken from that suffix.
    pub peer_id: PeerId,
}

/// Parses `/ip4/.../tcp/.../p2p/<peer-id>`. The peer id is mandatory: the
/// address carries the key, so the node authenticates whom it dials.
///
/// # Errors
/// A message when the address is malformed or has no `/p2p/` suffix.
pub fn parse_peer_addr(text: &str) -> Result<PeerAddr, String> {
    let addr: Multiaddr = text.parse().map_err(|err| format!("{err}"))?;
    pinned_peer(&addr)
        .map(|peer_id| PeerAddr { addr, peer_id })
        .ok_or_else(|| "peer address must end in /p2p/<peer-id>".to_owned())
}

/// What `pigeon-node` does besides running the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Issue, list or revoke the admission tokens of the node on `--data-dir`;
    /// see [`crate::admission_cli`].
    AdmissionToken {
        /// The private network of the tokens; none for the public one.
        network: Option<NetworkId>,
        /// What to do.
        command: AdmissionCommand,
    },
    /// Add, remove or list the accounts of a private network of the node on
    /// `--data-dir`; see [`crate::network_member_cli`].
    NetworkMember(MemberCommand),
    /// Store, list or remove the objects of a network of the node on `--data-dir`; see
    /// [`crate::object_cli`].
    Object(ObjectCommand),
    /// Make a public invitation for the node on `--data-dir`; see
    /// [`crate::invitation_cli`].
    InvitationCreate(InvitationRequest),
    /// Exit 0 only when the node on `--data-dir` is listening and its store is
    /// writable; otherwise print why on stderr and exit 1. Meant for container
    /// healthchecks (the image has no shell): see `crate::health`.
    Health,
    /// Make the operator key file named by `--operator-key-file` (ADR 0031
    /// section 5.1 rule 3). Takes no lock of the data directory and may run
    /// beside a serving node.
    OperatorKeyCreate,
}

/// `pigeon-node` command line.
#[derive(Debug, Clone)]
pub struct Config {
    /// Subcommand; without one the node runs.
    pub command: Option<Command>,

    /// Address to listen on (repeatable, or comma-separated in the env var).
    pub listen: Vec<Multiaddr>,

    /// Peer to join, as `/.../p2p/<peer-id>` (repeatable, or comma-separated).
    pub peers: Vec<PeerAddr>,

    /// Directory for the mailbox database and the status file `health` reads.
    pub data_dir: PathBuf,

    /// File of the operator key that seals the secrets of the node (ADR 0031
    /// section 5.1): a path, never the key. Required to serve and for
    /// `operator-key create`; there is no default.
    pub operator_key_file: Option<PathBuf>,

    /// Quota: most blob bytes the node stores in total.
    pub max_total_bytes: u64,

    /// Quota: most blobs in one mailbox.
    pub max_blobs_per_mailbox: u32,

    /// A public invitation to start from: a file or `-` for the standard input,
    /// read once at start. The node keeps the addresses of it and drops the
    /// rest; the file must be owner-only.
    pub invitation_file: Option<InvitationSource>,

    /// Seconds between attempts to reconnect to `--peer`s that are down.
    pub redial_secs: u64,

    /// Seconds one mailbox request (up to a 256 KiB blob) may take, 1 to
    /// [`MAX_REQUEST_TIMEOUT_SECS`].
    pub request_timeout_secs: u64,

    /// Seconds an idle connection is kept before it is closed.
    pub idle_timeout_secs: u64,

    /// Seconds a read challenge stays valid after the node issues it. At most
    /// 300 (ADR 0021 section 2.0). A value that overflows the
    /// system clock range stops the node at startup.
    pub challenge_ttl_secs: u64,

    /// Most read challenges open at once over all peers. At the limit the
    /// oldest challenge of the source prefix that holds the most is dropped
    /// (fair share), so only a flood from about this many distinct source
    /// prefixes within one time to live can make another reader ask again (see
    /// `crate::challenge`). At most 262144 (ADR 0021 section 2.0).
    pub max_challenges: usize,

    /// Most read challenges open at once for one peer; beyond it that peer's
    /// own oldest is dropped. A backstop next to the per-prefix limit. Must not
    /// exceed `--max-challenges`.
    pub max_challenges_per_peer: usize,

    /// Most read challenges open at once for one source prefix (the cut of the
    /// connection gate); beyond it the oldest challenge of that prefix is
    /// dropped, whatever the peer ids that hold them. Must not exceed
    /// `--max-challenges`.
    pub max_challenges_per_prefix: usize,

    /// Most established incoming connections of the node over all sources (ADR
    /// 0021 section 2.0): the public instance has the part that the private
    /// networks do not take. Over it a new connection is refused before any
    /// stream exists.
    pub max_incoming_connections: u32,

    /// Most request buckets of closed connections kept over all source
    /// prefixes (`crate::request_limiter`). Not below
    /// `--max-incoming-connections`, at most 262144.
    pub max_parked_request_buckets: u32,

    /// Most incoming TCP connections still in their handshake over all sources
    /// (ADR 0021 section 2.0).
    pub max_pending_incoming: u32,

    /// Most incoming QUIC connections still in their handshake over all sources
    /// (ADR 0021 section 2.0): slots of their own, beside the ones of TCP. Above
    /// 8 times `--max-pending-per-prefix` and 8 times
    /// `--max-pending-per-ipv6-48`, at least `--max-pending-per-ipv6-32`, at most
    /// 4096. Default 256.
    pub max_pending_quic_incoming: u32,

    /// Most QUIC connection attempts that wait for the node to accept them; the
    /// QUIC transport drops one beyond it with no answer, before any key exchange
    /// (ADR 0021 section 2.0). 1 to 4096. Default 256.
    pub max_waiting_quic_incoming: u32,

    /// Most established connections to one peer, in both directions (ADR 0021 section
    /// 2.0). Must not exceed `--max-incoming-connections`.
    pub max_connections_per_peer: u32,

    /// Most incoming connections from one source prefix: TCP from its first
    /// packet, QUIC once its handshake is done (ADR 0021 section 2.0). Must not exceed
    /// `--max-incoming-connections`.
    pub max_incoming_per_prefix: u32,

    /// Most incoming connections still in their handshake from one source
    /// prefix, for TCP and for QUIC each (ADR 0021 section 2.0). Not above
    /// `--max-incoming-per-prefix`, and 8 times it below `--max-pending-incoming`,
    /// so that no fewer than 8 source prefixes can hold the handshake pool.
    /// Default 8.
    pub max_pending_per_prefix: u32,

    /// Most incoming connections still in their handshake from one IPv6 `/48`,
    /// for TCP and for QUIC each (ADR 0021 section 2.0). From
    /// `--max-pending-per-prefix` up, at most `--max-incoming-per-ipv6-48` and
    /// `--max-pending-per-ipv6-32`, and 8 times it below `--max-pending-incoming`.
    /// Default 8.
    pub max_pending_per_ipv6_48: u32,

    /// Most incoming connections from one IPv6 `/48`, counted as for a source prefix
    /// (ADR 0021 section 2.0). From `--max-incoming-per-prefix` up, at most
    /// `--max-incoming-per-ipv6-32`. Default 16.
    pub max_incoming_per_ipv6_48: u32,

    /// Most incoming connections still in their handshake from one IPv6 `/32`,
    /// for TCP and for QUIC each (ADR 0021 section 2.0). From
    /// `--max-pending-per-prefix` up, at most `--max-pending-incoming` and
    /// `--max-incoming-per-ipv6-32`. Default 32.
    pub max_pending_per_ipv6_32: u32,

    /// Most incoming connections from one IPv6 `/32`, counted as for a source prefix
    /// (ADR 0021 section 2.0). From `--max-incoming-per-prefix` up, at most
    /// `--max-incoming-connections`. Default 64.
    pub max_incoming_per_ipv6_32: u32,

    /// Established incoming slots held back for the nodes of the `--peer` list
    /// (ADR 0021 section 2.0): strangers are admitted only while the connections of
    /// other peers are below `--max-incoming-connections` less the reserve, which is
    /// this value or the number of distinct peers in `--peer` when that is
    /// fewer. 0 to `--max-incoming-per-prefix` less 1. Default 15.
    pub peer_reserved_slots: u32,

    /// Seconds a connection may stay in its handshake, on every transport the
    /// node listens on, TCP and QUIC (ADR 0021 section 2.0). 2 to 10. Default
    /// 5.
    pub handshake_timeout_secs: u32,

    /// Most request streams one connection may hold open at once, for each of
    /// the two protocols separately: `/pigeon/mailbox/1` and
    /// `/pigeon/directory/0` get this many each. A stream over it is dropped
    /// before its request is read. 1 to 99, so no value restores the default
    /// of 100 of the request-response library (ADR 0021
    /// section 2.0). Default 4.
    pub max_streams_per_connection: u32,

    /// Bits of an IPv4 address that form its source prefix, 1 to 32: 32 is the
    /// exact address (ADR 0021 section 2.0).
    pub ipv4_prefix_bits: u8,

    /// Bits of an IPv6 address that form its source prefix, 1 to 128 (ADR 0021 section
    /// 2.0: 56, the size of a residential allocation).
    pub ipv6_prefix_bits: u8,

    /// Mailbox requests per second one connection may sustain (ADR 0021 section 2.0). A
    /// request over the rate is dropped unanswered.
    pub requests_per_second: NonZeroU32,

    /// Mailbox requests one connection may send at once after being idle (ADR 0021 section
    /// 2.0).
    pub request_burst: NonZeroU32,

    /// How a mailbox the node does not hold comes in (closed, token or open),
    /// its quota and the divisor of the share of one source key (ADR 0021
    /// section 2.3.1).
    pub mailbox_admission: MailboxAdmissionArgs,

    /// Who may bring a new identity in through this node.
    pub identity_admission: IdentityAdmissionArgs,

    /// One-time prekeys one requester (source prefix) may take per hour from
    /// one device (ADR 0014 section 2.7). 1 to 60.
    pub prekey_requester_per_hour: u32,

    /// One-time prekeys one requester may take from one device at once after
    /// being idle. 1 to 20, at most
    /// `--prekey-requester-per-hour`.
    pub prekey_requester_burst: u32,

    /// One-time prekeys handed out per hour for one device, over all requesters.
    /// 1 to 1000, at least
    /// `--prekey-requester-per-hour`. At a limit the bundle is served without a
    /// one-time prekey.
    pub prekey_target_per_hour: u32,

    /// Most one-time prekeys the node holds for one device (ADR 0014 section
    /// 2.7). 1 to 100, the wire maximum of one batch.
    pub max_one_time_prekeys_per_device: u32,

    /// The intro queues: budget, linking reserve, expiry and limiter.
    pub intro: IntroArgs,

    /// The write check of a `Put`: the replay window.
    pub write: WriteArgs,

    /// The limit on concurrent record signature verifications, its wait queue
    /// and the bound of directory jobs.
    pub verification: VerificationArgs,

    /// The handle store: slots per key, records per account, clock skew and
    /// reserved names (ADR 0030 section 2.2).
    pub handles: HandleArgs,

    /// The job classes of `/pigeon/mailbox/1` and the `Register` rate of one
    /// source prefix (ADR 0021 section 10).
    pub mailbox_jobs: MailboxJobArgs,

    /// The byte budgets of `/pigeon/mailbox/1`: requests and answers in flight
    /// (ADR 0021 section 10).
    pub mailbox_budgets: MailboxBudgetArgs,

    /// The byte budgets of `/pigeon/directory/0`: requests and answers in flight
    /// (ADR 0014 section 8).
    pub directory_budgets: DirectoryBudgetArgs,

    /// The range of ports that a listen address with port 0 takes its port from
    /// (networks design section 4.2.2).
    pub port_range: PortRangeArgs,

    /// The private networks of the node, their addresses and their share of the
    /// connections (ADR 0003 section 3).
    pub private: PrivateNetworkArgs,

    /// The cap of accepted new-message notice streams (ADR 0036 rule 5).
    pub notify: NotifyArgs,

    /// The difficulty the node requires of every peer and the deadline of the
    /// proof exchange (ADR 0034 sections 2.4 and 2.7).
    pub node_proof: NodeProofArgs,

    /// The size of the peer cache of outbound-proven peers (networks design
    /// section 4.3.1 item 1).
    pub peer_cache: PeerCacheArgs,

    /// Whether the dial filter admits the private ranges (ADR 0015 "What the
    /// gateway dials").
    pub dial: DialArgs,

    /// Whether this node is a circuit relay for others, and how many places it has
    /// (networks design section 4.3.5).
    pub relay: RelayArgs,

    /// The cap on the objects that the node stores, and the block size of the ones
    /// it makes (ADR 0009 section 2.10).
    pub data_plane: DataPlaneArgs,
    /// Whether this node passes data on between two others, and how much of it (ADR 0040
    /// section 3).
    pub forwarding: MemberForwardingArgs,

    /// Seconds between refreshes of the health status the node publishes.
    pub status_interval_secs: u64,

    /// Seconds after which `health` treats an unrefreshed status as stale; it
    /// must exceed `--status-interval-secs`, or a healthy node would flap.
    pub status_max_age_secs: u64,
}

impl CommandFactory for Config {
    fn command() -> clap::Command {
        definition::command()
    }

    /// The same definition: nothing here updates a parsed value in place.
    fn command_for_update() -> clap::Command {
        definition::command()
    }
}

impl FromArgMatches for Config {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        Ok(extract::config(matches)?)
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl Parser for Config {}

impl Config {
    /// Rejects values that cannot work.
    ///
    /// # Errors
    /// A message naming the offending flag.
    pub fn validate(&self) -> Result<(), String> {
        if self.listen.is_empty() {
            return Err("--listen: at least one address is required".to_owned());
        }
        if self.max_total_bytes == 0 {
            return Err("--max-total-bytes must be greater than zero".to_owned());
        }
        if self.max_blobs_per_mailbox == 0 {
            return Err("--max-blobs-per-mailbox must be greater than zero".to_owned());
        }
        if self.redial_secs == 0 {
            return Err("--redial-secs must be greater than zero".to_owned());
        }
        if self.request_timeout_secs == 0 {
            return Err("--request-timeout-secs must be greater than zero".to_owned());
        }
        if self.request_timeout_secs > MAX_REQUEST_TIMEOUT_SECS {
            return Err(format!(
                "--request-timeout-secs must not exceed {MAX_REQUEST_TIMEOUT_SECS}"
            ));
        }
        if self.idle_timeout_secs == 0 {
            return Err("--idle-timeout-secs must be greater than zero".to_owned());
        }
        if self.challenge_ttl_secs == 0 {
            return Err("--challenge-ttl-secs must be greater than zero".to_owned());
        }
        if self.max_challenges == 0 {
            return Err("--max-challenges must be greater than zero".to_owned());
        }
        if self.max_challenges_per_peer == 0 {
            return Err("--max-challenges-per-peer must be greater than zero".to_owned());
        }
        if self.challenge_ttl_secs > MAX_CHALLENGE_TTL_SECS {
            return Err(format!(
                "--challenge-ttl-secs must not exceed {MAX_CHALLENGE_TTL_SECS}"
            ));
        }
        if self.max_challenges > MAX_CHALLENGES_CAP {
            return Err(format!(
                "--max-challenges must not exceed {MAX_CHALLENGES_CAP}"
            ));
        }
        if self.max_challenges_per_peer > self.max_challenges {
            return Err("--max-challenges-per-peer must not exceed --max-challenges".to_owned());
        }
        if self.max_challenges_per_prefix == 0 {
            return Err("--max-challenges-per-prefix must be greater than zero".to_owned());
        }
        if self.max_challenges_per_prefix > self.max_challenges {
            return Err("--max-challenges-per-prefix must not exceed --max-challenges".to_owned());
        }
        // Before the connection limits, which act on what the private networks leave.
        let private_networks = self
            .private_networks()
            .map_err(|error| chain_text(&error))?;
        self.validate_connection_limits()?;
        self.validate_listed_sources(&private_networks)?;
        self.mailbox_admission
            .validate()
            .map_err(|error| error.to_string())?;
        self.identity_admission.validate()?;
        self.prekey_limits().map_err(|error| error.to_string())?;
        self.intro_limits().map_err(|error| error.to_string())?;
        self.intro_expiry_sweep_interval()
            .map_err(|error| error.to_string())?;
        self.write
            .replay_window()
            .map_err(|error| error.to_string())?;
        self.linking_publish_rate()
            .map_err(|error| error.to_string())?;
        self.verification_limits()
            .map_err(|error| error.to_string())?;
        self.publish_share().map_err(|error| chain_text(&error))?;
        self.public_limits().map_err(|error| error.to_string())?;
        for network in &private_networks {
            self.private_limits(network)
                .map_err(|error| error.to_string())?;
        }
        self.mailbox_job_limits()
            .map_err(|error| error.to_string())?;
        self.register_rate().map_err(|error| error.to_string())?;
        self.mailbox_budgets().map_err(|error| error.to_string())?;
        self.directory_budgets()
            .map_err(|error| error.to_string())?;
        self.port_range().map_err(|error| error.to_string())?;
        self.node_proof_policy()
            .map_err(|error| error.to_string())?;
        self.peer_cache_cap().map_err(|error| error.to_string())?;
        self.validate_carried_data()?;
        if self.status_interval_secs == 0 {
            return Err("--status-interval-secs must be greater than zero".to_owned());
        }
        if self.status_max_age_secs <= self.status_interval_secs {
            return Err(
                "--status-max-age-secs must be greater than --status-interval-secs".to_owned(),
            );
        }
        Ok(())
    }

    /// Refuses the options of what the node carries or stores for others: the relay, its
    /// other side, the objects and the forwarding.
    fn validate_carried_data(&self) -> Result<(), String> {
        self.relay_limits().map_err(|error| chain_text(&error))?;
        self.relay_client().map_err(|error| chain_text(&error))?;
        self.data_plane().map_err(|error| error.to_string())?;
        self.check_member_forwarding()?;
        self.serve_limits().map_err(|error| error.to_string())?;
        Ok(())
    }

    /// The limits of the one-time prekeys (ADR 0014 section 2.7), validated as
    /// a set.
    ///
    /// # Errors
    /// [`PrekeyLimitsError`] naming the flag that is out of range or the pair
    /// that is inconsistent; [`Config::validate`] refuses such a configuration
    /// before this is called.
    pub fn prekey_limits(&self) -> Result<PrekeyLimits, PrekeyLimitsError> {
        PrekeyLimits::new(
            self.prekey_requester_per_hour,
            self.prekey_requester_burst,
            self.prekey_target_per_hour,
            self.max_one_time_prekeys_per_device,
        )
    }

    /// The limit on concurrent record verifications, its queue and the bound of
    /// directory jobs (ADR 0014 section 2.5.2), validated as a set.
    ///
    /// # Errors
    /// [`VerificationLimitsError`] naming the flag that is out of range or the
    /// pair that is inconsistent; [`Config::validate`] refuses such a
    /// configuration before this is called.
    pub fn verification_limits(&self) -> Result<VerificationLimits, VerificationLimitsError> {
        self.verification.limits()
    }

    /// The share of publish requests one source prefix may have in flight:
    /// `--max-concurrent-publishes-per-prefix`, or 2 clamped to the verification
    /// limit when the flag is not given.
    ///
    /// # Errors
    /// [`PublishShareError`] when the share is zero or above the verification
    /// limit; [`Config::validate`] refuses such a configuration before this is
    /// called.
    pub fn publish_share(&self) -> Result<NonZeroUsize, PublishShareError> {
        self.verification.publish_share()
    }

    /// The time between two sweeps of expired intro blobs.
    ///
    /// # Errors
    /// [`SweepIntervalError`] when `--intro-expiry-sweep-secs` is outside 60 to
    /// 86400; [`Config::validate`] refuses such a configuration before this is
    /// called.
    pub fn intro_expiry_sweep_interval(&self) -> Result<ExpirySweepInterval, SweepIntervalError> {
        self.intro.expiry_sweep_interval()
    }

    /// The request rate of one connection.
    #[must_use]
    pub const fn request_rate(&self) -> RequestRate {
        RequestRate {
            per_second: self.requests_per_second,
            burst: self.request_burst,
        }
    }

    /// The limits of the read-challenge book, with the prefix lengths of the
    /// connection gate ([`Config::gate_limits`]).
    ///
    /// # Errors
    /// [`PrefixLengthError`] when a prefix length is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn challenge_limits(&self) -> Result<ChallengeLimits, PrefixLengthError> {
        Ok(ChallengeLimits {
            ttl: Duration::from_secs(self.challenge_ttl_secs),
            max_outstanding: self.max_challenges,
            max_per_peer: self.max_challenges_per_peer,
            max_per_prefix: self.max_challenges_per_prefix,
            prefixes: self.prefix_lengths()?,
        })
    }

    /// Who may register new mailboxes. [`AdmissionPolicy::Closed`] unless
    /// `--mailbox-admission` is `token` or `open` with a valid `--max-mailboxes`.
    #[must_use]
    pub fn admission_policy(&self) -> AdmissionPolicy {
        self.mailbox_admission.policy()
    }

    /// The most unspent admission tokens `admission-token issue` may hold: the
    /// `--max-mailboxes` of a node that admits by token, and `None` for a closed
    /// or an open node, whose registrations no token is read for.
    #[must_use]
    pub fn token_quota(&self) -> Option<NonZeroU64> {
        match self.admission_policy() {
            AdmissionPolicy::Token { max_mailboxes } => Some(max_mailboxes),
            AdmissionPolicy::Closed | AdmissionPolicy::Open { .. } => None,
        }
    }

    /// Redial period as a [`Duration`].
    #[must_use]
    pub const fn redial_interval(&self) -> Duration {
        Duration::from_secs(self.redial_secs)
    }

    /// Time limit of one mailbox request as a [`Duration`].
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    /// Period of the health status refresh as a [`Duration`].
    #[must_use]
    pub const fn status_interval(&self) -> Duration {
        Duration::from_secs(self.status_interval_secs)
    }

    /// Idle connection timeout as a [`Duration`].
    #[must_use]
    pub const fn idle_connection_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs)
    }
}

#[cfg(test)]
mod flag_tests;

#[cfg(test)]
mod handshake_limits_tests;

#[cfg(test)]
mod connection_defaults_tests;

#[cfg(test)]
mod directory_budgets_tests;

#[cfg(test)]
mod mailbox_budgets_tests;

#[cfg(test)]
mod mailbox_jobs_tests;
#[cfg(test)]
mod parked_total_tests;

#[cfg(test)]
mod node_proof_tests;

#[cfg(test)]
mod peer_cache_tests;

#[cfg(test)]
mod dial_policy_tests;

#[cfg(test)]
mod port_range_tests;

#[cfg(test)]
mod relay_tests;

#[cfg(test)]
mod verification_limits_tests;

#[cfg(test)]
mod range_tests;

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests {
    use std::{num::NonZeroU64, time::Duration};

    use super::test_support::parse;
    use super::*;
    use crate::challenge::ChallengeLimits;
    use crate::connection_gate::PrefixLengths;
    use crate::mailbox_v1::replay::ReplayWindow;
    use crate::registry::AdmissionPolicy;

    fn peer_id_text() -> String {
        PeerId::random().to_string()
    }

    #[test]
    fn peer_address_needs_a_peer_id() {
        assert!(parse_peer_addr("/ip4/127.0.0.1/tcp/4001").is_err());
        assert!(parse_peer_addr("not a multiaddr").is_err());
        let text = format!("/ip4/127.0.0.1/tcp/4001/p2p/{}", peer_id_text());
        let parsed = parse_peer_addr(&text).unwrap();
        assert_eq!(parsed.addr.to_string(), text);
        assert_eq!(parsed.peer_id.to_string(), text.rsplit('/').next().unwrap());
    }

    #[test]
    fn the_defaults_are_valid() {
        // A default that fails validation would stop a node started without flags.
        Config::try_parse_from(["pigeon-node"])
            .unwrap()
            .validate()
            .unwrap();
    }

    #[test]
    fn a_node_started_without_flags_is_closed() {
        let config = parse(&[]);
        config.validate().unwrap();
        assert_eq!(config.admission_policy(), AdmissionPolicy::Closed);
    }

    #[test]
    fn an_open_node_with_a_quota_opens_with_the_default_divisor() {
        let config = parse(&["--mailbox-admission", "open", "--max-mailboxes", "250"]);
        config.validate().unwrap();
        assert_eq!(
            config.admission_policy(),
            AdmissionPolicy::open(NonZeroU64::new(250).unwrap())
        );
    }

    #[test]
    fn only_a_token_node_has_a_token_quota() {
        for (arguments, quota) in [
            (&[][..], None),
            (
                &["--mailbox-admission", "open", "--max-mailboxes", "250"][..],
                None,
            ),
            (
                &["--mailbox-admission", "token", "--max-mailboxes", "250"][..],
                NonZeroU64::new(250),
            ),
        ] {
            assert_eq!(parse(arguments).token_quota(), quota, "{arguments:?}");
        }
    }

    #[test]
    fn a_token_node_with_a_quota_admits_by_token() {
        let config = parse(&["--mailbox-admission", "token", "--max-mailboxes", "250"]);
        config.validate().unwrap();
        assert_eq!(
            config.admission_policy(),
            AdmissionPolicy::Token {
                max_mailboxes: NonZeroU64::new(250).unwrap()
            }
        );
    }

    #[test]
    fn a_mode_that_admits_without_a_quota_is_refused() {
        for mode in ["token", "open"] {
            let err = parse(&["--mailbox-admission", mode])
                .validate()
                .unwrap_err();
            assert!(err.contains("--max-mailboxes"), "{err}");
        }
    }

    #[test]
    fn a_zero_mailbox_quota_is_refused() {
        for extra in [
            &["--mailbox-admission", "open", "--max-mailboxes", "0"][..],
            &["--mailbox-admission", "token", "--max-mailboxes", "0"][..],
            &["--max-mailboxes", "0"][..],
        ] {
            let err = parse(extra).validate().unwrap_err();
            assert!(err.contains("greater than zero"), "{err}");
        }
    }

    #[test]
    fn a_mailbox_quota_without_admission_is_refused_instead_of_ignored() {
        let err = parse(&["--max-mailboxes", "5"]).validate().unwrap_err();
        assert!(err.contains("--mailbox-admission closed"), "{err}");
    }

    #[test]
    fn an_unvalidated_config_never_opens_the_node() {
        // `validate` rejects these; the policy must fail closed even so.
        for extra in [
            &["--mailbox-admission", "open"][..],
            &["--mailbox-admission", "token"][..],
            &["--mailbox-admission", "open", "--max-mailboxes", "0"][..],
            &[
                "--mailbox-admission",
                "open",
                "--mailbox-prefix-divisor",
                "1",
                "--max-mailboxes",
                "5",
            ][..],
            &["--max-mailboxes", "5"][..],
        ] {
            assert_eq!(parse(extra).admission_policy(), AdmissionPolicy::Closed);
        }
    }

    #[test]
    fn flags_are_parsed() {
        let peer = format!("/ip4/10.0.0.1/udp/4001/quic-v1/p2p/{}", peer_id_text());
        let config = Config::try_parse_from([
            "pigeon-node",
            "--listen",
            "/ip4/127.0.0.1/tcp/9000",
            "--peer",
            &peer,
            "--data-dir",
            "/data",
            "--max-total-bytes",
            "5",
        ])
        .unwrap();
        assert_eq!(config.listen.len(), 1);
        assert_eq!(config.peers.len(), 1);
        assert_eq!(config.data_dir, PathBuf::from("/data"));
        assert_eq!(config.store_limits().max_total_bytes, 5);
    }

    #[test]
    fn peer_without_peer_id_is_a_usage_error() {
        let result = Config::try_parse_from(["pigeon-node", "--peer", "/ip4/10.0.0.1/tcp/1"]);
        assert!(result.is_err());
    }

    #[test]
    fn zero_quota_is_invalid() {
        let mut config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.max_total_bytes = 0;
        assert!(config.validate().is_err());
    }

    #[test]
    fn timeouts_have_defaults_and_can_be_set() {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        assert_eq!(config.request_timeout(), Duration::from_secs(30));
        assert_eq!(config.idle_connection_timeout(), Duration::from_secs(60));
        let config = Config::try_parse_from([
            "pigeon-node",
            "--request-timeout-secs",
            "7",
            "--idle-timeout-secs",
            "9",
        ])
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.request_timeout(), Duration::from_secs(7));
        assert_eq!(config.idle_connection_timeout(), Duration::from_secs(9));
    }

    #[test]
    fn zero_timeouts_are_invalid() {
        let mut config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.request_timeout_secs = 0;
        assert!(config.validate().unwrap_err().contains("request-timeout"));
        config.request_timeout_secs = 30;
        config.idle_timeout_secs = 0;
        assert!(config.validate().unwrap_err().contains("idle-timeout"));
    }

    #[test]
    fn challenge_limits_have_valid_defaults_and_can_be_set() {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.challenge_limits().unwrap(),
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 65536,
                max_per_peer: 16,
                max_per_prefix: 16,
                prefixes: PrefixLengths::new(32, 56).unwrap(),
            }
        );
        let config = Config::try_parse_from([
            "pigeon-node",
            "--challenge-ttl-secs",
            "5",
            "--max-challenges",
            "10",
            "--max-challenges-per-peer",
            "2",
            "--max-challenges-per-prefix",
            "3",
            "--ipv6-prefix-bits",
            "40",
        ])
        .unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.challenge_limits().unwrap().ttl,
            Duration::from_secs(5)
        );
        assert_eq!(
            config.challenge_limits().unwrap().prefixes,
            PrefixLengths::new(32, 40).unwrap()
        );
        assert_eq!(config.challenge_limits().unwrap().max_outstanding, 10);
        assert_eq!(config.challenge_limits().unwrap().max_per_peer, 2);
        assert_eq!(config.challenge_limits().unwrap().max_per_prefix, 3);
    }

    #[test]
    fn zero_challenge_limits_are_invalid() {
        let valid = Config::try_parse_from(["pigeon-node"]).unwrap();
        let mut config = valid.clone();
        config.challenge_ttl_secs = 0;
        assert!(config.validate().unwrap_err().contains("challenge-ttl"));
        let mut config = valid.clone();
        config.max_challenges = 0;
        assert!(config.validate().unwrap_err().contains("--max-challenges "));
        let mut config = valid.clone();
        config.max_challenges_per_peer = 0;
        assert!(config.validate().unwrap_err().contains("per-peer"));
        let mut config = valid;
        config.max_challenges_per_prefix = 0;
        assert!(config.validate().unwrap_err().contains("per-prefix"));
    }

    #[test]
    fn the_per_prefix_challenge_limit_is_one_to_the_total() {
        let mut config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.max_challenges = 10;
        config.max_challenges_per_peer = 10;
        for valid in [1, 10] {
            config.max_challenges_per_prefix = valid;
            config.validate().unwrap();
        }
        config.max_challenges_per_prefix = 11;
        let message = config.validate().unwrap_err();
        assert!(
            message.contains("--max-challenges-per-prefix must not exceed --max-challenges"),
            "{message}"
        );
    }

    #[test]
    fn the_per_prefix_challenge_limit_defaults_to_sixteen() {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        assert_eq!(config.max_challenges_per_prefix, 16);
        assert_eq!(config.challenge_limits().unwrap().max_per_prefix, 16);
    }

    #[test]
    fn challenge_limits_at_the_caps_are_valid_and_above_them_are_refused() {
        let mut config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.challenge_ttl_secs = MAX_CHALLENGE_TTL_SECS;
        config.max_challenges = MAX_CHALLENGES_CAP;
        config.validate().unwrap();
        config.challenge_ttl_secs = MAX_CHALLENGE_TTL_SECS + 1;
        let message = config.validate().unwrap_err();
        assert!(
            message.contains("--challenge-ttl-secs must not exceed 300"),
            "{message}"
        );
        config.challenge_ttl_secs = 30;
        config.max_challenges = MAX_CHALLENGES_CAP + 1;
        let message = config.validate().unwrap_err();
        assert!(
            message.contains("--max-challenges must not exceed 262144"),
            "{message}"
        );
    }

    #[test]
    fn a_prefix_length_out_of_range_refuses_the_challenge_limits() {
        for (ipv4, ipv6, expected) in [
            (24, 0, PrefixLengthError::Ipv6OutOfRange),
            (24, 129, PrefixLengthError::Ipv6OutOfRange),
            (0, 56, PrefixLengthError::Ipv4OutOfRange),
            (33, 56, PrefixLengthError::Ipv4OutOfRange),
        ] {
            let mut config = Config::try_parse_from(["pigeon-node"]).unwrap();
            config.ipv4_prefix_bits = ipv4;
            config.ipv6_prefix_bits = ipv6;
            assert_eq!(
                config.challenge_limits().unwrap_err(),
                expected,
                "{ipv4} {ipv6}"
            );
        }
    }

    #[test]
    fn challenge_caps_are_enforced_when_parsed_from_the_command_line() {
        for args in [
            ["--challenge-ttl-secs", "301"],
            ["--max-challenges", "262145"],
        ] {
            let config = Config::try_parse_from(["pigeon-node", args[0], args[1]]).unwrap();
            assert!(config.validate().is_err(), "{args:?}");
        }
    }

    #[test]
    fn the_per_peer_challenge_limit_must_not_exceed_the_total() {
        let mut config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.max_challenges = 10;
        config.max_challenges_per_peer = 10;
        config.max_challenges_per_prefix = 10;
        config.validate().unwrap();
        config.max_challenges_per_peer = 11;
        let message = config.validate().unwrap_err();
        assert!(
            message.contains("must not exceed --max-challenges"),
            "{message}"
        );
    }

    #[test]
    fn health_is_a_subcommand_and_the_node_runs_without_one() {
        let run = Config::try_parse_from(["pigeon-node"]).unwrap();
        assert_eq!(run.command, None);
        let health = Config::try_parse_from(["pigeon-node", "health"]).unwrap();
        assert_eq!(health.command, Some(Command::Health));
        assert!(Config::try_parse_from(["pigeon-node", "unknown"]).is_err());
    }

    #[test]
    fn health_accepts_the_shared_flags_before_and_after_it() {
        let before = Config::try_parse_from(["pigeon-node", "--data-dir", "/a", "health"]).unwrap();
        let after = Config::try_parse_from([
            "pigeon-node",
            "health",
            "--data-dir",
            "/a",
            "--status-max-age-secs",
            "9",
        ])
        .unwrap();
        assert_eq!(before.data_dir, PathBuf::from("/a"));
        assert_eq!(after.data_dir, PathBuf::from("/a"));
        assert_eq!(after.status_max_age_secs, 9);
    }

    #[test]
    fn the_default_status_timing_passes_validation() {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.validate().unwrap();
        assert_eq!(
            config.status_interval(),
            Duration::from_secs(config.status_interval_secs)
        );
        assert!(config.status_max_age_secs > config.status_interval_secs);
    }

    #[test]
    fn status_max_age_must_exceed_the_refresh_interval() {
        let mut config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.status_max_age_secs = config.status_interval_secs;
        assert!(config.validate().unwrap_err().contains("status-max-age"));
        config.status_interval_secs = 0;
        assert!(config.validate().unwrap_err().contains("status-interval"));
    }

    #[test]
    fn connection_and_request_limits_have_their_documented_defaults() {
        // The established total is 118; the pending pool is 128.
        let config = parse(&[]);
        config.validate().unwrap();
        let gate = config.gate_limits().unwrap();
        assert_eq!(gate.max_established_incoming, 118);
        assert_eq!(gate.max_pending_incoming, 128);
        assert_eq!(gate.max_established_per_peer, 4);
        assert_eq!(gate.max_incoming_per_prefix, 16);
        assert_eq!(gate.prefixes, PrefixLengths::new(32, 56).unwrap());
        let rate = config.request_rate();
        assert_eq!((rate.per_second.get(), rate.burst.get()), (10, 20));
    }

    #[test]
    fn connection_and_request_limits_are_set_by_flags() {
        let config = parse(&[
            "--max-incoming-connections",
            "100",
            "--max-pending-incoming",
            "100",
            "--max-connections-per-peer",
            "2",
            "--max-incoming-per-prefix",
            "9",
            "--peer-reserved-slots",
            "3",
            "--ipv4-prefix-bits",
            "24",
            "--ipv6-prefix-bits",
            "64",
            "--requests-per-second",
            "3",
            "--request-burst",
            "5",
        ]);
        config.validate().unwrap();
        let gate = config.gate_limits().unwrap();
        assert_eq!(
            (
                gate.max_established_incoming,
                gate.max_pending_incoming,
                gate.max_established_per_peer,
                gate.max_incoming_per_prefix
            ),
            (100, 100, 2, 9)
        );
        assert_eq!(gate.peer_reserved_slots, 3);
        assert_eq!(gate.prefixes, PrefixLengths::new(24, 64).unwrap());
        assert_eq!(config.request_rate().per_second.get(), 3);
        assert_eq!(config.request_rate().burst.get(), 5);
    }

    #[test]
    fn the_stream_cap_accepts_one_and_ninety_nine() {
        for value in ["1", "99"] {
            let config = parse(&["--max-streams-per-connection", value]);
            config.validate().unwrap();
            assert_eq!(config.streams_per_connection_cap().to_string(), value);
        }
    }

    #[test]
    fn the_stream_cap_refuses_zero_and_the_library_default_of_one_hundred() {
        // 100 is the default of `libp2p-request-response`: no value of the flag
        // may restore it.
        for value in ["0", "100", "4294967295"] {
            let err = parse(&["--max-streams-per-connection", value])
                .validate()
                .unwrap_err();
            assert!(
                err.contains("--max-streams-per-connection") && err.contains("1 to 99"),
                "{value}: {err}"
            );
        }
    }

    #[test]
    fn a_zero_connection_count_is_refused_naming_its_flag() {
        for flag in [
            "--max-incoming-connections",
            "--max-pending-incoming",
            "--max-connections-per-peer",
            "--max-incoming-per-prefix",
        ] {
            let err = parse(&[flag, "0"]).validate().unwrap_err();
            assert!(
                err.contains(flag) && err.contains("greater than zero"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_share_larger_than_the_total_it_is_part_of_is_refused() {
        let err = parse(&["--max-connections-per-peer", "119"])
            .validate()
            .unwrap_err();
        assert!(err.contains("--max-connections-per-peer"), "{err}");
        let err = parse(&["--max-incoming-per-prefix", "119"])
            .validate()
            .unwrap_err();
        assert!(err.contains("--max-incoming-per-prefix"), "{err}");
        // Equal to the total is allowed, with the IPv6 caps above it equal too.
        parse(&[
            "--max-incoming-per-prefix",
            "118",
            "--max-incoming-per-ipv6-48",
            "118",
            "--max-incoming-per-ipv6-32",
            "118",
        ])
        .validate()
        .unwrap();
    }

    #[test]
    fn a_prefix_length_out_of_range_is_refused() {
        for extra in [
            &["--ipv4-prefix-bits", "0"][..],
            &["--ipv4-prefix-bits", "33"][..],
            &["--ipv6-prefix-bits", "0"][..],
            &["--ipv6-prefix-bits", "129"][..],
        ] {
            let err = parse(extra).validate().unwrap_err();
            assert!(err.contains("prefix"), "{err}");
        }
    }

    #[test]
    fn a_zero_request_rate_or_burst_is_a_usage_error() {
        for flag in ["--requests-per-second", "--request-burst"] {
            assert!(Config::try_parse_from(["pigeon-node", flag, "0"]).is_err());
        }
    }

    #[test]
    fn the_replay_window_defaults_to_three_hundred_seconds_and_stays_within_one_to_three_hundred() {
        let config = parse(&[]);
        config.validate().unwrap();
        assert_eq!(
            config.write.replay_window().unwrap(),
            ReplayWindow::default()
        );
        for secs in ["1", "300"] {
            parse(&["--put-replay-window-secs", secs])
                .validate()
                .unwrap();
        }
        for secs in ["0", "301"] {
            let err = parse(&["--put-replay-window-secs", secs])
                .validate()
                .unwrap_err();
            assert!(err.contains("--put-replay-window-secs"), "{err}");
        }
    }

    #[test]
    fn the_node_has_no_flag_to_forward_writes_to_its_peers() {
        assert!(Config::try_parse_from(["pigeon-node", "--replicate"]).is_err());
    }
}
