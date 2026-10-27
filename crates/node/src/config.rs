// SPDX-License-Identifier: AGPL-3.0-only
//! Node configuration: CLI flags with environment fallbacks.
//!
//! No address of our own is baked in (spec §4.3.1): listen addresses default to
//! "any interface, OS-chosen port" and peers come only from the operator.
//! The default port policy belongs to spec §4.2 (configurable range) and is
//! not decided here.

use std::{
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
    time::Duration,
};

use clap::{Parser, Subcommand};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};

mod connection_limits;
mod identity_admission;
mod intro;
mod linking;
mod write;

pub use identity_admission::{IdentityAdmissionArgs, IdentityAdmissionError};
pub use intro::IntroArgs;
pub use write::WriteArgs;

use crate::{
    challenge::ChallengeLimits,
    intro::{
        IntroLimits, IntroLimitsError,
        sweep::{ExpirySweepInterval, SweepIntervalError},
    },
    records::prekeys::{PrekeyLimits, PrekeyLimitsError},
    registration::AdmissionPolicy,
    request_limiter::RequestRate,
    store::StoreLimits,
};

/// Largest `--challenge-ttl-secs`: user decision of 2026-10-22 (spec §1, §4.5).
pub const MAX_CHALLENGE_TTL_SECS: u64 = 300;

/// Largest `--max-challenges`: user decision of 2026-10-22 (spec §1, §4.5).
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
/// address carries the key, so the node authenticates whom it dials (spec §4.3).
///
/// # Errors
/// A message when the address is malformed or has no `/p2p/` suffix.
pub fn parse_peer_addr(text: &str) -> Result<PeerAddr, String> {
    let addr: Multiaddr = text.parse().map_err(|err| format!("{err}"))?;
    match addr.iter().last() {
        Some(Protocol::P2p(peer_id)) => Ok(PeerAddr { addr, peer_id }),
        _ => Err("peer address must end in /p2p/<peer-id>".to_owned()),
    }
}

/// What `pigeon-node` does besides running the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Exit 0 only when the node on `--data-dir` is listening and its store is
    /// writable; otherwise print why on stderr and exit 1. Meant for container
    /// healthchecks (the image has no shell): see `crate::health`.
    Health,
}

/// `pigeon-node` command line.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "pigeon-node",
    version,
    about = "Pigeon Swarm node (public network)"
)]
pub struct Config {
    /// Subcommand; without one the node runs.
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Address to listen on (repeatable, or comma-separated in the env var).
    #[arg(
        long = "listen",
        env = "PIGEON_LISTEN",
        value_delimiter = ',',
        default_values = ["/ip4/0.0.0.0/tcp/0", "/ip4/0.0.0.0/udp/0/quic-v1"]
    )]
    pub listen: Vec<Multiaddr>,

    /// Peer to join, as `/.../p2p/<peer-id>` (repeatable, or comma-separated).
    #[arg(
        long = "peer",
        env = "PIGEON_PEERS",
        value_delimiter = ',',
        value_parser = parse_peer_addr
    )]
    pub peers: Vec<PeerAddr>,

    /// Directory for the mailbox database and the status file `health` reads.
    #[arg(long, env = "PIGEON_DATA_DIR", default_value = "data", global = true)]
    pub data_dir: PathBuf,

    /// Quota: most blob bytes the node stores in total.
    #[arg(long, env = "PIGEON_MAX_TOTAL_BYTES", default_value_t = 1 << 30)]
    pub max_total_bytes: u64,

    /// Quota: most blobs in one mailbox.
    #[arg(long, env = "PIGEON_MAX_BLOBS_PER_MAILBOX", default_value_t = 10_000)]
    pub max_blobs_per_mailbox: u32,

    /// Seconds between attempts to reconnect to `--peer`s that are down.
    #[arg(long, env = "PIGEON_REDIAL_SECS", default_value_t = 5)]
    pub redial_secs: u64,

    /// Seconds one mailbox request (up to a 256 KiB blob) may take.
    #[arg(long, env = "PIGEON_REQUEST_TIMEOUT_SECS", default_value_t = 30)]
    pub request_timeout_secs: u64,

    /// Seconds an idle connection is kept before it is closed.
    #[arg(long, env = "PIGEON_IDLE_TIMEOUT_SECS", default_value_t = 60)]
    pub idle_timeout_secs: u64,

    /// Seconds a read challenge stays valid after the node issues it. At most
    /// 300 (user decision 2026-10-22, spec §4.5). A value that overflows the
    /// system clock range stops the node at startup.
    #[arg(long, env = "PIGEON_CHALLENGE_TTL_SECS", default_value_t = 30)]
    pub challenge_ttl_secs: u64,

    /// Most read challenges open at once over all peers. At the limit the
    /// oldest challenge of the peer that holds the most is dropped (fair
    /// share), so only a flood from about this many distinct peer ids within
    /// one time to live can make another reader ask again (see
    /// `crate::challenge`, PS-128). At most 262144 (user decision 2026-10-22,
    /// spec §4.5).
    #[arg(long, env = "PIGEON_MAX_CHALLENGES", default_value_t = 65536)]
    pub max_challenges: usize,

    /// Most read challenges open at once for one peer; beyond it that peer's
    /// own oldest is dropped. Must not exceed `--max-challenges`.
    #[arg(long, env = "PIGEON_MAX_CHALLENGES_PER_PEER", default_value_t = 16)]
    pub max_challenges_per_peer: usize,

    /// Most established incoming connections over all sources (user decision
    /// 2026-10-23, spec §4.5). Over it a new connection is refused before any
    /// stream exists.
    #[arg(long, env = "PIGEON_MAX_INCOMING_CONNECTIONS", default_value_t = 512)]
    pub max_incoming_connections: u32,

    /// Most incoming connections still in their handshake over all sources
    /// (user decision 2026-10-23, spec §4.5).
    #[arg(long, env = "PIGEON_MAX_PENDING_INCOMING", default_value_t = 128)]
    pub max_pending_incoming: u32,

    /// Most established connections to one peer, in both directions (user
    /// decision 2026-10-23, spec §4.5). Must not exceed
    /// `--max-incoming-connections`.
    #[arg(long, env = "PIGEON_MAX_CONNECTIONS_PER_PEER", default_value_t = 4)]
    pub max_connections_per_peer: u32,

    /// Most incoming connections, pending and established, from one source
    /// prefix (user decision 2026-10-23, spec §4.5). Must not exceed
    /// `--max-incoming-connections`.
    #[arg(long, env = "PIGEON_MAX_INCOMING_PER_PREFIX", default_value_t = 16)]
    pub max_incoming_per_prefix: u32,

    /// Bits of an IPv4 address that form its source prefix, 1 to 32: 32 is the
    /// exact address (user decision 2026-10-23, spec §4.5).
    #[arg(long, env = "PIGEON_IPV4_PREFIX_BITS", default_value_t = 32)]
    pub ipv4_prefix_bits: u8,

    /// Bits of an IPv6 address that form its source prefix, 1 to 128 (user
    /// decision 2026-10-23, spec §4.5: 56, the size of a residential
    /// allocation).
    #[arg(long, env = "PIGEON_IPV6_PREFIX_BITS", default_value_t = 56)]
    pub ipv6_prefix_bits: u8,

    /// Mailbox requests per second one connection may sustain (user decision
    /// 2026-10-23, spec §4.5). A request over the rate is dropped unanswered.
    #[arg(long, env = "PIGEON_REQUESTS_PER_SECOND", default_value = "10")]
    pub requests_per_second: NonZeroU32,

    /// Mailbox requests one connection may send at once after being idle (user
    /// decision 2026-10-23, spec §4.5).
    #[arg(long, env = "PIGEON_REQUEST_BURST", default_value = "20")]
    pub request_burst: NonZeroU32,

    /// Allow identities to register new mailboxes through this node (spec §4.5).
    /// Off unless set: a node whose owner did not opt in registers nobody.
    /// Needs `--max-mailboxes`.
    #[arg(long, env = "PIGEON_ALLOW_NEW_MAILBOXES")]
    pub allow_new_mailboxes: bool,

    /// Most mailboxes the node keeps. Over it a new registration gets an
    /// explicit quota error and no mailbox is removed. No default: the spec
    /// gives no number, so the owner must choose one; required with
    /// `--allow-new-mailboxes` and meaningless without it.
    #[arg(long, env = "PIGEON_MAX_MAILBOXES")]
    pub max_mailboxes: Option<u64>,

    /// Who may bring a new identity in through this node (PS-371).
    #[command(flatten)]
    pub identity_admission: IdentityAdmissionArgs,

    /// One-time prekeys one requester (source prefix) may take per hour from
    /// one device (user decision 2026-10-24, ADR 0014 section 2.7). 1 to 60.
    #[arg(long, env = "PIGEON_PREKEY_REQUESTER_PER_HOUR", default_value_t = 10)]
    pub prekey_requester_per_hour: u32,

    /// One-time prekeys one requester may take from one device at once after
    /// being idle (user decision 2026-10-24). 1 to 20, at most
    /// `--prekey-requester-per-hour`.
    #[arg(long, env = "PIGEON_PREKEY_REQUESTER_BURST", default_value_t = 5)]
    pub prekey_requester_burst: u32,

    /// One-time prekeys handed out per hour for one device, over all requesters
    /// (user decision 2026-10-24). 1 to 1000, at least
    /// `--prekey-requester-per-hour`. At a limit the bundle is served without a
    /// one-time prekey.
    #[arg(long, env = "PIGEON_PREKEY_TARGET_PER_HOUR", default_value_t = 200)]
    pub prekey_target_per_hour: u32,

    /// Most one-time prekeys the node holds for one device (ADR 0014 section
    /// 2.7). 1 to 100, the wire maximum of one batch.
    #[arg(
        long,
        env = "PIGEON_MAX_ONE_TIME_PREKEYS_PER_DEVICE",
        default_value_t = 100
    )]
    pub max_one_time_prekeys_per_device: u32,

    /// The intro queues: budget, linking reserve, expiry and limiter (PS-499).
    #[command(flatten)]
    pub intro: IntroArgs,

    /// The write check of a `Put`: the replay window (PS-497).
    #[command(flatten)]
    pub write: WriteArgs,

    /// Seconds between refreshes of the health status the node publishes.
    #[arg(
        long,
        env = "PIGEON_STATUS_INTERVAL_SECS",
        default_value_t = 5,
        global = true
    )]
    pub status_interval_secs: u64,

    /// Seconds after which `health` treats an unrefreshed status as stale; it
    /// must exceed `--status-interval-secs`, or a healthy node would flap.
    #[arg(
        long,
        env = "PIGEON_STATUS_MAX_AGE_SECS",
        default_value_t = 15,
        global = true
    )]
    pub status_max_age_secs: u64,
}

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
        self.validate_connection_limits()?;
        match (self.allow_new_mailboxes, self.max_mailboxes) {
            (_, Some(0)) => {
                return Err("--max-mailboxes must be greater than zero".to_owned());
            }
            (true, None) => {
                return Err(
                    "--allow-new-mailboxes needs --max-mailboxes (the spec sets no default)"
                        .to_owned(),
                );
            }
            (false, Some(_)) => {
                return Err(
                    "--max-mailboxes has no effect without --allow-new-mailboxes".to_owned(),
                );
            }
            _ => {}
        }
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

    /// The request rate of one connection.
    #[must_use]
    pub const fn request_rate(&self) -> RequestRate {
        RequestRate {
            per_second: self.requests_per_second,
            burst: self.request_burst,
        }
    }

    /// The quota handed to the store.
    #[must_use]
    pub const fn store_limits(&self) -> StoreLimits {
        StoreLimits {
            max_total_bytes: self.max_total_bytes,
            max_blobs_per_mailbox: self.max_blobs_per_mailbox,
        }
    }

    /// The limits of the read-challenge book.
    #[must_use]
    pub const fn challenge_limits(&self) -> ChallengeLimits {
        ChallengeLimits {
            ttl: Duration::from_secs(self.challenge_ttl_secs),
            max_outstanding: self.max_challenges,
            max_per_peer: self.max_challenges_per_peer,
        }
    }

    /// Who may register new mailboxes. [`AdmissionPolicy::Closed`] unless
    /// `--allow-new-mailboxes` and a valid `--max-mailboxes` are both given.
    #[must_use]
    pub fn admission_policy(&self) -> AdmissionPolicy {
        match self.max_mailboxes.and_then(NonZeroU64::new) {
            Some(max_mailboxes) if self.allow_new_mailboxes => {
                AdmissionPolicy::Open { max_mailboxes }
            }
            _ => AdmissionPolicy::Closed,
        }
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

    /// The limits of the intro queues (ADR 0021 section 2.7), validated as a
    /// set against the network quota and the blobs per queue.
    ///
    /// # Errors
    /// [`IntroLimitsError`] naming the value that is refused;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn intro_limits(&self) -> Result<IntroLimits, IntroLimitsError> {
        self.intro
            .limits(self.max_total_bytes, self.max_blobs_per_mailbox)
    }

    /// The time between two sweeps of expired intro blobs (PS-515).
    ///
    /// # Errors
    /// [`SweepIntervalError`] when `--intro-expiry-sweep-secs` is outside 60 to
    /// 86400; [`Config::validate`] refuses such a configuration before this is
    /// called.
    pub fn intro_expiry_sweep_interval(&self) -> Result<ExpirySweepInterval, SweepIntervalError> {
        self.intro.expiry_sweep_interval()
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
mod tests {
    use super::*;
    use crate::connection_gate::PrefixLengths;
    use crate::mailbox_v1::replay::ReplayWindow;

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
    fn defaults_are_valid_and_listen_on_any_interface() {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.validate().unwrap();
        assert_eq!(config.listen.len(), 2);
        assert_eq!(config.peers, [] as [PeerAddr; 0]);
        assert_eq!(config.admission_policy(), AdmissionPolicy::Closed);
    }

    fn parse(extra: &[&str]) -> Config {
        let mut args = vec!["pigeon-node"];
        args.extend_from_slice(extra);
        Config::try_parse_from(args).unwrap()
    }

    #[test]
    fn new_mailboxes_are_off_by_default() {
        let config = parse(&[]);
        assert!(!config.allow_new_mailboxes);
        assert_eq!(config.max_mailboxes, None);
        config.validate().unwrap();
        assert_eq!(config.admission_policy(), AdmissionPolicy::Closed);
    }

    #[test]
    fn allowing_new_mailboxes_with_a_quota_opens_the_node() {
        let config = parse(&["--allow-new-mailboxes", "--max-mailboxes", "250"]);
        config.validate().unwrap();
        assert_eq!(
            config.admission_policy(),
            AdmissionPolicy::Open {
                max_mailboxes: NonZeroU64::new(250).unwrap()
            }
        );
    }

    #[test]
    fn allowing_new_mailboxes_without_a_quota_is_refused() {
        let err = parse(&["--allow-new-mailboxes"]).validate().unwrap_err();
        assert!(err.contains("--max-mailboxes"), "{err}");
    }

    #[test]
    fn a_zero_mailbox_quota_is_refused() {
        for extra in [
            &["--allow-new-mailboxes", "--max-mailboxes", "0"][..],
            &["--max-mailboxes", "0"][..],
        ] {
            let err = parse(extra).validate().unwrap_err();
            assert!(err.contains("greater than zero"), "{err}");
        }
    }

    #[test]
    fn a_mailbox_quota_without_admission_is_refused_instead_of_ignored() {
        let err = parse(&["--max-mailboxes", "5"]).validate().unwrap_err();
        assert!(err.contains("--allow-new-mailboxes"), "{err}");
    }

    #[test]
    fn an_unvalidated_config_never_opens_the_node() {
        // `validate` rejects these; the policy must fail closed even so.
        for extra in [
            &["--allow-new-mailboxes"][..],
            &["--allow-new-mailboxes", "--max-mailboxes", "0"][..],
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
            config.challenge_limits(),
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 65536,
                max_per_peer: 16,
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
        ])
        .unwrap();
        config.validate().unwrap();
        assert_eq!(config.challenge_limits().ttl, Duration::from_secs(5));
        assert_eq!(config.challenge_limits().max_outstanding, 10);
        assert_eq!(config.challenge_limits().max_per_peer, 2);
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
        let mut config = valid;
        config.max_challenges_per_peer = 0;
        assert!(config.validate().unwrap_err().contains("per-peer"));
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
    fn status_timing_has_valid_defaults() {
        let config = Config::try_parse_from(["pigeon-node"]).unwrap();
        config.validate().unwrap();
        assert_eq!(config.status_interval(), Duration::from_secs(5));
        assert_eq!(config.status_max_age_secs, 15);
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
    fn connection_and_request_limits_default_to_the_user_decision_of_2026_10_23() {
        let config = parse(&[]);
        config.validate().unwrap();
        let gate = config.gate_limits().unwrap();
        assert_eq!(gate.max_established_incoming, 512);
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
            "7",
            "--max-connections-per-peer",
            "2",
            "--max-incoming-per-prefix",
            "9",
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
            (100, 7, 2, 9)
        );
        assert_eq!(gate.prefixes, PrefixLengths::new(24, 64).unwrap());
        assert_eq!(config.request_rate().per_second.get(), 3);
        assert_eq!(config.request_rate().burst.get(), 5);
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
        let err = parse(&["--max-connections-per-peer", "513"])
            .validate()
            .unwrap_err();
        assert!(err.contains("--max-connections-per-peer"), "{err}");
        let err = parse(&["--max-incoming-per-prefix", "513"])
            .validate()
            .unwrap_err();
        assert!(err.contains("--max-incoming-per-prefix"), "{err}");
        // Equal to the total is allowed.
        parse(&["--max-incoming-per-prefix", "512"])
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
