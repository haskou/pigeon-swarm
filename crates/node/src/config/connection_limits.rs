// SPDX-License-Identifier: AGPL-3.0-only
//! The connection-limit settings of [`Config`] (ADR 0021 section 2.0): their validation
//! and the limits handed to the connection gate, the request limiter and the
//! stream cap of the request-response behaviour.

use std::{ops::RangeInclusive, time::Duration};

use super::{Config, private_networks::PrivateNetwork};
use crate::{
    connection_gate::{
        GateConfig, GateLimits, HANDSHAKE_SLOTS_PER_LISTED_ADDRESS, ListedSources,
        PrefixLengthError, PrefixLengths,
    },
    flag_range::in_range,
    request_limiter::ParkingLimits,
};

/// Valid `--handshake-timeout-secs`. The ceiling, 10 s, is the hold of a TCP
/// handshake slot before the setting existed: no value may widen it. The floor,
/// 2 s, is the listener side of a handshake (multistream-select, TLS 1.3 and the
/// `yamux` select, about three round trips) over a satellite link of about
/// 0.5 s per round trip (ADR 0021 section 2.0).
pub const HANDSHAKE_TIMEOUT_SECS_RANGE: RangeInclusive<u32> = 2..=10;

/// The least number of source prefixes that must be needed to fill the handshake
/// slots of a transport: 8, the same as the 8 prefixes that hold the established slots
/// at the defaults. `--max-pending-per-prefix` and `--max-pending-per-ipv6-48` times this
/// must stay below `--max-pending-incoming` and `--max-pending-quic-incoming` (ADR 0021
/// section 2.0).
pub const MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL: u32 = 8;

/// Largest `--max-pending-quic-incoming` and `--max-waiting-quic-incoming`: 4096, the
/// largest value considered. A larger one saves nothing from a flood and holds more memory
/// (ADR 0021 section 2.0, "QUIC handshakes").
pub const MAX_QUIC_ATTEMPTS_CAP: u32 = 4_096;

/// Largest `--max-parked-request-buckets`: 262144, the ceiling of the read
/// challenges (`--max-challenges`), so one bound limits the memory both
/// stores can hold (ADR 0021 section 2.0).
pub const MAX_PARKED_REQUEST_BUCKETS_CAP: u32 = 262_144;

/// Largest `--max-streams-per-connection`: 99, one below the default of 100 of
/// `libp2p-request-response`, so no value of the flag restores the library
/// default (ADR 0021 section 2.0, "Streams per connection").
pub const MAX_STREAMS_PER_CONNECTION: u32 = 99;

impl Config {
    /// Rejects connection limits that cannot work: a zero count, a share that
    /// exceeds the total it is part of, or a prefix length out of range.
    pub(super) fn validate_connection_limits(&self) -> Result<(), String> {
        let counts = [
            ("--max-incoming-connections", self.max_incoming_connections),
            ("--max-pending-incoming", self.max_pending_incoming),
            ("--max-connections-per-peer", self.max_connections_per_peer),
            ("--max-incoming-per-prefix", self.max_incoming_per_prefix),
            ("--max-pending-per-ipv6-48", self.max_pending_per_ipv6_48),
            ("--max-incoming-per-ipv6-48", self.max_incoming_per_ipv6_48),
            ("--max-pending-per-ipv6-32", self.max_pending_per_ipv6_32),
            ("--max-incoming-per-ipv6-32", self.max_incoming_per_ipv6_32),
        ];
        for (flag, value) in counts {
            if value == 0 {
                return Err(format!("{flag} must be greater than zero"));
            }
        }
        if self.max_connections_per_peer > self.max_incoming_connections {
            return Err(
                "--max-connections-per-peer must not exceed --max-incoming-connections".to_owned(),
            );
        }
        if self.max_incoming_per_prefix > self.max_incoming_connections {
            return Err(
                "--max-incoming-per-prefix must not exceed --max-incoming-connections".to_owned(),
            );
        }
        self.validate_handshake_limits()?;
        self.validate_ipv6_limits()?;
        self.validate_quic_limits()?;
        self.validate_parked_request_buckets()?;
        self.validate_streams_per_connection()?;
        self.prefix_lengths()
            .map_err(|err| format!("--ipv4-prefix-bits / --ipv6-prefix-bits: {err}"))?;
        // The notify caps are derived from the limits above (ADR 0036 rule 5).
        self.notify_limits().map_err(|error| error.to_string())?;
        Ok(())
    }

    /// The handshake timeout is in its range, the pending share of a prefix is 1
    /// to [`Config::largest_pending_per_prefix`], and the reserve is below the
    /// share of a prefix, so that the strangers still need 8 prefixes to hold
    /// their slots.
    fn validate_handshake_limits(&self) -> Result<(), String> {
        in_bounds(
            "--handshake-timeout-secs",
            self.handshake_timeout_secs,
            &HANDSHAKE_TIMEOUT_SECS_RANGE,
        )?;
        let largest = self.largest_pending_per_prefix();
        if !(1..=largest).contains(&self.max_pending_per_prefix) {
            return Err(if largest == 0 {
                format!(
                    "--max-pending-incoming must be above {MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL}, so that \
                     {MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL} times --max-pending-per-prefix can stay below it"
                )
            } else {
                format!(
                    "--max-pending-per-prefix must be 1 to {largest}: at most \
                     --max-incoming-per-prefix, and \
                     {MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL} times it below --max-pending-incoming"
                )
            });
        }
        let largest_reserve = self.max_incoming_per_prefix.saturating_sub(1);
        if self.peer_reserved_slots > largest_reserve {
            return Err(format!(
                "--peer-reserved-slots must be 0 to {largest_reserve}: below \
                 --max-incoming-per-prefix"
            ));
        }
        Ok(())
    }

    /// The caps of the IPv6 `/48` and `/32` levels, combined stage first so that each
    /// handshake range below is not empty: in each stage a wider prefix holds the
    /// narrower ones (`--max-incoming-per-prefix` <= `/48` <= `/32` <= the total; the
    /// same for the handshake caps, and each handshake cap is at most its combined
    /// cap; and 8 times the `/48` handshake cap below `--max-pending-incoming`).
    fn validate_ipv6_limits(&self) -> Result<(), String> {
        let allocation_combined = self.max_incoming_per_ipv6_32;
        let site_combined = self.max_incoming_per_ipv6_48;
        let allocation_pending = self.max_pending_per_ipv6_32;
        let site_pending = self.max_pending_per_ipv6_48;
        in_share(
            "--max-incoming-per-ipv6-32",
            allocation_combined,
            self.max_incoming_per_prefix..=self.max_incoming_connections,
            "at least --max-incoming-per-prefix, at most --max-incoming-connections",
        )?;
        in_share(
            "--max-incoming-per-ipv6-48",
            site_combined,
            self.max_incoming_per_prefix..=allocation_combined,
            "at least --max-incoming-per-prefix, at most --max-incoming-per-ipv6-32",
        )?;
        in_share(
            "--max-pending-per-ipv6-32",
            allocation_pending,
            self.max_pending_per_prefix..=self.max_pending_incoming.min(allocation_combined),
            "at least --max-pending-per-prefix, at most --max-pending-incoming and \
             --max-incoming-per-ipv6-32",
        )?;
        let largest = self
            .largest_pending_share(site_combined)
            .min(allocation_pending);
        in_share(
            "--max-pending-per-ipv6-48",
            site_pending,
            self.max_pending_per_prefix..=largest,
            &format!(
                "at least --max-pending-per-prefix, at most --max-pending-per-ipv6-32 and \
                 --max-incoming-per-ipv6-48, and {MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL} \
                 times it below --max-pending-incoming"
            ),
        )
    }

    /// The QUIC handshake slots are above [`MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL`] times
    /// the share of an IPv6 `/48`, hold the share of a `/32`, and both QUIC counts are at most
    /// [`MAX_QUIC_ATTEMPTS_CAP`]. Checked with no QUIC address too. Call after the IPv6 caps:
    /// their order puts the share of a prefix at or below that of a `/48`.
    fn validate_quic_limits(&self) -> Result<(), String> {
        in_bounds(
            "--max-waiting-quic-incoming",
            self.max_waiting_quic_incoming,
            &(1..=MAX_QUIC_ATTEMPTS_CAP),
        )?;
        let slots = self.max_pending_quic_incoming;
        let share = self.max_pending_per_ipv6_48;
        if slots > MAX_QUIC_ATTEMPTS_CAP {
            return Err(format!(
                "--max-pending-quic-incoming must not exceed {MAX_QUIC_ATTEMPTS_CAP}"
            ));
        }
        if share > largest_share_of_slots(slots) {
            return Err(format!(
                "--max-pending-quic-incoming must be above {}: \
                 {MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL} times --max-pending-per-ipv6-48, \
                 which is never below --max-pending-per-prefix",
                share.saturating_mul(MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL)
            ));
        }
        if slots < self.max_pending_per_ipv6_32 {
            return Err(
                "--max-pending-quic-incoming must not be below --max-pending-per-ipv6-32"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// The handshake slots that each of `networks` leaves open to strangers are above
    /// [`MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL`] times the share of an IPv6 `/48`, which
    /// is never below that of a prefix. Call after [`Self::validate_connection_limits`].
    pub(super) fn validate_listed_sources(
        &self,
        networks: &[PrivateNetwork],
    ) -> Result<(), String> {
        let reserves = networks.iter().map(|one| one.listed_sources().reserve());
        let reserve = reserves.max().unwrap_or(0);
        let share = self.max_pending_per_ipv6_48;
        if share <= largest_share_of_slots(self.max_pending_incoming.saturating_sub(reserve)) {
            return Ok(());
        }
        let filled = share
            .saturating_mul(MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL)
            .saturating_add(reserve);
        Err(format!(
            "--max-pending-incoming must be above {filled}: \
             {MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL} times --max-pending-per-ipv6-48, and \
             {HANDSHAKE_SLOTS_PER_LISTED_ADDRESS} more for each address in the --private-peer \
             list of one network"
        ))
    }

    /// The largest valid `--max-pending-per-prefix` of this configuration: the
    /// largest value that is at most `--max-incoming-per-prefix` and has
    /// [`MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL`] times it below
    /// `--max-pending-incoming`. 0 when no value is valid.
    fn largest_pending_per_prefix(&self) -> u32 {
        self.largest_pending_share(self.max_incoming_per_prefix)
    }

    /// The largest handshake share of a level whose combined share is
    /// `combined_share`: at most that share, and
    /// [`MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL`] times it below
    /// `--max-pending-incoming`.
    fn largest_pending_share(&self, combined_share: u32) -> u32 {
        largest_share_of_slots(self.max_pending_incoming).min(combined_share)
    }

    /// The parked-bucket total must hold at least one bucket for every
    /// incoming connection (the floor) and stay under the ceiling.
    fn validate_parked_request_buckets(&self) -> Result<(), String> {
        if self.max_parked_request_buckets > MAX_PARKED_REQUEST_BUCKETS_CAP {
            return Err(format!(
                "--max-parked-request-buckets must not exceed {MAX_PARKED_REQUEST_BUCKETS_CAP}"
            ));
        }
        if self.max_parked_request_buckets < self.max_incoming_connections {
            return Err(
                "--max-parked-request-buckets must not be below --max-incoming-connections"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// The stream cap is at least one and below the library default.
    fn validate_streams_per_connection(&self) -> Result<(), String> {
        if (1..=MAX_STREAMS_PER_CONNECTION).contains(&self.max_streams_per_connection) {
            return Ok(());
        }
        Err(format!(
            "--max-streams-per-connection must be 1 to {MAX_STREAMS_PER_CONNECTION}"
        ))
    }

    /// The request streams one connection may hold, for each protocol, as the
    /// library takes it. Call after [`Config::validate`].
    #[must_use]
    pub fn streams_per_connection_cap(&self) -> usize {
        count_as_usize(self.max_streams_per_connection)
    }

    /// The QUIC connection attempts that may wait, as the transport takes the count.
    pub(super) fn waiting_quic_cap(&self) -> usize {
        count_as_usize(self.max_waiting_quic_incoming)
    }

    pub(super) fn prefix_lengths(&self) -> Result<PrefixLengths, PrefixLengthError> {
        PrefixLengths::new(self.ipv4_prefix_bits, self.ipv6_prefix_bits)
    }

    /// How many buckets of closed connections the request limiter keeps: the
    /// per-prefix share of the connection gate and the total of
    /// `--max-parked-request-buckets` (not `--max-incoming-connections`).
    #[must_use]
    pub fn parking_limits(&self) -> ParkingLimits {
        ParkingLimits {
            per_prefix: count_as_usize(self.max_incoming_per_prefix),
            total: count_as_usize(self.max_parked_request_buckets),
        }
    }

    /// The limits of the connection gate of the public instance: the limits of
    /// the node within what the private networks leave of the total.
    ///
    /// # Errors
    /// [`PrefixLengthError`] when a prefix length is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn gate_limits(&self) -> Result<GateLimits, PrefixLengthError> {
        Ok(self
            .node_gate_limits()?
            .within(self.public_incoming_connections()))
    }

    /// The limits as the flags give them, for the whole node.
    pub(super) fn node_gate_limits(&self) -> Result<GateLimits, PrefixLengthError> {
        Ok(GateLimits {
            max_pending_incoming: self.max_pending_incoming,
            max_pending_quic: self.max_pending_quic_incoming,
            max_established_incoming: self.max_incoming_connections,
            max_established_per_peer: self.max_connections_per_peer,
            max_incoming_per_prefix: self.max_incoming_per_prefix,
            max_pending_per_prefix: self.max_pending_per_prefix,
            max_pending_per_ipv6_48: self.max_pending_per_ipv6_48,
            max_incoming_per_ipv6_48: self.max_incoming_per_ipv6_48,
            max_pending_per_ipv6_32: self.max_pending_per_ipv6_32,
            max_incoming_per_ipv6_32: self.max_incoming_per_ipv6_32,
            peer_reserved_slots: self.peer_reserved_slots,
            handshake_timeout: Duration::from_secs(u64::from(self.handshake_timeout_secs)),
            prefixes: self.prefix_lengths()?,
        })
    }

    /// The limits of the connection gate with the peer ids of the `--peer` list,
    /// which hold the reserve of established slots.
    ///
    /// # Errors
    /// [`PrefixLengthError`] when a prefix length is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn gate_config(&self) -> Result<GateConfig, PrefixLengthError> {
        Ok(GateConfig {
            limits: self.gate_limits()?,
            configured_peers: self.peers.iter().map(|peer| peer.peer_id).collect(),
            listed_sources: ListedSources::default(),
            max_waiting_quic: self.waiting_quic_cap(),
        })
    }
}

/// The largest handshake share of a source that leaves
/// [`MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL`] times it below `slots`, the handshake slots
/// of one transport.
fn largest_share_of_slots(slots: u32) -> u32 {
    slots.saturating_sub(1) / MIN_PREFIXES_TO_FILL_THE_HANDSHAKE_POOL
}

/// `value` of `flag` is inside `range`; a refusal names the flag and both ends.
fn in_bounds(flag: &'static str, value: u32, range: &RangeInclusive<u32>) -> Result<(), String> {
    in_range(flag, value, range).map(drop).map_err(|refused| {
        format!(
            "{} must be {} to {}",
            refused.flag, refused.min, refused.max
        )
    })
}

/// `value` of `flag` is inside `range`; a refusal names the flag, both ends and `rule`.
fn in_share(
    flag: &'static str,
    value: u32,
    range: RangeInclusive<u32>,
    rule: &str,
) -> Result<(), String> {
    in_range(flag, value, &range).map(drop).map_err(|refused| {
        format!(
            "{} must be {} to {}: {rule}",
            refused.flag, refused.min, refused.max
        )
    })
}

/// A configured count as a `usize`. A count that does not fit saturates, which
/// only widens a bound to its maximum.
fn count_as_usize(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}
