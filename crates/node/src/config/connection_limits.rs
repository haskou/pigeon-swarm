// SPDX-License-Identifier: AGPL-3.0-only
//! The connection-limit settings of [`Config`] (ADR 0021 section 2.0): their validation
//! and the limits handed to the connection gate, the request limiter and the
//! stream cap of the request-response behaviour.

use super::Config;
use crate::{
    connection_gate::{GateLimits, PrefixLengthError, PrefixLengths},
    request_limiter::ParkingLimits,
};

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
        self.validate_parked_request_buckets()?;
        self.validate_streams_per_connection()?;
        self.prefix_lengths()
            .map_err(|err| format!("--ipv4-prefix-bits / --ipv6-prefix-bits: {err}"))?;
        Ok(())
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

    fn prefix_lengths(&self) -> Result<PrefixLengths, PrefixLengthError> {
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

    /// The limits of the connection gate.
    ///
    /// # Errors
    /// [`PrefixLengthError`] when a prefix length is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn gate_limits(&self) -> Result<GateLimits, PrefixLengthError> {
        Ok(GateLimits {
            max_pending_incoming: self.max_pending_incoming,
            max_established_incoming: self.max_incoming_connections,
            max_established_per_peer: self.max_connections_per_peer,
            max_incoming_per_prefix: self.max_incoming_per_prefix,
            prefixes: self.prefix_lengths()?,
        })
    }
}

/// A configured count as a `usize`. A count that does not fit saturates, which
/// only widens a bound to its maximum.
fn count_as_usize(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}
