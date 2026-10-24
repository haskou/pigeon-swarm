// SPDX-License-Identifier: AGPL-3.0-only
//! The connection-gate settings of [`Config`] (user decision 2026-10-23, spec
//! §4.5): their validation and the limits handed to the gate. Moved out of
//! `config.rs` unchanged to keep that file under the size limit (PS-371).

use super::Config;
use crate::connection_gate::{GateLimits, PrefixLengthError, PrefixLengths};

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
        self.prefix_lengths()
            .map_err(|err| format!("--ipv4-prefix-bits / --ipv6-prefix-bits: {err}"))?;
        Ok(())
    }

    fn prefix_lengths(&self) -> Result<PrefixLengths, PrefixLengthError> {
        PrefixLengths::new(self.ipv4_prefix_bits, self.ipv6_prefix_bits)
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
