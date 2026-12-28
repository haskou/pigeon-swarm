// SPDX-License-Identifier: AGPL-3.0-only
//! The numbers of the circuit relay (networks design section 4.3.5), validated as one
//! type: how many places there are, how long a circuit and a reservation live, how many
//! bytes a circuit carries and how fast one source may ask.

use std::{ops::RangeInclusive, time::Duration};

use libp2p::relay;

use crate::{
    flag_range::in_range,
    registry::rate::{RegisterRate, RegisterRateError},
};

const KIB: u32 = 1024;
const MINUTE: u32 = 60;
/// Minutes in an hour, the unit of the rates.
const MINUTES_PER_HOUR: u32 = 60;

/// The least `--max-streams-per-connection` of a relay and of its guest: below it the
/// connection between them has no room for the request of the guest and two circuits to it.
pub(crate) const MIN_STREAMS: u32 = 3;

/// The numbers as they are given; [`RelayLimits::new`] validates them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelaySettings {
    /// Reservations at once, over all sources (`--max-relay-reservations`). 1 to 64.
    pub max_reservations: u32,
    /// Circuits at once, over all sources (`--max-relay-circuits`). 1 to 64.
    pub max_circuits: u32,
    /// Seconds from the request for a circuit to its end, setup included. 15 to 60.
    pub circuit_secs: u32,
    /// Bytes of a circuit, both directions together. 48 to 128 KiB.
    pub circuit_bytes: u32,
    /// Seconds a reservation lives without a renewal. 5 to 60 minutes.
    pub reservation_secs: u32,
    /// Requests for a reservation that one source may send at once. 4 to 64.
    pub reservation_burst: u32,
    /// Requests for a reservation a minute from one source; a renewal is not counted. 1 to 60.
    pub reservations_per_minute: u32,
    /// Requests for a circuit that one source may send at once. 1 to 64.
    pub circuit_burst: u32,
    /// Requests for a circuit a minute from one source. 1 to 60.
    pub circuits_per_minute: u32,
}

impl Default for RelaySettings {
    /// The defaults of networks design section 4.3.5.
    fn default() -> Self {
        Self {
            max_reservations: 32,
            max_circuits: 16,
            circuit_secs: 30,
            circuit_bytes: 64 * KIB,
            reservation_secs: 15 * MINUTE,
            reservation_burst: 8,
            reservations_per_minute: 1,
            circuit_burst: 4,
            circuits_per_minute: 2,
        }
    }
}

impl RelaySettings {
    /// Each number with its name and its range.
    const fn bounds(&self) -> [(&'static str, u32, RangeInclusive<u32>); 9] {
        [
            ("--max-relay-reservations", self.max_reservations, 1..=64),
            ("--max-relay-circuits", self.max_circuits, 1..=64),
            ("circuit_secs", self.circuit_secs, 15..=60),
            ("circuit_bytes", self.circuit_bytes, 48 * KIB..=128 * KIB),
            (
                "reservation_secs",
                self.reservation_secs,
                5 * MINUTE..=60 * MINUTE,
            ),
            ("reservation_burst", self.reservation_burst, 4..=64),
            (
                "reservations_per_minute",
                self.reservations_per_minute,
                1..=60,
            ),
            ("circuit_burst", self.circuit_burst, 1..=64),
            ("circuits_per_minute", self.circuits_per_minute, 1..=60),
        ]
    }
}

/// Why the numbers of the relay are refused at start-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelayLimitsError {
    /// A number is outside its range.
    #[error("{setting} must be {min} to {max}")]
    OutOfRange {
        /// The option, or the field of [`RelaySettings`] that has no option.
        setting: &'static str,
        /// The least valid value.
        min: u32,
        /// The greatest valid value.
        max: u32,
    },
    /// The guests would hold more than half of the incoming connections.
    #[error(
        "--max-relay-reservations must be at most {largest}, half of the incoming connections of the public network"
    )]
    TooManyReservations {
        /// The most reservations that the connections leave room for.
        largest: u32,
    },
    /// A connection has no room for the streams of the relay.
    #[error("--relay-server needs --max-streams-per-connection of 3 or more")]
    TooFewStreams,
    /// The limiter of the requests of one source does not take a rate.
    #[error("the rate of the requests to the relay cannot be kept")]
    Rate(#[from] RegisterRateError),
}

/// The validated numbers of the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayLimits {
    settings: RelaySettings,
    reservation_rate: RegisterRate,
    circuit_rate: RegisterRate,
}

impl RelayLimits {
    /// Validates each number against its range.
    ///
    /// # Errors
    /// [`RelayLimitsError::OutOfRange`] naming the first number outside its range.
    pub fn new(settings: RelaySettings) -> Result<Self, RelayLimitsError> {
        for (setting, value, range) in settings.bounds() {
            in_range(setting, value, &range).map_err(|refused| RelayLimitsError::OutOfRange {
                setting: refused.flag,
                min: refused.min,
                max: refused.max,
            })?;
        }
        let rate = |burst, per_minute: u32| RegisterRate::new(burst, per_minute * MINUTES_PER_HOUR);
        Ok(Self {
            settings,
            reservation_rate: rate(settings.reservation_burst, settings.reservations_per_minute)?,
            circuit_rate: rate(settings.circuit_burst, settings.circuits_per_minute)?,
        })
    }

    /// These limits on a node whose public network takes `incoming` connections with
    /// `streams` request streams each.
    ///
    /// # Errors
    /// [`RelayLimitsError::TooManyReservations`] when the reservations take more than half
    /// of the connections, [`RelayLimitsError::TooFewStreams`] below 3 streams.
    pub const fn on_a_node(self, incoming: u32, streams: u32) -> Result<Self, RelayLimitsError> {
        let largest = incoming / 2;
        if self.settings.max_reservations > largest {
            return Err(RelayLimitsError::TooManyReservations { largest });
        }
        if streams < MIN_STREAMS {
            return Err(RelayLimitsError::TooFewStreams);
        }
        Ok(self)
    }

    /// The numbers.
    #[must_use]
    pub const fn settings(self) -> RelaySettings {
        self.settings
    }

    /// How often one source may ask for a reservation.
    pub(super) const fn reservation_rate(self) -> RegisterRate {
        self.reservation_rate
    }

    /// How often one source may ask for a circuit.
    pub(super) const fn circuit_rate(self) -> RegisterRate {
        self.circuit_rate
    }

    /// What one reservation and one circuit may cost, for the relay protocol.
    #[must_use]
    pub fn of_a_place(self) -> relay::Limits {
        relay::Limits {
            reservation_duration: Duration::from_secs(self.settings.reservation_secs.into()),
            max_circuit_duration: Duration::from_secs(self.settings.circuit_secs.into()),
            max_circuit_bytes: self.settings.circuit_bytes.into(),
        }
    }
}

#[cfg(test)]
mod tests;
