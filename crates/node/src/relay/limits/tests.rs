// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the numbers of the relay. The values are written out here: a test does not
//! take them from the code under test.

use std::time::Duration;

use super::*;

/// The defaults of the design.
const DEFAULTS: RelaySettings = RelaySettings {
    max_reservations: 32,
    max_circuits: 16,
    circuit_secs: 30,
    circuit_bytes: 64 * 1024,
    reservation_secs: 15 * 60,
    reservation_burst: 8,
    reservations_per_minute: 1,
    circuit_burst: 4,
    circuits_per_minute: 2,
};

/// A number of the settings: how to set it, and both ends of its range.
type Bounded = (fn(&mut RelaySettings, u32), u32, u32);

const BOUNDED: [Bounded; 9] = [
    (|settings, value| settings.max_reservations = value, 1, 64),
    (|settings, value| settings.max_circuits = value, 1, 64),
    (|settings, value| settings.circuit_secs = value, 15, 60),
    (
        |settings, value| settings.circuit_bytes = value,
        48 * 1024,
        128 * 1024,
    ),
    (
        |settings, value| settings.reservation_secs = value,
        5 * 60,
        60 * 60,
    ),
    (|settings, value| settings.reservation_burst = value, 4, 64),
    (
        |settings, value| settings.reservations_per_minute = value,
        1,
        60,
    ),
    (|settings, value| settings.circuit_burst = value, 1, 64),
    (
        |settings, value| settings.circuits_per_minute = value,
        1,
        60,
    ),
];

#[test]
fn the_defaults_are_those_of_the_design() {
    assert_eq!(RelaySettings::default(), DEFAULTS);
}

#[test]
fn each_number_is_taken_at_both_ends_of_its_range_and_refused_one_beyond() {
    for (row, (set, min, max)) in BOUNDED.into_iter().enumerate() {
        let validated = |value| {
            let mut settings = DEFAULTS;
            set(&mut settings, value);
            (RelayLimits::new(settings), settings)
        };
        for value in [min, max] {
            let (limits, settings) = validated(value);
            assert_eq!(limits.map(RelayLimits::settings), Ok(settings), "{row}");
        }
        for value in [0, min - 1, max + 1, u32::MAX] {
            let refusal = validated(value).0.err();
            assert!(
                matches!(
                    refusal,
                    Some(RelayLimitsError::OutOfRange { min: from, max: to, .. })
                        if (from, to) == (min, max)
                ),
                "number {row} at {value}: {refusal:?}"
            );
        }
    }
}

#[test]
fn the_reservations_take_at_most_half_of_the_connections() {
    let limits = RelayLimits::new(DEFAULTS).unwrap();

    for incoming in [64, 65, 118] {
        assert_eq!(limits.on_a_node(incoming, 4), Ok(limits), "{incoming}");
    }
    for (incoming, largest) in [(63, 31), (62, 31), (1, 0), (0, 0)] {
        assert_eq!(
            limits.on_a_node(incoming, 4),
            Err(RelayLimitsError::TooManyReservations { largest }),
            "{incoming}"
        );
    }
}

#[test]
fn a_relay_needs_three_streams_on_a_connection() {
    let limits = RelayLimits::new(DEFAULTS).unwrap();

    assert_eq!(limits.on_a_node(118, 3), Ok(limits));
    for streams in [0, 1, 2] {
        assert_eq!(
            limits.on_a_node(118, streams),
            Err(RelayLimitsError::TooFewStreams),
            "{streams}"
        );
    }
}

/// The library ends a circuit and a reservation by these three numbers, so they are the
/// node's own and none is a default of the library.
#[test]
fn a_place_costs_what_the_settings_say() {
    let other = RelaySettings {
        circuit_secs: 15,
        circuit_bytes: 48 * 1024,
        reservation_secs: 5 * 60,
        ..DEFAULTS
    };
    for (settings, circuit, bytes, reservation) in
        [(DEFAULTS, 30, 65_536, 900), (other, 15, 49_152, 300)]
    {
        let place = RelayLimits::new(settings).unwrap().of_a_place();

        assert_eq!(place.max_circuit_duration, Duration::from_secs(circuit));
        assert_eq!(place.max_circuit_bytes, bytes);
        assert_eq!(place.reservation_duration, Duration::from_secs(reservation));
    }
}
