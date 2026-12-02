// SPDX-License-Identifier: AGPL-3.0-only
//! The delay is the lower delay: a lower value round-trips, a pair the lower rule refuses is
//! refused with the error of the same name, and the default is the lower default. The bounds
//! themselves are tested in `pigeon-core`.

use super::*;

const HOUR: u64 = 3_600;

#[test]
fn a_delay_of_the_lower_crate_comes_back_unchanged() {
    for (minimum, maximum) in [(HOUR, 2 * HOUR), (HOUR, 48 * HOUR), (10 * HOUR, 20 * HOUR)] {
        let lower = CoreRotationDelay::new(minimum, maximum).unwrap();
        let delay = RotationDelay::from_core(lower);
        assert_eq!(delay.to_core(), lower);
        assert_eq!(delay.minimum_seconds(), minimum);
        assert_eq!(delay.maximum_seconds(), maximum);
        assert_eq!(RotationDelay::new(minimum, maximum).unwrap(), delay);
    }
}

#[test]
fn a_pair_the_lower_rule_refuses_is_refused_with_the_error_of_the_same_name() {
    for (minimum, maximum) in [
        (HOUR - 1, 2 * HOUR),
        (HOUR, 48 * HOUR + 1),
        (HOUR, HOUR),
        (5 * HOUR, 5 * HOUR + HOUR - 1),
    ] {
        let lower = CoreRotationDelay::new(minimum, maximum).unwrap_err();
        let error = RotationDelay::new(minimum, maximum).unwrap_err();
        assert_eq!(format!("{error:?}"), format!("{lower:?}"));
        assert_eq!(error.to_string(), lower.to_string());
    }
}

#[test]
fn the_default_delay_is_the_lower_default() {
    assert_eq!(
        RotationDelay::default().to_core(),
        CoreRotationDelay::default()
    );
}
