// SPDX-License-Identifier: AGPL-3.0-only
//! The defaults, one test per bound of every value and one per broken relation.

use super::*;

fn settings(change: impl FnOnce(&mut OutboxValues)) -> Result<OutboxSettings, OutboxSettingsError> {
    let mut values = OutboxValues::default();
    change(&mut values);
    OutboxSettings::new(values)
}

fn out_of_range(which: OutboxValue) -> Result<OutboxSettings, OutboxSettingsError> {
    Err(OutboxSettingsError::OutOfRange(which))
}

#[test]
fn the_defaults_are_the_values_of_the_design_and_pass_the_checks() {
    let defaults = OutboxSettings::default();
    assert_eq!(OutboxSettings::new(OutboxValues::default()), Ok(defaults));
    assert_eq!(defaults.first_delay(), Duration::from_secs(30));
    assert_eq!(defaults.factor(), 2);
    assert_eq!(defaults.max_delay(), Duration::from_mins(16));
    assert_eq!(defaults.jitter_percent(), 50);
    assert_eq!(defaults.per_device(), 256);
    assert_eq!(defaults.per_account(), 512);
    assert_eq!(defaults.total(), 4096);
    assert_eq!(defaults.bytes(), 32 * 1024 * 1024);
    assert_eq!(defaults.terminal_total(), 4096);
    assert_eq!(defaults.terminal_retention(), Duration::from_hours(7 * 24));
    assert_eq!(defaults.max_age(), Duration::from_hours(7 * 24));
    assert_eq!(defaults.awaiting_per_account(), 4096);
    assert_eq!(defaults.awaiting_total(), 16_384);
    assert_eq!(defaults.acknowledgement_share(), 2048);
    assert_eq!(defaults.reseal_wait(), Duration::from_hours(72));
    assert_eq!(defaults.list_hold(), Duration::from_mins(10));
}

#[test]
fn the_list_hold_is_at_least_2_minutes() {
    let shortest = Duration::from_mins(2);
    let taken = settings(|v| v.list_hold = shortest).unwrap();
    assert_eq!(taken.list_hold(), shortest);
    assert_eq!(
        settings(|v| v.list_hold = Duration::from_millis(119_999)),
        out_of_range(OutboxValue::ListHold)
    );
}

#[test]
fn the_list_hold_is_at_most_30_minutes() {
    let longest = Duration::from_mins(30);
    let taken = settings(|v| v.list_hold = longest).unwrap();
    assert_eq!(taken.list_hold(), longest);
    assert_eq!(
        settings(|v| v.list_hold = Duration::from_millis(1_800_001)),
        out_of_range(OutboxValue::ListHold)
    );
}

#[test]
fn the_acknowledgement_share_is_half_the_total_cap_rounded_down() {
    let odd = settings(|values| values.total = 4097).unwrap();
    assert_eq!(odd.acknowledgement_share(), 2048);
}

#[test]
fn unsent_texts_take_half_of_each_cap_they_count_in_rounded_down() {
    let defaults = OutboxSettings::default();
    assert_eq!(defaults.unsent_per_account(), 256);
    assert_eq!(defaults.unsent_total(), 2048);
    assert_eq!(defaults.unsent_bytes(), 16 * 1024 * 1024);

    let odd = settings(|values| {
        values.per_account = 513;
        values.total = 4097;
        values.bytes = 32 * 1024 * 1024 - 1;
    })
    .unwrap();
    assert_eq!(odd.unsent_per_account(), 256);
    assert_eq!(odd.unsent_total(), 2048);
    assert_eq!(odd.unsent_bytes(), 16 * 1024 * 1024 - 1);
}

#[test]
fn the_first_delay_is_between_5_seconds_and_10_minutes() {
    assert!(settings(|v| v.first_delay = Duration::from_secs(5)).is_ok());
    assert!(settings(|v| v.first_delay = Duration::from_mins(10)).is_ok());
    assert_eq!(
        settings(|v| v.first_delay = Duration::from_millis(4999)),
        out_of_range(OutboxValue::FirstDelay)
    );
    assert_eq!(
        settings(|v| v.first_delay = Duration::from_secs(601)),
        out_of_range(OutboxValue::FirstDelay)
    );
}

#[test]
fn the_factor_is_an_integer_from_2_to_4() {
    assert!(settings(|v| v.factor = 2).is_ok());
    assert!(settings(|v| v.factor = 4).is_ok());
    assert_eq!(
        settings(|v| v.factor = 1),
        out_of_range(OutboxValue::Factor)
    );
    assert_eq!(
        settings(|v| v.factor = 5),
        out_of_range(OutboxValue::Factor)
    );
}

#[test]
fn the_longest_delay_is_between_the_floor_and_1_hour() {
    assert!(settings(|v| v.max_delay = Duration::from_hours(1)).is_ok());
    assert!(
        settings(|v| {
            v.first_delay = MIN_ATTEMPT_DELAY;
            v.max_delay = MIN_ATTEMPT_DELAY;
        })
        .is_ok()
    );
    assert_eq!(
        settings(|v| v.max_delay = Duration::from_millis(4999)),
        out_of_range(OutboxValue::MaxDelay)
    );
    assert_eq!(
        settings(|v| v.max_delay = Duration::from_secs(3601)),
        out_of_range(OutboxValue::MaxDelay)
    );
}

#[test]
fn the_jitter_is_between_10_and_50_percent() {
    assert!(settings(|v| v.jitter_percent = 10).is_ok());
    assert!(settings(|v| v.jitter_percent = 50).is_ok());
    assert_eq!(
        settings(|v| v.jitter_percent = 9),
        out_of_range(OutboxValue::JitterPercent)
    );
    assert_eq!(
        settings(|v| v.jitter_percent = 51),
        out_of_range(OutboxValue::JitterPercent)
    );
}

#[test]
fn the_per_device_cap_is_between_16_and_1024() {
    assert!(settings(|v| v.per_device = 16).is_ok());
    assert!(
        settings(|v| {
            v.per_device = 1024;
            v.per_account = 1024;
        })
        .is_ok()
    );
    assert_eq!(
        settings(|v| v.per_device = 15),
        out_of_range(OutboxValue::PerDevice)
    );
    assert_eq!(
        settings(|v| v.per_device = 1025),
        out_of_range(OutboxValue::PerDevice)
    );
}

#[test]
fn the_per_account_cap_runs_from_the_per_device_cap_to_half_the_total() {
    assert!(settings(|v| v.per_account = v.per_device).is_ok());
    assert!(settings(|v| v.per_account = v.total / 2).is_ok());
    assert!(
        settings(|v| {
            v.per_account = 4096;
            v.total = 8192;
        })
        .is_ok()
    );
    assert_eq!(
        settings(|v| v.per_account = 15),
        out_of_range(OutboxValue::PerAccount)
    );
    assert_eq!(
        settings(|v| v.per_account = 4097),
        out_of_range(OutboxValue::PerAccount)
    );
}

#[test]
fn the_total_runs_from_twice_the_per_account_cap_to_8192() {
    assert!(settings(|v| v.total = 2 * v.per_account).is_ok());
    assert!(settings(|v| v.total = 8192).is_ok());
    assert_eq!(
        settings(|v| v.total = 8193),
        out_of_range(OutboxValue::Total)
    );
    assert_eq!(settings(|v| v.total = 31), out_of_range(OutboxValue::Total));
}

/// The floor is sixteen of the largest stored copies, written as a number.
#[test]
fn the_byte_cap_is_between_sixteen_largest_copies_and_32_mib() {
    assert!(settings(|v| v.bytes = 4_203_776).is_ok());
    assert_eq!(
        settings(|v| v.bytes = 4_203_775),
        out_of_range(OutboxValue::Bytes)
    );
    assert!(settings(|v| v.bytes = 32 * 1024 * 1024).is_ok());
    assert_eq!(
        settings(|v| v.bytes = 32 * 1024 * 1024 + 1),
        out_of_range(OutboxValue::Bytes)
    );
}

#[test]
fn the_terminal_total_is_between_256_and_4096() {
    assert!(settings(|v| v.terminal_total = 256).is_ok());
    assert!(settings(|v| v.terminal_total = 4096).is_ok());
    assert_eq!(
        settings(|v| v.terminal_total = 255),
        out_of_range(OutboxValue::TerminalTotal)
    );
    assert_eq!(
        settings(|v| v.terminal_total = 4097),
        out_of_range(OutboxValue::TerminalTotal)
    );
}

#[test]
fn the_terminal_retention_is_between_1_hour_and_30_days() {
    assert!(settings(|v| v.terminal_retention = Duration::from_hours(1)).is_ok());
    assert!(settings(|v| v.terminal_retention = Duration::from_hours(30 * 24)).is_ok());
    assert_eq!(
        settings(|v| v.terminal_retention = Duration::from_secs(3599)),
        out_of_range(OutboxValue::TerminalRetention)
    );
    assert_eq!(
        settings(|v| v.terminal_retention = Duration::from_secs(30 * 86_400 + 1)),
        out_of_range(OutboxValue::TerminalRetention)
    );
}

#[test]
fn the_maximum_age_is_between_1_hour_and_30_days() {
    assert!(settings(|v| v.max_age = Duration::from_hours(1)).is_ok());
    assert!(settings(|v| v.max_age = Duration::from_hours(30 * 24)).is_ok());
    assert_eq!(
        settings(|v| v.max_age = Duration::from_secs(3599)),
        out_of_range(OutboxValue::MaxAge)
    );
    assert_eq!(
        settings(|v| v.max_age = Duration::from_secs(30 * 86_400 + 1)),
        out_of_range(OutboxValue::MaxAge)
    );
}

#[test]
fn a_per_device_cap_above_the_per_account_cap_is_refused() {
    assert_eq!(
        settings(|v| {
            v.per_device = 300;
            v.per_account = 299;
        }),
        Err(OutboxSettingsError::Relation(
            OutboxRelation::PerDeviceAbovePerAccount
        ))
    );
}

#[test]
fn a_per_account_cap_above_half_the_total_is_refused() {
    assert_eq!(
        settings(|v| {
            v.per_account = 2049;
            v.total = 4096;
        }),
        Err(OutboxSettingsError::Relation(
            OutboxRelation::PerAccountAboveHalfTotal
        ))
    );
}

#[test]
fn a_first_delay_above_the_longest_delay_is_refused() {
    assert_eq!(
        settings(|v| {
            v.first_delay = Duration::from_secs(61);
            v.max_delay = Duration::from_secs(60);
        }),
        Err(OutboxSettingsError::Relation(
            OutboxRelation::FirstDelayAboveMaxDelay
        ))
    );
}

#[test]
fn the_awaiting_per_account_cap_runs_from_the_queued_per_account_cap_to_half_the_awaiting_total() {
    assert!(settings(|v| v.awaiting_per_account = v.per_account).is_ok());
    assert!(settings(|v| v.awaiting_per_account = v.awaiting_total / 2).is_ok());
    assert_eq!(
        settings(|v| v.awaiting_per_account = v.per_account - 1),
        Err(OutboxSettingsError::Relation(
            OutboxRelation::AwaitingPerAccountBelowPerAccount
        ))
    );
    assert_eq!(
        settings(|v| {
            v.awaiting_total = 8000;
            v.awaiting_per_account = v.awaiting_total / 2 + 1;
        }),
        Err(OutboxSettingsError::Relation(
            OutboxRelation::AwaitingPerAccountAboveHalfTotal
        ))
    );
    assert_eq!(
        settings(|v| v.awaiting_per_account = 15),
        out_of_range(OutboxValue::AwaitingPerAccount)
    );
    assert_eq!(
        settings(|v| {
            v.awaiting_per_account = 8193;
            v.awaiting_total = 16_384;
        }),
        out_of_range(OutboxValue::AwaitingPerAccount)
    );
    assert!(
        settings(|v| {
            v.awaiting_per_account = 8192;
            v.awaiting_total = 16_384;
        })
        .is_ok()
    );
}

#[test]
fn the_awaiting_total_runs_from_twice_the_awaiting_per_account_cap_to_16384() {
    assert!(settings(|v| v.awaiting_total = 2 * v.awaiting_per_account).is_ok());
    assert!(settings(|v| v.awaiting_total = 16_384).is_ok());
    assert_eq!(
        settings(|v| v.awaiting_total = 16_385),
        out_of_range(OutboxValue::AwaitingTotal)
    );
    assert_eq!(
        settings(|v| v.awaiting_total = 31),
        out_of_range(OutboxValue::AwaitingTotal)
    );
    assert_eq!(
        settings(|v| v.awaiting_total = 2 * v.awaiting_per_account - 1),
        Err(OutboxSettingsError::Relation(
            OutboxRelation::AwaitingPerAccountAboveHalfTotal
        ))
    );
}

#[test]
fn the_reseal_wait_is_between_1_hour_and_7_days() {
    assert!(settings(|v| v.reseal_wait = Duration::from_hours(1)).is_ok());
    assert!(settings(|v| v.reseal_wait = Duration::from_hours(7 * 24)).is_ok());
    assert_eq!(
        settings(|v| v.reseal_wait = Duration::from_secs(3599)),
        out_of_range(OutboxValue::ResealWait)
    );
    assert_eq!(
        settings(|v| v.reseal_wait = Duration::from_secs(7 * 24 * 3600 + 1)),
        out_of_range(OutboxValue::ResealWait)
    );
    assert_eq!(
        settings(|v| v.reseal_wait = Duration::ZERO),
        out_of_range(OutboxValue::ResealWait)
    );
}

#[test]
fn the_reseal_wait_has_no_relation_to_another_value() {
    let widest_other = settings(|v| {
        v.max_delay = Duration::from_hours(1);
        v.reseal_wait = Duration::from_hours(1);
        v.max_age = Duration::from_hours(1);
    });
    assert!(widest_other.is_ok());
}

#[test]
fn the_longest_age_limit_is_inside_the_grace_of_a_retired_prekey() {
    assert!(LONGEST_AGE <= RETIRED_STATIC_PREKEY_GRACE);
    assert!(settings(|v| v.max_age = LONGEST_AGE).is_ok());
    assert!(settings(|v| v.max_age = LONGEST_AGE + Duration::from_secs(1)).is_err());
}
