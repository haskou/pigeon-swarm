// SPDX-License-Identifier: AGPL-3.0-only
//! The intro limits of the node configuration (ADR 0021 section 2.7): the
//! defaults, the derived caps, the floors and the ranges.

use clap::Parser as _;

use super::{
    IntroLimits, IntroLimitsError, IntroSettings,
    limits::{MIN_BUDGET_BYTES, MIN_LINKING_RESERVE_BYTES},
};
use crate::config::Config;

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1024;

fn settings() -> IntroSettings {
    IntroSettings {
        budget_bytes: 64 * MIB,
        linking_reserve_bytes: 4 * MIB,
        max_blobs_per_queue: 10_000,
        expiry_days: 30,
        requester_per_hour: 10,
        requester_burst: 5,
        target_per_hour: 200,
        prefix_per_hour: 100,
        prefix_burst: 20,
    }
}

fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}

#[test]
fn the_default_budget_is_a_sixteenth_of_the_network_quota() {
    // 1 GiB quota: a 64 MiB budget, a 4 MiB reserve, 1 MiB caps (ADR 0021 2.7).
    let limits = parse(&[]).intro_limits().unwrap();
    assert_eq!(limits.budget_bytes(), 64 * MIB);
    assert_eq!(limits.linking_reserve_bytes(), 4 * MIB);
    assert_eq!(limits.share_cap_bytes(), MIB);
    assert_eq!(limits.stranger_slice_bytes(), 60 * MIB);
}

#[test]
fn the_default_rates_and_expiry_are_the_users_values_of_2026_10_24() {
    let limits = parse(&[]).intro_limits().unwrap();
    let rates = limits.rates();
    assert_eq!(
        (
            rates.requester_per_hour.get(),
            rates.requester_burst.get(),
            rates.target_per_hour.get(),
            rates.prefix_per_hour.get(),
            rates.prefix_burst.get()
        ),
        (10, 5, 200, 100, 20)
    );
    assert_eq!(limits.expiry().as_secs(), 30 * 86_400);
}

#[test]
fn the_cap_is_at_least_one_largest_blob() {
    let limits = IntroLimits::new(IntroSettings {
        budget_bytes: MIN_BUDGET_BYTES,
        linking_reserve_bytes: MIN_LINKING_RESERVE_BYTES,
        ..settings()
    })
    .unwrap();
    assert_eq!(limits.share_cap_bytes(), 256 * KIB);
}

#[test]
fn a_budget_below_64_largest_buckets_is_refused() {
    let refused = IntroLimits::new(IntroSettings {
        budget_bytes: MIN_BUDGET_BYTES - 1,
        ..settings()
    });
    assert_eq!(refused, Err(IntroLimitsError::BudgetBelowFloor));
}

#[test]
fn a_reserve_below_4_largest_buckets_is_refused() {
    let refused = IntroLimits::new(IntroSettings {
        linking_reserve_bytes: MIN_LINKING_RESERVE_BYTES - 1,
        ..settings()
    });
    assert_eq!(refused, Err(IntroLimitsError::ReserveBelowFloor));
}

#[test]
fn a_reserve_that_leaves_no_room_for_strangers_is_refused() {
    for reserve in [
        MIN_BUDGET_BYTES,
        MIN_BUDGET_BYTES + 1,
        MIN_BUDGET_BYTES - 255 * KIB,
    ] {
        let refused = IntroLimits::new(IntroSettings {
            budget_bytes: MIN_BUDGET_BYTES,
            linking_reserve_bytes: reserve,
            ..settings()
        });
        assert_eq!(
            refused,
            Err(IntroLimitsError::ReserveLeavesNoRoom),
            "{reserve}"
        );
    }
}

#[test]
fn a_small_network_quota_makes_the_node_refuse_to_start_until_the_budget_is_set() {
    // 100 MiB / 16 is under the 16 MiB floor.
    let small = ["--max-total-bytes", "104857600"];
    assert!(parse(&small).validate().is_err());
    let mut explicit = small.to_vec();
    explicit.extend(["--intro-budget-bytes", "16777216"]);
    parse(&explicit).validate().unwrap();
}

#[test]
fn an_explicit_reserve_below_the_floor_stops_the_node() {
    let config = parse(&["--intro-linking-reserve-bytes", "1048575"]);
    assert!(config.validate().is_err());
}

#[test]
fn the_expiry_is_between_one_and_thirty_days() {
    for days in [0, 31] {
        let refused = IntroLimits::new(IntroSettings {
            expiry_days: days,
            ..settings()
        });
        assert_eq!(refused, Err(IntroLimitsError::ExpiryOutOfRange));
    }
    for days in [1, 30] {
        IntroLimits::new(IntroSettings {
            expiry_days: days,
            ..settings()
        })
        .unwrap();
    }
}

#[test]
fn zero_rates_and_bursts_above_their_rate_are_refused() {
    let zero = IntroLimits::new(IntroSettings {
        prefix_per_hour: 0,
        ..settings()
    });
    assert!(matches!(zero, Err(IntroLimitsError::RateOutOfRange { .. })));
    let burst = IntroLimits::new(IntroSettings {
        prefix_per_hour: 10,
        prefix_burst: 11,
        ..settings()
    });
    assert_eq!(
        burst,
        Err(IntroLimitsError::BurstAboveRate {
            flag: "--intro-prefix-burst"
        })
    );
    let target = IntroLimits::new(IntroSettings {
        target_per_hour: 9,
        ..settings()
    });
    assert_eq!(target, Err(IntroLimitsError::TargetBelowRequester));
}

#[test]
fn a_queue_with_no_blobs_is_refused() {
    let refused = IntroLimits::new(IntroSettings {
        max_blobs_per_queue: 0,
        ..settings()
    });
    assert_eq!(refused, Err(IntroLimitsError::NoBlobsPerQueue));
}
