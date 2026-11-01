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
        prefix_queue_divisor: 4,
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
    assert_eq!(limits.queue_cap_bytes(), MIB);
    assert_eq!(limits.prefix_share_cap_bytes(), MIB);
    assert_eq!(limits.stranger_slice_bytes(), 60 * MIB);
    // A prefix holds 1/4 of a queue: 256 KiB and 2500 of the 10000 blobs.
    assert_eq!(limits.prefix_queue_cap_bytes(), 256 * KIB);
    assert_eq!(limits.prefix_queue_max_blobs(), 2_500);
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
fn the_queue_cap_floor_is_four_largest_blobs_and_the_prefix_share_floor_is_one() {
    let limits = IntroLimits::new(IntroSettings {
        budget_bytes: MIN_BUDGET_BYTES,
        linking_reserve_bytes: MIN_LINKING_RESERVE_BYTES,
        ..settings()
    })
    .unwrap();
    // At the 16 MiB budget floor `budget / 64` is 256 KiB: the queue cap rises
    // to 1 MiB so that the sub-cap of 1/4 still admits one largest blob.
    assert_eq!(limits.queue_cap_bytes(), MIB);
    assert_eq!(limits.prefix_share_cap_bytes(), 256 * KIB);
    assert_eq!(limits.prefix_queue_cap_bytes(), 256 * KIB);
}

#[test]
fn above_the_floor_the_caps_are_a_sixty_fourth_of_the_budget() {
    let limits = IntroLimits::new(IntroSettings {
        budget_bytes: 256 * MIB,
        linking_reserve_bytes: 16 * MIB,
        ..settings()
    })
    .unwrap();
    assert_eq!(limits.queue_cap_bytes(), 4 * MIB);
    assert_eq!(limits.prefix_share_cap_bytes(), 4 * MIB);
    assert_eq!(limits.prefix_queue_cap_bytes(), MIB);
}

#[test]
fn a_divisor_below_two_is_refused() {
    for divisor in [0, 1] {
        let refused = IntroLimits::new(IntroSettings {
            prefix_queue_divisor: divisor,
            ..settings()
        });
        assert_eq!(
            refused,
            Err(IntroLimitsError::PrefixQueueDivisorTooSmall),
            "{divisor}"
        );
    }
    IntroLimits::new(IntroSettings {
        prefix_queue_divisor: 2,
        ..settings()
    })
    .unwrap();
}

#[test]
fn a_divisor_that_leaves_a_prefix_less_than_one_largest_blob_in_a_queue_is_refused() {
    // The default 1 MiB queue cap: 4 is the most.
    let at_the_limit = IntroLimits::new(IntroSettings {
        prefix_queue_divisor: 4,
        ..settings()
    })
    .unwrap();
    assert_eq!(at_the_limit.prefix_queue_cap_bytes(), 256 * KIB);
    let refused = IntroLimits::new(IntroSettings {
        prefix_queue_divisor: 5,
        ..settings()
    });
    assert_eq!(
        refused,
        Err(IntroLimitsError::PrefixQueueCapBelowLargestBlob)
    );
    // A bigger budget raises the most: a 4 MiB queue cap allows 16.
    let big = IntroSettings {
        budget_bytes: 256 * MIB,
        linking_reserve_bytes: 16 * MIB,
        prefix_queue_divisor: 16,
        ..settings()
    };
    IntroLimits::new(big).unwrap();
    assert_eq!(
        IntroLimits::new(IntroSettings {
            prefix_queue_divisor: 17,
            ..big
        }),
        Err(IntroLimitsError::PrefixQueueCapBelowLargestBlob)
    );
}

#[test]
fn a_queue_with_fewer_blobs_than_the_divisor_is_refused() {
    let refused = IntroLimits::new(IntroSettings {
        max_blobs_per_queue: 3,
        prefix_queue_divisor: 4,
        ..settings()
    });
    assert_eq!(
        refused,
        Err(IntroLimitsError::TooFewBlobsForPrefixQueueDivisor)
    );
    let exact = IntroLimits::new(IntroSettings {
        max_blobs_per_queue: 4,
        prefix_queue_divisor: 4,
        ..settings()
    })
    .unwrap();
    assert_eq!(exact.prefix_queue_max_blobs(), 1);
}

#[test]
fn the_blob_sub_cap_rounds_down() {
    let limits = IntroLimits::new(IntroSettings {
        max_blobs_per_queue: 11,
        prefix_queue_divisor: 4,
        ..settings()
    })
    .unwrap();
    assert_eq!(limits.prefix_queue_max_blobs(), 2);
}

#[test]
fn the_divisor_flag_defaults_to_four_and_a_refused_value_stops_the_node() {
    assert_eq!(parse(&[]).intro.intro_prefix_queue_divisor, 4);
    for divisor in ["0", "1", "5"] {
        let config = parse(&["--intro-prefix-queue-divisor", divisor]);
        assert!(config.validate().is_err(), "{divisor}");
    }
    parse(&["--intro-prefix-queue-divisor", "2"])
        .validate()
        .unwrap();
}

#[test]
fn a_divisor_above_the_blob_cap_of_the_node_stops_the_node() {
    let config = parse(&["--max-blobs-per-mailbox", "3"]);
    assert!(config.validate().is_err());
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
