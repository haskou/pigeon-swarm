// SPDX-License-Identifier: AGPL-3.0-only
//! The intro limits of the node configuration (ADR 0021 section 2.7): the
//! defaults, the derived caps, the floors and the ranges.

use super::{
    IntroLimits, IntroLimitsError, IntroSettings,
    limits::{MIN_BUDGET_BYTES, MIN_LINKING_RESERVE_BYTES},
};
use crate::{
    config::test_support::parse,
    connection_gate::{Level, LevelCaps},
};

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

/// The caps at the base prefix, the `/48` and the `/32`, in that order.
fn at_each_level(caps: LevelCaps) -> [u64; 3] {
    [Level::Base, Level::Site, Level::Allocation].map(|level| caps.of(level))
}

#[test]
fn the_caps_of_a_native_source_at_the_defaults_follow_the_level_rule() {
    let limits = parse(&[]).intro_limits().unwrap();
    // Share: budget / 64 at the base prefix and the /48, budget / 16 at the /32.
    assert_eq!(
        at_each_level(limits.prefix_share_caps()),
        [MIB, MIB, 4 * MIB]
    );
    // Linking reserve: the same share, a /32 at most half of the 4 MiB reserve.
    assert_eq!(
        at_each_level(limits.linking_share_caps()),
        [MIB, MIB, 2 * MIB]
    );
    // Sub-cap: 1 / 4 of the queue at a /48, 1 / 2 at a /32; the blobs the same.
    assert_eq!(
        at_each_level(limits.prefix_queue_caps()),
        [256 * KIB, 256 * KIB, 512 * KIB]
    );
    assert_eq!(
        at_each_level(limits.prefix_queue_blob_caps()),
        [2_500, 2_500, 5_000]
    );
}

#[test]
fn the_caps_at_the_floors_of_the_settings_keep_one_largest_blob_and_the_order() {
    let limits = IntroLimits::new(IntroSettings {
        budget_bytes: MIN_BUDGET_BYTES,
        linking_reserve_bytes: MIN_LINKING_RESERVE_BYTES,
        ..settings()
    })
    .unwrap();
    assert_eq!(
        at_each_level(limits.prefix_share_caps()),
        [256 * KIB, 256 * KIB, MIB]
    );
    // The reserve is 1 MiB: half of it at a /32 is 512 KiB, two largest blobs.
    assert_eq!(
        at_each_level(limits.linking_share_caps()),
        [256 * KIB, 256 * KIB, 512 * KIB]
    );
    assert_eq!(
        at_each_level(limits.prefix_queue_caps()),
        [256 * KIB, 256 * KIB, 512 * KIB]
    );
}

#[test]
fn a_divisor_of_two_gives_a_source_half_of_a_queue_at_every_level() {
    let limits = IntroLimits::new(IntroSettings {
        prefix_queue_divisor: 2,
        max_blobs_per_queue: 100,
        ..settings()
    })
    .unwrap();
    assert_eq!(at_each_level(limits.prefix_queue_caps()), [512 * KIB; 3]);
    assert_eq!(at_each_level(limits.prefix_queue_blob_caps()), [50; 3]);
}

#[test]
fn the_caps_of_every_valid_setting_are_in_order_below_their_total_and_admit_one_largest_blob() {
    let mut valid = 0;
    for budget in [MIN_BUDGET_BYTES, 20 * MIB, 64 * MIB, 640 * MIB, 1 << 40] {
        for reserve in [MIN_LINKING_RESERVE_BYTES, 4 * MIB, budget / 16] {
            for divisor in [2, 3, 4, 16] {
                for max_blobs in [16, 100, 10_000] {
                    // A divisor that leaves a source less than one largest blob of a queue
                    // is refused, and has no caps.
                    let Ok(limits) = IntroLimits::new(IntroSettings {
                        budget_bytes: budget,
                        linking_reserve_bytes: reserve.max(MIN_LINKING_RESERVE_BYTES),
                        max_blobs_per_queue: max_blobs,
                        prefix_queue_divisor: divisor,
                        ..settings()
                    }) else {
                        continue;
                    };
                    valid += 1;
                    let totals = [
                        (limits.prefix_share_caps(), budget, 256 * KIB),
                        (
                            limits.linking_share_caps(),
                            limits.linking_reserve_bytes(),
                            256 * KIB,
                        ),
                        (
                            limits.prefix_queue_caps(),
                            limits.queue_cap_bytes(),
                            256 * KIB,
                        ),
                        (limits.prefix_queue_blob_caps(), u64::from(max_blobs), 1),
                    ];
                    for (caps, total, least) in totals {
                        let [base, site, allocation] = at_each_level(caps);
                        let label = format!("{budget} {reserve} {divisor} {max_blobs}");
                        assert!(base >= least, "{label}: {base}");
                        assert_eq!(site, base, "{label}");
                        assert!(allocation >= site, "{label}");
                        assert!(allocation <= total.max(base), "{label}: {allocation}");
                    }
                }
            }
        }
    }
    assert!(valid > 50, "the valid settings were not reached: {valid}");
}
