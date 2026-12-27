// SPDX-License-Identifier: AGPL-3.0-only
//! The default limits of a node and each bound at its edge.

use std::time::Duration;

use super::{
    super::{BulkLimits, BulkLimitsError},
    MILLISECOND, SECOND, STALL, just_before,
};

fn values(limits: BulkLimits) -> (usize, usize, Duration) {
    (
        limits.per_connection(),
        limits.in_all(),
        limits.stall_timeout(),
    )
}

#[test]
fn the_defaults_are_four_places_512_in_all_and_30_seconds() {
    // 118 incoming connections and 10 that the node dials, 4 streams each.
    let default = BulkLimits::for_node(118, 4).unwrap();
    assert_eq!(values(default), (4, 512, 30 * SECOND));
    // More request streams give no more bulk streams.
    let many_requests = BulkLimits::for_node(118, 99).unwrap();
    assert_eq!(values(many_requests), (4, 512, 30 * SECOND));
    // Fewer request streams give as many bulk streams, and a lower total.
    let few_requests = BulkLimits::for_node(118, 2).unwrap();
    assert_eq!(values(few_requests), (2, 256, 30 * SECOND));
}

#[test]
fn places_of_zero_or_above_the_request_stream_cap_are_refused() {
    let new = |places, cap| {
        BulkLimits::new(places, 65_536, STALL, cap).map(|limits| limits.per_connection())
    };
    for cap in [1, 4, 99] {
        assert_eq!(
            new(0, cap),
            Err(BulkLimitsError::PerConnection),
            "cap {cap}"
        );
        assert_eq!(new(1, cap), Ok(1), "cap {cap}");
        assert_eq!(new(cap, cap), Ok(cap), "cap {cap}");
        assert_eq!(
            new(cap + 1, cap),
            Err(BulkLimitsError::PerConnection),
            "cap {cap}"
        );
    }
    // 99 is the most, also under a cap that no node accepts.
    assert_eq!(new(99, 200), Ok(99));
    assert_eq!(new(100, 200), Err(BulkLimitsError::PerConnection));
}

#[test]
fn a_total_below_one_connection_or_above_65536_is_refused() {
    let new = |in_all| BulkLimits::new(4, in_all, STALL, 4).map(|limits| limits.in_all());
    assert_eq!(new(3), Err(BulkLimitsError::InAll));
    assert_eq!(new(4), Ok(4));
    assert_eq!(new(65_536), Ok(65_536));
    assert_eq!(new(65_537), Err(BulkLimitsError::InAll));
    // The derived total of a node has the same bound: 4 x (16 374 + 10).
    let node = |incoming| BulkLimits::for_node(incoming, 4).map(|limits| limits.in_all());
    assert_eq!(node(16_374), Ok(65_536));
    assert_eq!(node(16_375), Err(BulkLimitsError::InAll));
    assert_eq!(node(usize::MAX), Err(BulkLimitsError::InAll));
}

#[test]
fn a_stall_timeout_outside_10_to_120_seconds_is_refused() {
    let new = |timeout| BulkLimits::new(4, 512, timeout, 4).map(|limits| limits.stall_timeout());
    let (least, most) = (10 * SECOND, 120 * SECOND);
    assert_eq!(new(just_before(least)), Err(BulkLimitsError::StallTimeout));
    assert_eq!(new(least), Ok(least));
    assert_eq!(new(most), Ok(most));
    assert_eq!(new(most + MILLISECOND), Err(BulkLimitsError::StallTimeout));
}
