// SPDX-License-Identifier: AGPL-3.0-only
//! The process context of ADR 0013 rows 3, 9, 20, 26, 27, 32 to 34 and 36: its
//! byte layout, the start time read once, one counter per domain, and the
//! failure path of the clock. Real HKDF-SHA-256; nothing is mocked.

use std::time::{Duration, UNIX_EPOCH};

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::random::HedgeDomain;
use crate::random::tests::{counting, derive_with, with_planted_r};

#[test]
fn the_context_is_the_start_time_then_the_counter_each_eight_bytes_big_endian() {
    let context = ProcessContext::from_parts(0x0102_0304_0506_0708, 0x1112_1314_1516_1718);
    assert_eq!(
        context.to_bytes(),
        [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18
        ]
    );
    assert_eq!(context.to_bytes().len(), CONTEXT_LEN);
}

#[test]
fn the_start_time_is_read_once_and_the_counter_counts_up() {
    let state = ProcessState::new();
    let first = state
        .next_context(Counted::RootKey, &clock_at_millis(1_000))
        .expect("context");
    let second = state
        .next_context(Counted::RootKey, &clock_at_millis(9_000))
        .expect("context");
    let third = state
        .next_context(Counted::RootKey, &clock_at_millis(9_500))
        .expect("context");
    assert_eq!(first.parts(), (1_000, 0));
    assert_eq!(second.parts(), (1_000, 1));
    assert_eq!(third.parts(), (1_000, 2));
}

/// The start time is the process's, not the domain's: the first domain to ask
/// reads the clock, every other domain gets the same value.
#[test]
fn every_domain_shares_the_one_start_time() {
    let state = ProcessState::new();
    let root = state
        .next_context(Counted::RootKey, &clock_at_millis(1_000))
        .expect("context");
    let device = state
        .next_context(HedgeDomain::DeviceAuthKey, &clock_at_millis(7_000))
        .expect("context");
    assert_eq!(root.parts().0, device.parts().0);
}

/// Each domain counts for itself: a root key does not consume a device-key
/// value and the other way round.
#[test]
fn every_domain_has_its_own_counter() {
    let state = ProcessState::new();
    let clock = clock_at_millis(1_000);
    let counters: Vec<u64> = [
        Counted::RootKey,
        Counted::RootKey,
        Counted::Hedged(HedgeDomain::DeviceAuthKey),
        Counted::RootKey,
        Counted::Hedged(HedgeDomain::DeviceAuthKey),
    ]
    .into_iter()
    .map(|domain| {
        state
            .next_context(domain, &clock)
            .expect("context")
            .parts()
            .1
    })
    .collect();
    assert_eq!(counters, [0, 1, 0, 2, 1]);
}

#[test]
fn a_clock_before_the_epoch_gives_no_context_and_consumes_no_counter() {
    let state = ProcessState::new();
    let before_epoch = FixedClock(UNIX_EPOCH - Duration::from_secs(1));
    assert_eq!(
        state.next_context(Counted::RootKey, &before_epoch),
        Err(CryptoError::ClockBeforeEpoch)
    );
    let context = state
        .next_context(Counted::RootKey, &clock_at_millis(5))
        .expect("context");
    assert_eq!(context.parts(), (5, 0));
}

/// The helper puts exactly the 16 context bytes into `info` after the domain
/// and the `0x00`, as rows 26 and 27 always did (byte layout and order).
#[test]
fn the_helper_derives_over_the_domain_the_secret_and_the_context_bytes() {
    let state = ProcessState::new();
    let r = counting::<32>(0xa0);
    let secret = counting::<32>(0x60);
    let clock = clock_at_millis(1_792_800_000_123);
    let mut output = [0_u8; 32];
    let hedge_key = HedgeKey::from_test_bytes(secret);
    with_planted_r(r, || {
        state
            .hedged(HedgeDomain::DeviceAuthKey, &hedge_key, &clock, &mut output)
            .expect("hedged");
    });
    let context = ProcessContext::from_parts(1_792_800_000_123, 0);
    let expected: [u8; 32] = derive_with(
        &r,
        HedgeDomain::DeviceAuthKey,
        &secret,
        &[],
        &[&context.to_bytes()],
    );
    assert_eq!(output, expected);
}

/// The same `R`, secret and domain give another value at the next counter and
/// at another start time: the point of the context.
#[test]
fn a_constant_r_gives_distinct_values_per_counter_and_per_start_time() {
    let r = counting::<32>(0xa0);
    let hedge_key = HedgeKey::from_test_bytes(counting::<32>(0x60));
    let make = |state: &ProcessState, start: u64| -> [u8; 32] {
        let mut output = [0_u8; 32];
        with_planted_r(r, || {
            state
                .hedged(
                    HedgeDomain::DeviceAuthKey,
                    &hedge_key,
                    &clock_at_millis(start),
                    &mut output,
                )
                .expect("hedged");
        });
        output
    };
    let state = ProcessState::new();
    let first = make(&state, 1_000);
    let second = make(&state, 1_000);
    let restarted = make(&ProcessState::new(), 2_000);
    assert_ne!(first, second, "next counter");
    assert_ne!(first, restarted, "another start time, same counter");
    assert_ne!(second, restarted);
}
