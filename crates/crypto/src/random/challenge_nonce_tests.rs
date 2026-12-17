// SPDX-License-Identifier: AGPL-3.0-only
//! The node challenge nonce of ADR 0013 row 12: hedged with the node hedge key
//! over the process context, distinct under a constant `R`, and refused with a
//! typed error that carries no byte when the clock cannot give the start time.
//! Real HKDF-SHA-256 and the real generator; nothing is mocked. The known
//! answer of the derivation is in `crypto-primitives/tests/node_keys.rs`
//! (`hedge_kat.txt`, row `challenge-nonce`); these tests bind the context.

use std::time::{Duration, UNIX_EPOCH};

use super::process_context::ProcessState;
use super::tests::{node_hedge_key_of, with_planted_r};
use super::{CHALLENGE_NONCE_BYTES, CryptoError, NodeCharter, challenge_nonce_in};
use crate::clock::tests::{FixedClock, clock_at_millis};

/// The context of a value of the row: `u64` BE start time ‖ `u64` BE counter,
/// written here from the two integers, not by the code under test.
fn context(start_millis: u64, counter: u64) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&start_millis.to_be_bytes());
    bytes[8..].copy_from_slice(&counter.to_be_bytes());
    bytes
}

/// Two calls of the public function return fresh nonces (the real generator
/// gives `R`; two draws of 256 bits agree with a chance of 2^-256), neither
/// all zero nor all `0xff`.
#[test]
fn a_challenge_nonce_is_fresh_on_every_call() {
    let charter = NodeCharter::mint();
    let hedge_key = node_hedge_key_of(0x40);
    let clock = clock_at_millis(1_792_800_000_123);
    let first = super::node_challenge_nonce(&charter, &hedge_key, &clock).expect("a nonce");
    let second = super::node_challenge_nonce(&charter, &hedge_key, &clock).expect("a nonce");
    assert_ne!(first, second);
    for nonce in [first, second] {
        assert!(nonce.iter().any(|byte| *byte != 0));
        assert_ne!(nonce, [0xff_u8; CHALLENGE_NONCE_BYTES]);
    }
}

/// ADR 0013 rule 3.8.2: a constant `R` still gives four different nonces for
/// two calls in one process and two calls under two start times.
#[test]
fn a_constant_r_gives_four_different_nonces_for_two_calls_and_two_start_times() {
    let hedge_key = node_hedge_key_of(0x40);
    let (first_process, second_process) = (ProcessState::new(), ProcessState::new());
    let nonces = with_planted_r([5; 32], || {
        [
            challenge_nonce_in(&first_process, &hedge_key, &clock_at_millis(1_000)),
            challenge_nonce_in(&first_process, &hedge_key, &clock_at_millis(1_000)),
            challenge_nonce_in(&second_process, &hedge_key, &clock_at_millis(2_000)),
            challenge_nonce_in(&second_process, &hedge_key, &clock_at_millis(2_000)),
        ]
        .map(|nonce| nonce.expect("a nonce"))
    });
    for (index, nonce) in nonces.iter().enumerate() {
        for other in &nonces[index + 1..] {
            assert_ne!(nonce, other);
        }
    }
}

/// The control of the test above: under the same `R`, the same start time and
/// the same counter the same nonce comes out, so a difference there comes from
/// the context and not from a draw that escaped the planted `R`.
#[test]
fn a_constant_r_gives_one_nonce_for_one_context() {
    let hedge_key = node_hedge_key_of(0x40);
    let make = || {
        with_planted_r([5; 32], || {
            challenge_nonce_in(&ProcessState::new(), &hedge_key, &clock_at_millis(1_000))
        })
        .expect("a nonce")
    };
    assert_eq!(make(), make());
}

/// The context of a nonce is the start time of the process, read once, then a
/// counter of the row that starts at 0 and counts up (a clock that moves on
/// does not change the start time).
#[test]
fn the_context_of_a_challenge_nonce_is_the_start_time_then_the_counter() {
    let hedge_key = node_hedge_key_of(0x40);
    let state = ProcessState::new();
    let (first, second, third) = with_planted_r([5; 32], || {
        (
            challenge_nonce_in(&state, &hedge_key, &clock_at_millis(1_792_800_000_123)),
            challenge_nonce_in(&state, &hedge_key, &clock_at_millis(1_792_800_009_999)),
            challenge_nonce_in(&state, &hedge_key, &clock_at_millis(1_792_800_019_999)),
        )
    });
    let expected = |counter| {
        with_planted_r([5; 32], || {
            hedge_key.challenge_nonce(&context(1_792_800_000_123, counter))
        })
    };
    assert_eq!(first, Ok(expected(0)));
    assert_eq!(second, Ok(expected(1)));
    assert_eq!(third, Ok(expected(2)));
}

/// The nonce is bound to the node hedge key: two networks, one `R`, one
/// context, two nonces.
#[test]
fn a_constant_r_gives_other_nonces_for_another_node_hedge_key() {
    let (first_key, second_key) = (node_hedge_key_of(0x40), node_hedge_key_of(0x41));
    let nonce_under = |hedge_key| {
        with_planted_r([5; 32], || {
            challenge_nonce_in(&ProcessState::new(), hedge_key, &clock_at_millis(1_000))
        })
        .expect("a nonce")
    };
    assert_ne!(nonce_under(&first_key), nonce_under(&second_key));
}

/// ADR 0013 section 3.6 for row 12: a clock before 1970 on the first value of
/// the process gives [`CryptoError::ClockBeforeEpoch`] and no nonce, consumes no
/// counter value, and the next call with a good clock starts at counter 0.
#[test]
fn a_clock_before_the_epoch_gives_a_typed_error_and_no_nonce() {
    let hedge_key = node_hedge_key_of(0x40);
    let state = ProcessState::new();
    let before = FixedClock(UNIX_EPOCH - Duration::from_millis(1));
    let refused = challenge_nonce_in(&state, &hedge_key, &before);
    assert_eq!(refused, Err(CryptoError::ClockBeforeEpoch));
    assert_eq!(format!("{refused:?}"), "Err(ClockBeforeEpoch)");
    let nonce = with_planted_r([5; 32], || {
        challenge_nonce_in(&state, &hedge_key, &clock_at_millis(1_000))
    });
    let expected = with_planted_r([5; 32], || hedge_key.challenge_nonce(&context(1_000, 0)));
    assert_eq!(nonce, Ok(expected));
}

/// A start time that does not fit 64 bits of milliseconds gives
/// [`CryptoError::Internal`] and no nonce.
#[test]
fn a_start_time_beyond_64_bits_gives_a_typed_error_and_no_nonce() {
    let hedge_key = node_hedge_key_of(0x40);
    let far = UNIX_EPOCH
        .checked_add(Duration::from_secs(1 << 60))
        .expect("a time this system can hold");
    assert_eq!(
        challenge_nonce_in(&ProcessState::new(), &hedge_key, &FixedClock(far)),
        Err(CryptoError::Internal)
    );
}

/// A nonce that was made does not show the key, `R` or the context: the nonce
/// is neither the planted `R` nor the context padded.
#[test]
fn a_challenge_nonce_shows_neither_r_nor_the_context() {
    let hedge_key = node_hedge_key_of(0x40);
    let r = [5_u8; 32];
    let nonce = with_planted_r(r, || {
        challenge_nonce_in(&ProcessState::new(), &hedge_key, &clock_at_millis(1_000))
    })
    .expect("a nonce");
    assert_ne!(nonce, r);
    assert!(!nonce.windows(16).any(|window| window == context(1_000, 0)));
}
