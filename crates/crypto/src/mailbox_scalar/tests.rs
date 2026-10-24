// SPDX-License-Identifier: AGPL-3.0-only
//! The hedged generation of ADR 0013 rows 26 and 27, with real HKDF-SHA-256 and
//! real X25519 keys. The known answers are in the frozen vector file, made by
//! `internal/adr-vectors/0021/` and checked there by an independent oracle
//! (Python `hmac`/`hashlib` HKDF and OpenSSL X25519); nothing is computed by
//! the code under test and then compared with itself.

use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;
use zeroize::ZeroizeOnDrop;

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::kdf::UnlockBudget;
use crate::local_protection::{
    MonotonicClock, PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only,
};
use crate::password::Password;
use crate::random::tests::{counting, derive_with, with_planted_r};
use pigeon_platform::memory::{MemInfo, MemoryProbe};

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0021-mailbox-registration-v1.json"
);

const MAILBOX_KEY_DOMAIN: &[u8] = b"pigeon.random.mailbox-key.v1";

fn vector_file() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).expect("the vector file is checked in");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn array<const N: usize>(entry: &Value, name: &str) -> [u8; N] {
    from_hex(entry[name].as_str().expect("hex field"))
        .try_into()
        .expect("field length")
}

fn context_of(entry: &Value) -> ProcessContext {
    ProcessContext {
        start_millis: entry["start_millis"].as_u64().expect("start"),
        counter: entry["counter"].as_u64().expect("counter"),
    }
}

#[test]
fn the_scalar_is_zeroize_on_drop_heap_storage() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(CurveScalar) -> Secret<[u8; SCALAR_LEN]> = |scalar| scalar.0;
    assert_zeroize_on_drop::<Secret<[u8; SCALAR_LEN]>>();
    assert_zeroize_on_drop::<CurveScalar>();
    assert_eq!(size_of::<CurveScalar>(), size_of::<usize>());
}

#[test]
fn the_context_is_the_start_time_then_the_counter_each_eight_bytes_big_endian() {
    let context = ProcessContext {
        start_millis: 0x0102_0304_0506_0708,
        counter: 0x1112_1314_1516_1718,
    };
    assert_eq!(
        context.to_bytes(),
        [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
            0x17, 0x18
        ]
    );
}

#[test]
fn the_start_time_is_read_once_and_the_counter_counts_up() {
    let state = ProcessState::new();
    let first = state
        .next_context(&clock_at_millis(1_000))
        .expect("context");
    let second = state
        .next_context(&clock_at_millis(9_000))
        .expect("context");
    let third = state
        .next_context(&clock_at_millis(9_500))
        .expect("context");
    assert_eq!((first.start_millis, first.counter), (1_000, 0));
    assert_eq!((second.start_millis, second.counter), (1_000, 1));
    assert_eq!((third.start_millis, third.counter), (1_000, 2));
}

#[test]
fn a_clock_before_the_epoch_gives_no_context_and_consumes_no_counter() {
    let state = ProcessState::new();
    let before_epoch = FixedClock(UNIX_EPOCH - Duration::from_secs(1));
    assert_eq!(
        state.next_context(&before_epoch),
        Err(CryptoError::ClockBeforeEpoch)
    );
    let context = state.next_context(&clock_at_millis(5)).expect("context");
    assert_eq!((context.start_millis, context.counter), (5, 0));
}

/// ADR 0013 rows 26 and 27: every hedged scalar of the vector file is
/// reproduced from `HK`, `R`, the domain and the context, and the public key
/// the oracle derived with OpenSSL is the one libsignal derives from it.
#[test]
fn the_hedged_scalars_match_the_frozen_vectors() {
    let file = vector_file();
    let entries = file["hedged"].as_array().expect("hedged vectors");
    assert!(entries.len() >= 7, "the vector file keeps its cases");
    for entry in entries {
        let id = entry["id"].as_str().expect("id");
        let domain = entry["domain_ascii"].as_str().expect("domain").as_bytes();
        let mut scalar = CurveScalar(Secret::zeroed());
        with_planted_r(array(entry, "r"), || {
            scalar.fill_hedged(domain, &array(entry, "hedge_key"), context_of(entry));
        });
        assert_eq!(*scalar.expose(), array::<32>(entry, "scalar"), "{id}");
        assert_eq!(
            scalar.public_key().expect("public key").to_vec(),
            from_hex(entry["public_key"].as_str().expect("public key")),
            "{id}"
        );
    }
}

#[test]
fn the_hedged_vectors_are_pairwise_distinct() {
    let file = vector_file();
    let scalars: Vec<&str> = file["hedged"]
        .as_array()
        .expect("hedged vectors")
        .iter()
        .map(|entry| entry["scalar"].as_str().expect("scalar"))
        .collect();
    for (index, scalar) in scalars.iter().enumerate() {
        assert!(!scalars[index + 1..].contains(scalar), "vector {index}");
    }
}

struct NoProbe;

impl MemoryProbe for NoProbe {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

struct StillClock;

impl MonotonicClock for StillClock {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

/// With a real root key (the 256 MiB Argon2id of the password-only wrap) the
/// key is the hedged derivation over `HK`, the domain and the counter, and a
/// constant `R` still gives distinct keys through the counter.
#[test]
fn generation_with_a_root_key_is_hedged_with_hk_and_the_process_counter() {
    let _lock = crate::test_support::exclusive_memory_lock();
    let (probe, clock, gate) = (NoProbe, StillClock, UpgradeGate::new());
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &probe,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
    };
    let password = Password::for_set("mailbox key wiring").expect("a valid test password");
    let (root_key, _wrapped) = create_password_only(&password, &environment).expect("root key");
    let hedge_key = HedgeKey::derive(&root_key).expect("hedge key");

    let state = ProcessState::new();
    let r = counting(0x40);
    let start = 1_792_800_000_123_u64;
    let (first, second) = with_planted_r(r, || {
        let first = CurveScalar::generate_in(
            &state,
            MAILBOX_KEY_DOMAIN,
            Some(&root_key),
            &clock_at_millis(start),
        )
        .expect("first key");
        let second = CurveScalar::generate_in(
            &state,
            MAILBOX_KEY_DOMAIN,
            Some(&root_key),
            &clock_at_millis(start + 10_000),
        )
        .expect("second key");
        (first, second)
    });
    for (scalar, counter) in [(&first, 0_u64), (&second, 1)] {
        let context = ProcessContext {
            start_millis: start,
            counter,
        };
        let expected: [u8; 32] = derive_with(
            &r,
            MAILBOX_KEY_DOMAIN,
            hedge_key.expose(),
            &[],
            &[&context.to_bytes()],
        );
        assert_eq!(*scalar.expose(), expected, "counter {counter}");
    }
    assert_ne!(first.expose(), second.expose());
}

#[test]
fn generation_without_a_root_key_draws_from_the_os_and_uses_no_context() {
    let state = ProcessState::new();
    let clock = clock_at_millis(7);
    let first = CurveScalar::generate_in(&state, MAILBOX_KEY_DOMAIN, None, &clock).expect("key");
    let second = CurveScalar::generate_in(&state, MAILBOX_KEY_DOMAIN, None, &clock).expect("key");
    assert!(first.expose().iter().any(|byte| *byte != 0));
    assert_ne!(first.expose(), second.expose());
    // Nothing was drawn from the counter and the clock was not read.
    let context = state.next_context(&clock_at_millis(99)).expect("context");
    assert_eq!((context.start_millis, context.counter), (99, 0));
}
