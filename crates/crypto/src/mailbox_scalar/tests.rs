// SPDX-License-Identifier: AGPL-3.0-only
//! The hedged generation of ADR 0013 rows 26 and 27, with real HKDF-SHA-256 and
//! real X25519 keys. The known answers are in the frozen vector file, made by a
//! generator kept outside the public tree and checked there by an independent
//! oracle (Python `hmac`/`hashlib` HKDF and OpenSSL X25519); nothing is computed by
//! the code under test and then compared with itself.

use serde_json::Value;

use pigeon_crypto_primitives::random::hedge;
use pigeon_keys::curve::CurvePrivateKey;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::kdf::UnlockBudget;
use crate::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only_ungated,
};
use crate::mothers::doubles::UnknownMemory;
use crate::password::Password;
use crate::random::process_context::{ProcessContext, hedged_with_context};
use crate::random::tests::{counting, derive_with, with_planted_r};
use crate::test_support::assert_zeroize_on_drop;
use pigeon_platform::monotonic::ManualMonotonicClock;

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0021-mailbox-registration-v1.json"
);

/// The hedged row of a vector entry, from its `domain_ascii` label.
fn domain_of(ascii: &str) -> HedgeDomain {
    match ascii {
        "pigeon.random.mailbox-key.v1" => HedgeDomain::MailboxKey,
        "pigeon.random.mailbox-write-key.v1" => HedgeDomain::MailboxWriteKey,
        other => panic!("no hedged row for {other}"),
    }
}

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
    ProcessContext::from_parts(
        entry["start_millis"].as_u64().expect("start"),
        entry["counter"].as_u64().expect("counter"),
    )
}

#[test]
fn the_scalar_is_zeroize_on_drop_locked_block() {
    const _: fn(CurveScalar) -> CurvePrivateKey = |CurveScalar(private_key)| private_key;
    assert_zeroize_on_drop::<CurvePrivateKey>();
    assert_zeroize_on_drop::<CurveScalar>();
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
        let domain = domain_of(entry["domain_ascii"].as_str().expect("domain"));
        let mut secret = Secret::zeroed();
        with_planted_r(array(entry, "r"), || {
            hedged_with_context(
                domain,
                &hedge::HedgeKey::from_test_bytes(array::<32>(entry, "hedge_key")),
                context_of(entry),
                secret.fill_in_place(),
            )
            .expect("the shape of the row");
        });
        let scalar = CurveScalar(CurvePrivateKey::new(secret));
        assert_eq!(*scalar.expose(), array::<32>(entry, "scalar"), "{id}");
        assert_eq!(
            scalar
                .public_key()
                .expect("public key")
                .serialize()
                .to_vec(),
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

/// With a real root key (the 256 MiB Argon2id of the password-only wrap) the
/// key is the hedged derivation over `HK`, the domain and the counter, and a
/// constant `R` still gives distinct keys through the counter.
#[test]
fn generation_with_a_root_key_is_hedged_with_hk_and_the_process_counter() {
    let _lock = crate::test_support::exclusive_memory_lock();
    let (probe, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stopped(),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &probe,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: crate::kdf::cost::KdfCost::PRODUCTION,
    };
    let password = Password::for_set("mailbox key wiring").expect("a valid test password");
    let (root_key, _wrapped) =
        create_password_only_ungated(&password, &environment).expect("root key");
    let hedge_key = HedgeKey::derive(&root_key).expect("hedge key");

    let state = ProcessState::new();
    let r = counting(0x40);
    let start = 1_792_800_000_123_u64;
    let (first, second) = with_planted_r(r, || {
        let first = CurveScalar::generate_in(
            &state,
            HedgeDomain::MailboxKey,
            &root_key,
            &clock_at_millis(start),
        )
        .expect("first key");
        let second = CurveScalar::generate_in(
            &state,
            HedgeDomain::MailboxKey,
            &root_key,
            &clock_at_millis(start + 10_000),
        )
        .expect("second key");
        (first, second)
    });
    for (scalar, counter) in [(&first, 0_u64), (&second, 1)] {
        let context = ProcessContext::from_parts(start, counter);
        let expected: [u8; 32] = derive_with(
            &r,
            HedgeDomain::MailboxKey,
            hedge_key.test_bytes(),
            &[],
            &[&context.to_bytes()],
        );
        assert_eq!(*scalar.expose(), expected, "counter {counter}");
    }
    assert_ne!(first.expose(), second.expose());
}
