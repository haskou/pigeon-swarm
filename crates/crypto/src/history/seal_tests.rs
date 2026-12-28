// SPDX-License-Identifier: AGPL-3.0-only
//! Behaviour of the writer and of the hedged object id with real AES-256-GCM and
//! HKDF (ADR 0019 sections 2.4 and 2.8). The frozen vectors are in
//! `vector_tests.rs`, the downgrade tests in `pq6_tests.rs`.

use std::time::Duration;

use pigeon_crypto_primitives::random::hedge;

use crate::mothers::doubles::UnknownMemory;
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::chunks::{FULL_CHUNK_LEN, TAG_LEN, chunk_count_for_plaintext};
use super::error::HistoryError;
use super::keys::kdf_calls;
use super::object_id::{self, ProcessStamp};
use super::open::open_object;
use super::padded::PaddedPlaintext;
use super::seal::{seal_hedged, seal_object};
use super::vector_tests::{NO_CAP, pattern, vector_file, vector_seed};
use super::{HEADER_LEN, HistoryHeader};
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::kdf::UnlockBudget;
use crate::local_protection::hedge_key::HedgeKey;
use crate::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only_ungated,
};
use crate::password::Password;
use crate::random::process_context::ProcessState;
use crate::random::tests::{counting, with_planted_r};
use crate::seed::Seed;

/// The hedge key of these tests.
fn hedge_key() -> hedge::HedgeKey {
    hedge::HedgeKey::from_test_bytes([0x5A; 32])
}

fn seed() -> Seed {
    vector_seed(&vector_file())
}

fn sealed(plaintext: &[u8]) -> Vec<u8> {
    seal_hedged(
        &seed(),
        &hedge_key(),
        &clock_at_millis(1_792_800_000_000),
        &PaddedPlaintext::for_test_vector(plaintext),
        NO_CAP,
    )
    .expect("seal")
}

#[test]
fn a_sealed_plaintext_opens_to_itself_at_every_chunk_boundary() {
    for len in [0, 1, 65_535, 65_536, 65_537, 131_072, 131_073] {
        let plaintext = pattern(len);
        let object = sealed(&plaintext);
        let chunks = chunk_count_for_plaintext(len);
        assert_eq!(
            object.len(),
            HEADER_LEN + len + TAG_LEN * chunks,
            "len {len}"
        );
        let opened = open_object(&seed(), &object, NO_CAP, None).expect("open");
        assert_eq!(*opened, plaintext, "len {len}");
    }
}

#[test]
fn a_plaintext_of_whole_chunks_ends_with_a_full_final_chunk() {
    let object = sealed(&pattern(131_072));
    assert_eq!(object.len(), HEADER_LEN + 2 * FULL_CHUNK_LEN);
}

#[test]
fn the_same_plaintext_sealed_twice_gives_two_different_objects() {
    let plaintext = pattern(1000);
    let (first, second) = (sealed(&plaintext), sealed(&plaintext));
    let (first, second) = (
        HistoryHeader::parse(&first).expect("header"),
        HistoryHeader::parse(&second).expect("header"),
    );
    assert_ne!(first.object_id(), second.object_id());
}

#[test]
fn the_header_of_a_sealed_object_is_the_current_one() {
    let object = sealed(b"hello");
    let header = HistoryHeader::parse(&object).expect("header");
    assert_eq!(header.to_bytes()[..3], [1, 1, 1]);
}

#[test]
fn the_cap_is_inclusive_and_counts_the_padded_plaintext() {
    let plaintext = PaddedPlaintext::for_test_vector(&pattern(100));
    let clock = clock_at_millis(1_792_800_000_000);
    let at_cap = seal_hedged(&seed(), &hedge_key(), &clock, &plaintext, 100);
    assert!(at_cap.is_ok());
    let above = seal_hedged(&seed(), &hedge_key(), &clock, &plaintext, 99);
    assert_eq!(above.err(), Some(HistoryError::TooLarge));
    let empty = PaddedPlaintext::for_test_vector(&[]);
    assert!(seal_hedged(&seed(), &hedge_key(), &clock, &empty, 0).is_ok());
}

#[test]
fn a_plaintext_above_the_cap_is_refused_before_any_key_is_derived() {
    let plaintext = PaddedPlaintext::for_test_vector(&pattern(100));
    let before = kdf_calls::count();
    let clock = clock_at_millis(1_792_800_000_000);
    assert_eq!(
        seal_hedged(&seed(), &hedge_key(), &clock, &plaintext, 99).err(),
        Some(HistoryError::TooLarge)
    );
    assert_eq!(kdf_calls::count(), before);
}

#[test]
fn a_written_object_is_read_back_before_it_leaves() {
    // One seal derives the history key, the object key, and the object key again
    // for the write check (ADR 0019 section 2.8 step 4).
    let before = kdf_calls::count();
    let _ = sealed(b"checked");
    assert_eq!(kdf_calls::count(), before + 3);
}

/// ADR 0013 goal G2: under a constant `R` and the same stamp, the object id is a
/// function of the hedge key, the whole plaintext and the context, so two
/// different plaintexts never share an id and an identical call repeats one
/// (no keystream reuse is possible between two different plaintexts).
#[test]
fn under_a_constant_r_the_object_id_follows_the_plaintext_the_key_and_the_context() {
    let r = counting::<32>(0x60);
    let stamp = ProcessStamp::from_parts(1_792_800_000_000, 0);
    let id = |r: &[u8; 32], hk: &hedge::HedgeKey, plaintext: &[u8], stamp| {
        object_id::derive(r, hk, plaintext, stamp).expect("derive")
    };
    let base = id(&r, &hedge_key(), b"plaintext", stamp);
    assert_eq!(
        base,
        id(&r, &hedge_key(), b"plaintext", stamp),
        "deterministic"
    );
    assert_ne!(
        base,
        id(&r, &hedge_key(), b"plaintexU", stamp),
        "one plaintext byte"
    );
    assert_ne!(
        base,
        id(&r, &hedge_key(), b"plaintext\0", stamp),
        "plaintext length"
    );
    assert_ne!(
        base,
        id(&counting(0x61), &hedge_key(), b"plaintext", stamp),
        "R"
    );
    assert_ne!(
        base,
        id(
            &r,
            &hedge::HedgeKey::from_test_bytes([0x5B; 32]),
            b"plaintext",
            stamp
        ),
        "hedge key"
    );
    assert_ne!(
        base,
        id(
            &r,
            &hedge_key(),
            b"plaintext",
            ProcessStamp::from_parts(1_792_800_000_000, 1)
        ),
        "counter"
    );
    assert_ne!(
        base,
        id(
            &r,
            &hedge_key(),
            b"plaintext",
            ProcessStamp::from_parts(1_792_800_000_001, 0)
        ),
        "start time"
    );
}

#[test]
fn two_seals_under_a_planted_constant_r_still_get_distinct_ids_from_the_counter() {
    let plaintext = pattern(10);
    let (first, second) = with_planted_r(counting::<32>(0x60), || {
        (sealed(&plaintext), sealed(&plaintext))
    });
    assert_ne!(first[3..HEADER_LEN], second[3..HEADER_LEN]);
}

#[test]
fn a_fresh_r_changes_the_object_id_of_the_same_inputs() {
    let stamp = ProcessStamp::from_parts(1, 1);
    let plaintext = b"same inputs";
    let first = object_id::fresh(&hedge_key(), plaintext, stamp).expect("fresh");
    let second = object_id::fresh(&hedge_key(), plaintext, stamp).expect("fresh");
    assert_ne!(first, second);
}

#[test]
fn the_process_state_reads_the_clock_once_and_counts_every_stamp() {
    let state = ProcessState::new();
    let first = ProcessStamp::next_in(&state, &clock_at_millis(1_000)).expect("stamp");
    let second = ProcessStamp::next_in(&state, &clock_at_millis(9_000)).expect("stamp");
    assert_eq!(first, ProcessStamp::from_parts(1_000, 0));
    assert_eq!(second, ProcessStamp::from_parts(1_000, 1));
}

#[test]
fn a_clock_before_1970_is_refused_and_does_not_consume_the_start_time() {
    let state = ProcessState::new();
    let before_epoch = FixedClock(std::time::UNIX_EPOCH - Duration::from_secs(1));
    assert_eq!(
        ProcessStamp::next_in(&state, &before_epoch).err(),
        Some(HistoryError::ClockUnavailable)
    );
    assert_eq!(
        ProcessStamp::next_in(&state, &clock_at_millis(5)).expect("stamp"),
        ProcessStamp::from_parts(5, 0)
    );
}

/// The public writer with a real hedge key, derived from a real root key (the
/// 256 MiB Argon2id of the password-only wrap, as the local-protection tests do).
#[test]
fn the_public_writer_seals_with_a_hedge_key_derived_from_a_root_key() {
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
    let password = Password::for_set("a history writer password").expect("a valid test password");
    let (root_key, _wrapped) =
        create_password_only_ungated(&password, &environment).expect("root key");
    let hedge_key = HedgeKey::derive(&root_key).expect("hedge key");

    let plaintext = pattern(70_000);
    let object = seal_object(
        &seed(),
        &hedge_key,
        &clock_at_millis(1_792_800_000_000),
        &PaddedPlaintext::for_test_vector(&plaintext),
        NO_CAP,
    )
    .expect("seal");
    let opened = open_object(&seed(), &object, NO_CAP, None).expect("open");
    assert_eq!(*opened, plaintext);
}
