// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-211 criteria 2 and 4: the T1 value is the ADR 0013 row 20 hedged
//! derivation of the new root key's `HK` (with the process context of its
//! domain since card PS-973), and every failure point leaves the
//! counting store without an item: the points before and at the store call
//! never store one, the points after it remove the one they stored. Card
//! PS-966: the item gets the recorded name of the attempt, and an item left
//! behind (a stalled `create`, a failed removal) is named by that record.
//!
//! None of these tests runs Argon2 (the wrap failure point is refused by the
//! advisory memory check before Argon2 allocates anything): real
//! HKDF-SHA-256 for `HK`, the value and the factor. The successful set-up,
//! with the real 256 MiB Argon2id, is in `local_protection::tests::os_keychain`
//! (the Argon2 group). The store is the counting `T1TestStore` (it stands in
//! for the OS credential store, not for cryptography).

use std::cell::Cell;
use std::sync::LazyLock;

use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::{FactorKind, FactorSourceError, KeyLossReason, TemporaryReason};
use pigeon_platform::keystore::{RecordedAttempt, Removal};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;

use super::*;
use crate::clock::tests::clock_at_millis;
use crate::factor::test_source::{Behaviour, StoreBehaviour, T1TestStore, TestSource};
use crate::kdf::{KdfError, UnlockBudget};
use crate::local_protection::{PasswordRule, UpgradeGate};
use crate::random::process_context::ProcessContext;
use crate::random::tests::{counting, derive_with, kat, with_planted_r};

thread_local! {
    static PLANTED_VALUE: Cell<Option<[u8; T1Value::LEN]>> = const { Cell::new(None) };
}

/// The T1 value planted for this thread, if any.
pub(super) fn planted_value() -> Option<[u8; T1Value::LEN]> {
    PLANTED_VALUE.with(Cell::get)
}

/// Runs `body` with the T1 draw of this thread replaced by `value`.
fn with_planted_value<T>(value: [u8; T1Value::LEN], body: impl FnOnce() -> T) -> T {
    /// Clears the planted value when the scope ends, also on a panic.
    struct Unplant;
    impl Drop for Unplant {
        fn drop(&mut self) {
            PLANTED_VALUE.with(|cell| cell.set(None));
        }
    }
    PLANTED_VALUE.with(|cell| cell.set(Some(value)));
    let _unplant = Unplant;
    body()
}

const SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
const ADAPTER_FAULT_ERROR: LocalProtectionError =
    LocalProtectionError::Factor(FactorError::Temporary(TemporaryReason::AdapterFault));

struct NoReading;

impl MemoryProbe for NoReading {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// A machine with 1 MiB free: the wrap's advisory memory check (ADR 0002
/// section 2.4 step 2) refuses before Argon2 allocates.
struct OneMebibyteFree;

impl MemoryProbe for OneMebibyteFree {
    fn read(&self) -> Option<MemInfo> {
        Some(MemInfo {
            available: 1 << 20,
            total: 1 << 30,
        })
    }
}

/// A clock that never moves; no test of this file advances it.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

fn environment<'a>(gate: &'a UpgradeGate, memory: &'a dyn MemoryProbe) -> UnlockEnvironment<'a> {
    UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory,
        clock: &*STOPPED_CLOCK,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: crate::kdf::cost::KdfCost::PRODUCTION,
    }
}

/// Sets T1 up through `source` with `password`; the set-up's result only.
fn set_up(
    source: &dyn FactorSource,
    password: &Password,
) -> Result<(RootKey, WrappedRootKey, KeyLocator), LocalProtectionError> {
    set_up_with_memory(source, password, &NoReading)
}

/// As [`set_up`] on a machine whose memory reading is `memory`.
fn set_up_with_memory(
    source: &dyn FactorSource,
    password: &Password,
    memory: &dyn MemoryProbe,
) -> Result<(RootKey, WrappedRootKey, KeyLocator), LocalProtectionError> {
    set_up_with_attempt(source, password, memory, T1TestStore::recorded_name())
}

/// As [`set_up_with_memory`] with an attempt recorded under `name`, under a held
/// lock of its own; the result carries the name of the attempt handed back.
fn set_up_with_attempt(
    source: &dyn FactorSource,
    password: &Password,
    memory: &dyn MemoryProbe,
    name: KeyLocator,
) -> Result<(RootKey, WrappedRootKey, KeyLocator), LocalProtectionError> {
    let (_directory, mut lock) = T1TestStore::held_lock();
    let gate = UpgradeGate::new();
    let environment = environment(&gate, memory);
    create_with_os_keychain(
        password,
        source,
        RecordedAttempt::for_tests(&mut lock, name),
        &Seed::from_provisioning(SEED).expect("canonical"),
        &clock_at_millis(1_792_800_000_123),
        &environment,
    )
    .map(|(root_key, wrapped, attempt)| (root_key, wrapped, attempt.locator().clone()))
}

fn new_password() -> Password {
    Password::for_set("a t1 set-up password").expect("a valid test password")
}

/// The start time of the process context of the row 20 tests: the one of the
/// `os-keychain-value` row of `tests/vectors/hedge_kat.txt`.
const START_MILLIS: u64 = 1_792_800_000_123;

/// Card PS-973 C1 (ADR 0013 row 20 as amended by card PS-973): through the
/// shared draw, with `R` planted to the vector's `a0 a1 .. bf`, the root key
/// `20 21 .. 3f` (whose `HK` is the `hedge-key` row) and a process state of
/// the test's own at the start time and counter 5 of the known-answer row,
/// the value is `hedged(S = HK, X = empty, "pigeon.random.os-keychain-value.v1",
/// start time ‖ counter)`, and the factor it must read back as is the HKDF of
/// that value. The OpenSSL answer of the same layout is checked in
/// `random::tests::every_hedged_domain_matches_its_openssl_known_answer`.
#[test]
fn the_t1_value_is_row_20_with_the_process_context() {
    let r = counting::<32>(0xa0);
    let root_key = RootKey::from_test_bytes(counting::<32>(0x20));
    let state = ProcessState::new();
    let clock = clock_at_millis(START_MILLIS);
    for _ in 0..5 {
        state
            .next_context(random::OS_KEYCHAIN_VALUE_DOMAIN, &clock)
            .expect("a context");
    }

    let (value, expected) =
        with_planted_r(r, || draw_value(&root_key, &state, &clock)).expect("a value");

    let context = ProcessContext::from_parts(START_MILLIS, 5).to_bytes();
    let hedge_key = kat::<32>("hedge-key");
    let derived: [u8; 32] = derive_with(
        &r,
        random::OS_KEYCHAIN_VALUE_DOMAIN,
        &hedge_key,
        &[],
        &[&context],
    );
    assert_eq!(value.bytes(), &derived);
    assert!(expected.same_as(&factor::t1_factor(&value).expect("a factor")));
}

/// The value depends on the root key (`S`), not only on `R` and the context:
/// the same planted `R` and the same context with another root key give
/// another value.
#[test]
fn another_root_key_under_the_same_r_draws_another_value() {
    let r = counting::<32>(0xa0);
    let clock = clock_at_millis(START_MILLIS);
    let first = RootKey::from_test_bytes(counting::<32>(0x20));
    let second = RootKey::from_test_bytes(counting::<32>(0x21));
    let (one, _) =
        with_planted_r(r, || draw_value(&first, &ProcessState::new(), &clock)).expect("a value");
    let (two, _) =
        with_planted_r(r, || draw_value(&second, &ProcessState::new(), &clock)).expect("a value");
    assert_ne!(one.bytes(), two.bytes());
}

/// Card PS-973 (holder SL-HOLD-PS973 H2 s4): one root key under a constant `R`
/// draws a new value for each context of one process (the counter) and of a
/// later process (the start time), so a superseded T1 item never holds the
/// value of a later wrap of the same root key.
#[test]
fn one_root_key_under_a_constant_r_draws_a_new_value_per_context() {
    let r = counting::<32>(0xa0);
    let root_key = RootKey::from_test_bytes(counting::<32>(0x20));
    let clock = clock_at_millis(START_MILLIS);
    let state = ProcessState::new();
    let (first, second, restarted) = with_planted_r(r, || {
        let first = draw_value(&root_key, &state, &clock).expect("a value");
        let second = draw_value(&root_key, &state, &clock).expect("a value");
        let later = clock_at_millis(START_MILLIS + 1);
        let restarted = draw_value(&root_key, &ProcessState::new(), &later).expect("a value");
        (first.0, second.0, restarted.0)
    });
    assert_ne!(first.bytes(), second.bytes(), "the counter");
    assert_ne!(first.bytes(), restarted.bytes(), "the start time");
}

/// Card PS-973 (holder SL-HOLD-PS973 H2 s4, C3 at the draw): a clock that
/// cannot be read draws no value and consumes no counter.
#[test]
fn a_failed_clock_reading_draws_no_value_and_consumes_no_counter() {
    let root_key = RootKey::from_test_bytes(counting::<32>(0x20));
    let state = ProcessState::new();
    let before_epoch =
        crate::clock::tests::FixedClock(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1));

    let refused = draw_value(&root_key, &state, &before_epoch);

    assert_eq!(refused.err(), Some(LocalProtectionError::Internal));
    let next = state
        .next_context(
            random::OS_KEYCHAIN_VALUE_DOMAIN,
            &clock_at_millis(START_MILLIS),
        )
        .expect("a context");
    assert_eq!(next.parts(), (START_MILLIS, 0));
}

/// Failure point 1: a password built for unlock is refused before the root
/// key, the value or any adapter call.
#[test]
fn a_password_not_built_for_a_new_wrap_stores_nothing() {
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let typed = Password::for_unlock("a t1 set-up password").expect("a valid test password");
    assert_eq!(
        set_up(&store, &typed).err(),
        Some(LocalProtectionError::PasswordNotForSet)
    );
    assert_eq!(
        (
            store.create_calls(),
            store.load_calls(),
            store.remove_calls()
        ),
        (0, 0, 0)
    );
    assert!(store.stored().is_none());
}

/// Failure point 2: an adapter of another kind (ADR 0008 section 2.7 rule 4)
/// is refused before it is asked for anything, `create` included.
#[test]
fn an_adapter_of_another_kind_is_never_asked_to_create() {
    let source = TestSource::new(
        FactorKind::MacosSe,
        Presence::Enforced,
        Behaviour::Fixed(vec![0x11; 32]),
    );
    assert_eq!(
        set_up(&source, &new_password()).err(),
        Some(LocalProtectionError::Factor(FactorError::Temporary(
            TemporaryReason::WrongAdapter
        )))
    );
    assert_eq!((source.create_calls(), source.remove_calls()), (0, 0));
    assert_eq!((source.presence_calls(), source.raw_calls()), (0, 0));
}

/// Failure point 3: an all-zero T1 value (ADR 0008 section 2.8 rule 2) is
/// refused as an adapter fault before the store is called.
#[test]
fn an_all_zero_t1_value_is_refused_before_the_store_is_called() {
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let result = with_planted_value([0; T1Value::LEN], || set_up(&store, &new_password()));
    assert_eq!(result.err(), Some(ADAPTER_FAULT_ERROR));
    assert_eq!(
        (
            store.create_calls(),
            store.load_calls(),
            store.remove_calls()
        ),
        (0, 0, 0)
    );
    assert!(store.stored().is_none());
}

/// The accepting control of failure point 3: one set bit is not all zero, so
/// the same planted path reaches the store.
#[test]
fn a_value_with_one_set_bit_reaches_the_store() {
    let store = T1TestStore::new(StoreBehaviour::FailCreate(FactorSourceError::Temporary(
        TemporaryReason::StoreLocked,
    )));
    let mut one_bit = [0_u8; T1Value::LEN];
    one_bit[T1Value::LEN - 1] = 0x01;
    let _refused = with_planted_value(one_bit, || set_up(&store, &new_password()));
    assert_eq!(store.create_calls(), 1);
}

/// Failure point 4: the store refuses `create` (a locked store, ADR 0008
/// section 2.7 error classes): its error is returned, nothing is stored and
/// nothing is read back.
#[test]
fn a_store_that_refuses_create_keeps_no_item_and_is_not_read() {
    for error in [
        FactorSourceError::Temporary(TemporaryReason::StoreLocked),
        FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable),
        FactorSourceError::KeyLost(KeyLossReason::KeyMissing),
    ] {
        let store = T1TestStore::new(StoreBehaviour::FailCreate(error));
        assert_eq!(
            set_up(&store, &new_password()).err(),
            Some(LocalProtectionError::Factor(FactorError::from(error)))
        );
        // Nothing was stored, so there is nothing to remove.
        assert_eq!(
            (
                store.create_calls(),
                store.load_calls(),
                store.remove_calls()
            ),
            (1, 0, 0)
        );
        assert!(store.stored().is_none());
    }
}

/// Holder SL-HOLD-PS967 5/6 (crypto): a `create` that fails returns its error
/// and hands back no attempt; the set-up removes nothing, and the record of
/// the attempt stays for the next clean-up.
#[test]
fn a_set_up_whose_create_fails_returns_the_error_and_no_attempt() {
    let error = FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable);
    let store = T1TestStore::new(StoreBehaviour::FailCreate(error));
    let (_directory, mut lock) = T1TestStore::held_lock();
    let gate = UpgradeGate::new();

    let result = create_with_os_keychain(
        &new_password(),
        &store,
        RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
        &Seed::from_provisioning(SEED).expect("canonical"),
        &clock_at_millis(1_792_800_000_123),
        &environment(&gate, &NoReading),
    );

    assert_eq!(
        result.err(),
        Some(LocalProtectionError::Factor(FactorError::from(error)))
    );
    assert_eq!(store.remove_calls(), 0, "the record names any late item");
    // The attempt is gone with the error: the lock is free again.
    let _reused = RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name());
}

/// Card PS-967: a store that answers a stored item as a hardware key hands back
/// no attempt; the set-up fails as an adapter fault and removes the item under
/// the recorded name.
#[test]
fn a_store_that_answers_a_hardware_key_is_an_adapter_fault_and_keeps_no_item() {
    let store = T1TestStore::new(StoreBehaviour::AnswerHardware);
    assert_eq!(
        set_up(&store, &new_password()).err(),
        Some(ADAPTER_FAULT_ERROR)
    );
    assert_the_stored_item_was_removed(&store, 0);
}

/// Card PS-979: a store that answers a stored item with an attempt of another
/// name breaks the port contract like a hardware answer; the set-up fails as an
/// adapter fault before any read-back and removes the item under the recorded
/// name, never under the answered one.
#[test]
fn a_store_that_answers_an_attempt_of_another_name_is_an_adapter_fault_and_keeps_no_item() {
    let store = T1TestStore::new(StoreBehaviour::AnswerAnotherName);
    assert_eq!(
        set_up(&store, &new_password()).err(),
        Some(ADAPTER_FAULT_ERROR)
    );
    assert_the_stored_item_was_removed(&store, 0);
}

/// The set-up is the only T1 entry point (ADR 0008 section 2.7 rule 3):
/// `create_with_factor` refuses an `os-keychain` adapter without asking it for
/// anything, so no caller-made value reaches a wrap.
#[test]
fn create_with_factor_refuses_an_os_keychain_adapter_without_asking_it() {
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let locator = KeyLocator::new(T1TestStore::ITEM_NAME.to_vec());
    let gate = UpgradeGate::new();
    let environment = environment(&gate, &NoReading);
    let result = super::super::create_with_factor(
        Some(&new_password()),
        FactorAccess::new(&store, &locator),
        &Seed::from_provisioning(SEED).expect("canonical"),
        &clock_at_millis(1_792_800_000_123),
        &environment,
    );
    assert_eq!(result.err(), Some(LocalProtectionError::ModeNotAllowed));
    assert_eq!((store.create_calls(), store.load_calls()), (0, 0));
}

/// Failure point 4b (card PS-966, retires cause 2 of the PS-211 residual): an
/// attempt whose locator is empty names no item, so the store is never asked
/// to create under it and nothing could be left unnamed.
#[test]
fn an_attempt_that_names_no_item_is_an_adapter_fault_and_the_store_is_not_asked() {
    let store = T1TestStore::new(StoreBehaviour::Keep);
    assert_eq!(
        set_up_with_attempt(&store, &new_password(), &NoReading, KeyLocator::default()).err(),
        Some(ADAPTER_FAULT_ERROR)
    );
    assert_eq!(
        (
            store.create_calls(),
            store.load_calls(),
            store.remove_calls()
        ),
        (0, 0, 0)
    );
    assert!(store.stored().is_none());
}

/// Card PS-966 (holder SL-HOLD-PS966 F1, H5, H8): a `create` whose reply came
/// past the bound returns its temporary error, and the item the store ran
/// anyway is not removed by the set-up (a removal now would race the landing).
/// It is named by the record of the attempt, which the set-up never retires:
/// a removal of the recorded name deletes it.
#[test]
fn a_set_up_whose_create_stalls_keeps_the_record_and_returns_temporary() {
    let stalled = FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable);
    let store = T1TestStore::new(StoreBehaviour::StallCreate(stalled));
    assert_eq!(
        set_up(&store, &new_password()).err(),
        Some(LocalProtectionError::Factor(FactorError::from(stalled)))
    );
    assert_eq!(
        (
            store.create_calls(),
            store.load_calls(),
            store.remove_calls()
        ),
        (1, 0, 0)
    );
    assert!(store.stored().is_some(), "the late item landed");

    let recorded = T1TestStore::recorded_name();
    assert_eq!(store.remove(&recorded), Ok(Removal::Deleted));
    assert!(store.stored().is_none(), "the recorded name removed it");
}

/// Asserts the store was asked to create once, read `loads` times and
/// remove once, and holds no item: the failure after `create` undid it.
fn assert_the_stored_item_was_removed(store: &T1TestStore, loads: usize) {
    assert_eq!(
        (
            store.create_calls(),
            store.load_calls(),
            store.remove_calls()
        ),
        (1, loads, 1)
    );
    assert!(store.stored().is_none(), "no T1 item is left");
}

/// Failure point 5: the store cannot load the value it just stored; its error
/// is returned, no wrap is made and the stored item is removed.
#[test]
fn a_store_that_cannot_load_the_value_fails_the_set_up_and_keeps_no_item() {
    let error = FactorSourceError::Temporary(TemporaryReason::StoreLocked);
    let store = T1TestStore::new(StoreBehaviour::FailLoad(error));
    assert_eq!(
        set_up(&store, &new_password()).err(),
        Some(LocalProtectionError::Factor(FactorError::from(error)))
    );
    assert_the_stored_item_was_removed(&store, 1);
}

/// Failure point 6: a store that returns another value than it was given
/// (the same one twice, so the determinism check passes) is an adapter fault:
/// the read-back must be the factor of the value `crypto` drew.
#[test]
fn a_store_that_returns_another_value_is_an_adapter_fault_and_keeps_no_item() {
    let store = T1TestStore::new(StoreBehaviour::ReturnAnother);
    assert_eq!(
        set_up(&store, &new_password()).err(),
        Some(ADAPTER_FAULT_ERROR)
    );
    assert_the_stored_item_was_removed(&store, 2);
}

/// Failure point 7: two read-backs that differ (ADR 0008 section 2.8 rule 2,
/// determinism at creation) abort with an adapter fault.
#[test]
fn two_different_read_backs_are_an_adapter_fault_and_keep_no_item() {
    let store = T1TestStore::new(StoreBehaviour::ChangeOnSecondLoad);
    assert_eq!(
        set_up(&store, &new_password()).err(),
        Some(ADAPTER_FAULT_ERROR)
    );
    assert_the_stored_item_was_removed(&store, 2);
}

/// Failure point 8: the wrap itself fails after a good read-back (here the
/// advisory memory check of ADR 0002 section 2.4, before Argon2 allocates):
/// its error is returned and the stored item is removed.
#[test]
fn a_wrap_that_fails_after_the_read_back_keeps_no_item() {
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let result = set_up_with_memory(&store, &new_password(), &OneMebibyteFree);
    assert!(
        matches!(
            result.err(),
            Some(LocalProtectionError::Kdf(KdfError::NotEnoughMemory { .. }))
        ),
        "the wrap's memory refusal is returned"
    );
    assert_the_stored_item_was_removed(&store, 2);
}

/// When the store cannot remove the item either, the set-up still returns
/// its own error (why it failed), not the removal's. The item stays, named by
/// the record of the attempt, for the next clean-up (card PS-966 retires cause
/// 1 of the PS-211 residual).
#[test]
fn a_failed_removal_does_not_replace_the_set_ups_error() {
    let store = T1TestStore::new(StoreBehaviour::ReturnAnother).with_failing_remove();
    assert_eq!(
        set_up(&store, &new_password()).err(),
        Some(ADAPTER_FAULT_ERROR)
    );
    // One `create`, one failed removal: exactly one item is left, under the
    // recorded name (the store holds at most one, and asserts the name).
    assert_eq!((store.create_calls(), store.remove_calls()), (1, 1));
    assert!(store.stored().is_some(), "exactly one item remains");
}
