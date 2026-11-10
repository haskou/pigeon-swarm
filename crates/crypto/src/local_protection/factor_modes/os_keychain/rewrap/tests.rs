// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-973 (holder SL-HOLD-PS973 5/7, cases C2 to C13): the T1 re-wrap of
//! an existing root key, with the real 256 MiB Argon2id (or more), HKDF-SHA-256
//! and AES-256-GCM. Every test that derives holds `exclusive_memory_lock` and
//! runs in the `argon2-heavy` nextest group.
//!
//! The store is the counting `T1TestStore` (it stands in for the OS
//! credential store, not for cryptography), the memory probe a counting
//! reading and the process state the test's own, so the row 20 context is
//! known (holder H4).

use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::{
    FactorKind, FactorSource, FactorSourceError, KeyLocator, RecordedAttempt, TemporaryReason,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::{ManualMonotonicClock, MonotonicClock};

use super::rewrap;
use crate::clock::Clock;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::error::LocalProtectionError;
use crate::factor::FactorError;
use crate::factor::test_source::{Behaviour, StoreBehaviour, T1TestStore, TestSource};
use crate::kdf::cost::KdfCost;
use crate::kdf::upgrade::FLOOR_KIB;
use crate::kdf::{KdfError, RamPolicy, UnlockBudget};
use crate::local_protection::database_key::{
    WrappedDatabaseKey, create_database_key, open_database_key,
};
use crate::local_protection::engine::{Secrets, kind_none};
use crate::local_protection::factor_modes::os_keychain::{ExistingRootKeyT1Wrap, T1Inputs};
use crate::local_protection::factor_modes::{FactorAccess, unlock_with_factor};
use crate::local_protection::format::{KeySource, NONCE_LEN, SEALED_LEN, Wrap};
use crate::local_protection::mode::{FactorKindId, Mode};
use crate::local_protection::wrap_writer::{Parameters, write};
use crate::local_protection::{
    PasswordRule, RootKey, UnlockEnvironment, UpgradeGate, WrappedRootKey, create_password_only,
};
use crate::password::Password;
use crate::random::process_context::ProcessState;
use crate::random::tests::with_planted_r;
use crate::test_support::exclusive_memory_lock;

/// The password the profiles of these tests are made with.
const TYPED: &str = "a t2 password to move onto t1";
/// The start time of the process context of these tests.
const START_MILLIS: u64 = 1_792_800_000_123;
/// One step of Argon2 memory above the floor (ADR 0002 section 2.4).
const STEP_KIB: u32 = 64 * 1024;
/// The error of a locked store, as the store doubles answer it.
const LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);
const ADAPTER_FAULT: LocalProtectionError =
    LocalProtectionError::Factor(FactorError::Temporary(TemporaryReason::AdapterFault));

/// A memory probe that answers `first` to its first reading and `then` to
/// every later one, and counts the readings.
struct CountingProbe {
    reads: AtomicUsize,
    first: Option<MemInfo>,
    then: Option<MemInfo>,
}

impl CountingProbe {
    /// Unknown memory: no advisory check and never a raise.
    const fn unknown() -> Self {
        Self::answering(None, None)
    }

    const fn answering(first: Option<MemInfo>, then: Option<MemInfo>) -> Self {
        Self {
            reads: AtomicUsize::new(0),
            first,
            then,
        }
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl MemoryProbe for CountingProbe {
    fn read(&self) -> Option<MemInfo> {
        if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            self.first
        } else {
            self.then
        }
    }
}

/// 64 GiB free: every advisory check passes and the raise policy may raise.
const PLENTY: MemInfo = MemInfo {
    available: 64 << 30,
    total: 128 << 30,
};

/// 1 MiB free: the advisory check of a write refuses before Argon2 allocates.
const ONE_MEBIBYTE: MemInfo = MemInfo {
    available: 1 << 20,
    total: 1 << 30,
};

/// A monotonic clock that never moves.
static STOPPED_CLOCK: LazyLock<ManualMonotonicClock> = LazyLock::new(ManualMonotonicClock::stopped);

fn environment<'a>(
    gate: &'a UpgradeGate,
    memory: &'a dyn MemoryProbe,
    clock: &'a dyn MonotonicClock,
) -> UnlockEnvironment<'a> {
    UnlockEnvironment {
        password_rule: PasswordRule::Mandatory,
        memory,
        clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: gate,
        kdf_cost: KdfCost::PRODUCTION,
    }
}

fn password() -> Password {
    Password::for_set(TYPED).expect("a valid test password")
}

/// A password-only profile: its root key, its wrap and its wrapped database key.
struct Profile {
    root_key: RootKey,
    wrapped: WrappedRootKey,
    database_key: WrappedDatabaseKey,
}

/// A T2 profile from the real chain, at the floor and unpinned.
fn t2_profile() -> Profile {
    let gate = UpgradeGate::new();
    let probe = CountingProbe::unknown();
    let (root_key, wrapped) =
        create_password_only(&password(), &environment(&gate, &probe, &*STOPPED_CLOCK))
            .expect("a T2 wrap");
    profile_of(root_key, wrapped)
}

/// A T2 profile whose wrap is written at `memory_kib` with `pinned`, through
/// the crate's own writer (the public API pins only at the floor).
fn t2_profile_at(memory_kib: u32, pinned: bool) -> Profile {
    let root_key = RootKey::generate(None);
    let typed = password();
    let parameters = Parameters {
        mode: Mode::PasswordOnly,
        kind: kind_none(),
        memory_kib,
        pinned,
    };
    let (wrapped, _) = write(
        &root_key,
        parameters,
        PasswordRule::Mandatory,
        &Secrets::PasswordOnly { password: &typed },
        None,
        None,
        KdfCost::PRODUCTION,
    )
    .expect("a T2 wrap");
    profile_of(root_key, wrapped)
}

fn profile_of(root_key: RootKey, wrapped: WrappedRootKey) -> Profile {
    let (_, database_key) = create_database_key(&root_key).expect("a database key");
    Profile {
        root_key,
        wrapped,
        database_key,
    }
}

/// A structurally valid wrap of `mode` and `kind` that is never opened: the
/// refusals of step s1 need no real one.
fn wrap_of(mode: Mode, kind: u8) -> WrappedRootKey {
    let key_source = if mode == Mode::NoPassword {
        KeySource::NoPassword([7; 16])
    } else {
        KeySource::Password(
            KdfCost::PRODUCTION
                .write_header(FLOOR_KIB, [7; 16])
                .expect("the floor"),
        )
    };
    WrappedRootKey(Wrap {
        mode,
        kind: FactorKindId::from_byte(kind).expect("a kind"),
        pinned: false,
        key_source,
        nonce: [0; NONCE_LEN],
        sealed: [0; SEALED_LEN],
    })
}

/// The memory and the `pinned` flag of a password-mode wrap's header.
fn memory_and_pinned(wrapped: &WrappedRootKey) -> (u32, bool) {
    match wrapped.0.key_source {
        KeySource::Password(header) => (header.memory_kib(), wrapped.0.pinned),
        KeySource::NoPassword(_) => panic!("a password-mode wrap"),
    }
}

/// The inputs of a re-wrap with `typed`, through `source`, with the process
/// state `process` and the wall clock `clock`.
fn inputs<'a, 'e>(
    typed: &'a Password,
    source: &'a dyn FactorSource,
    process: &'a ProcessState,
    clock: &'a dyn Clock,
    environment: &'a UnlockEnvironment<'e>,
) -> T1Inputs<'a, 'e> {
    T1Inputs {
        password: typed,
        source,
        process,
        clock,
        environment,
    }
}

/// The re-wrap of `profile` with its own password through `store`, with a
/// fresh process state at [`START_MILLIS`].
fn rewrap_profile<'lock>(
    profile: &Profile,
    store: &dyn FactorSource,
    attempt: RecordedAttempt<'lock>,
    environment: &UnlockEnvironment<'_>,
) -> Result<ExistingRootKeyT1Wrap<'lock>, LocalProtectionError> {
    rewrap(
        &profile.wrapped,
        &profile.database_key,
        attempt,
        &inputs(
            &password(),
            store,
            &ProcessState::new(),
            &clock_at_millis(START_MILLIS),
            environment,
        ),
    )
}

/// The `create`, load and `remove` calls of `store`.
fn calls(store: &T1TestStore) -> (usize, usize, usize) {
    (
        store.create_calls(),
        store.load_calls(),
        store.remove_calls(),
    )
}

/// The root key the T1 wrap `wrapped` opens to, with the password and the
/// value `store` holds.
fn unlock_t1(
    wrapped: &WrappedRootKey,
    store: &T1TestStore,
    environment: &UnlockEnvironment<'_>,
) -> Result<RootKey, LocalProtectionError> {
    let locator = T1TestStore::recorded_name();
    let typed = Password::for_unlock(TYPED).expect("a valid test password");
    unlock_with_factor(
        wrapped,
        Some(&typed),
        FactorAccess::new(store, &locator),
        RamPolicy::Checked,
        environment,
    )
    .map(|unlocked| unlocked.into_parts().0)
}

/// C2, mutants m1 and m2: two re-wraps of one root key under a constant
/// generator draw different values (the counter of the row 20 context), so
/// their wraps differ and the first value does not open the second wrap: a
/// superseded item is never a factor of a later wrap of the same root key.
#[test]
fn two_rewraps_of_one_root_key_under_a_constant_generator_draw_different_values() {
    let _memory = exclusive_memory_lock();
    let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
    let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
    let profile = t2_profile();
    let (first_store, second_store) = (
        T1TestStore::new(StoreBehaviour::Keep),
        T1TestStore::new(StoreBehaviour::Keep),
    );
    let ((_one, mut first_lock), (_two, mut second_lock)) =
        (T1TestStore::held_lock(), T1TestStore::held_lock());
    let state = ProcessState::new();
    let clock = clock_at_millis(START_MILLIS);

    let (first, second) = with_planted_r([0x5c; 32], || {
        let first = rewrap(
            &profile.wrapped,
            &profile.database_key,
            RecordedAttempt::for_tests(&mut first_lock, T1TestStore::recorded_name()),
            &inputs(&password(), &first_store, &state, &clock, &environment),
        )
        .expect("the first re-wrap");
        let second = rewrap(
            &profile.wrapped,
            &profile.database_key,
            RecordedAttempt::for_tests(&mut second_lock, T1TestStore::recorded_name()),
            &inputs(&password(), &second_store, &state, &clock, &environment),
        )
        .expect("the second re-wrap");
        (first, second)
    });

    assert_ne!(first_store.stored(), second_store.stored(), "the values");
    assert_ne!(
        first.wrap().to_bytes(),
        second.wrap().to_bytes(),
        "the wraps"
    );
    assert_eq!(
        unlock_t1(second.wrap(), &first_store, &environment).err(),
        Some(LocalProtectionError::WrongPasswordOrFactor),
        "the first value does not open the second wrap"
    );
    let opened = unlock_t1(second.wrap(), &second_store, &environment).expect("its own value");
    assert!(opened.same_as(&profile.root_key));
}

/// C3: a clock that cannot be read (before 1970, on the first value of the
/// process) draws no value, asks the store nothing and consumes no counter.
#[test]
fn a_failed_clock_reading_draws_no_value_and_asks_the_store_nothing() {
    let _memory = exclusive_memory_lock();
    let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
    let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
    let profile = t2_profile();
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let (_directory, mut lock) = T1TestStore::held_lock();
    let state = ProcessState::new();
    let before_epoch = FixedClock(UNIX_EPOCH - Duration::from_secs(1));

    let result = rewrap(
        &profile.wrapped,
        &profile.database_key,
        RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
        &inputs(&password(), &store, &state, &before_epoch, &environment),
    );

    assert_eq!(result.err(), Some(LocalProtectionError::Internal));
    assert_eq!(calls(&store), (0, 0, 0));
    let next = state
        .next_context(
            crate::random::OS_KEYCHAIN_VALUE_DOMAIN,
            &clock_at_millis(START_MILLIS),
        )
        .expect("a context");
    assert_eq!(next.parts(), (START_MILLIS, 0), "no counter consumed");
}

/// C4: the re-wrap keeps the root key: the new wrap (kind `0x10`) opens with
/// the password and the stored value to the root key of the current wrap,
/// which opens the given database key; the token names exactly the two wraps
/// it was checked against.
#[test]
fn a_rewrap_keeps_the_root_key() {
    let _memory = exclusive_memory_lock();
    let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
    let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
    let profile = t2_profile();
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let (_directory, mut lock) = T1TestStore::held_lock();

    let token = rewrap_profile(
        &profile,
        &store,
        RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
        &environment,
    )
    .expect("the re-wrap");

    assert_eq!(
        calls(&store),
        (1, 2, 0),
        "stored once, read back twice, kept"
    );
    assert_eq!(token.wrap().factor_kind_id(), 0x10);
    assert_eq!(token.replaced().to_bytes(), profile.wrapped.to_bytes());
    assert_eq!(
        token.database_key().to_bytes(),
        profile.database_key.to_bytes()
    );
    let opened = unlock_t1(token.wrap(), &store, &environment).expect("the new wrap opens");
    assert!(opened.same_as(&profile.root_key));
    assert!(open_database_key(&opened, token.database_key()).is_ok());
    let attempt = token.into_attempt();
    assert_eq!(attempt.locator().bytes(), T1TestStore::ITEM_NAME);
}

/// C5, mutant m4: a wrong password is refused by the proving open, and the
/// store is asked nothing (holder finding F1).
#[test]
fn a_wrong_password_asks_the_store_nothing() {
    let _memory = exclusive_memory_lock();
    let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
    let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
    let profile = t2_profile();
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let (_directory, mut lock) = T1TestStore::held_lock();
    let typo = Password::for_set("a t2 password to move onto t2").expect("a valid test password");

    let result = rewrap(
        &profile.wrapped,
        &profile.database_key,
        RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
        &inputs(
            &typo,
            &store,
            &ProcessState::new(),
            &clock_at_millis(START_MILLIS),
            &environment,
        ),
    );

    assert_eq!(
        result.err(),
        Some(LocalProtectionError::WrongPasswordOrFactor)
    );
    assert_eq!(calls(&store), (0, 0, 0));
    assert!(store.stored().is_none());
}

/// C6, mutants m4 and m5: a database key of another root key is refused after
/// the proving open and before the store is asked (holder finding F3).
#[test]
fn a_database_key_of_another_root_key_is_refused_before_the_store_is_asked() {
    let _memory = exclusive_memory_lock();
    let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
    let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
    let profile = t2_profile();
    let (_, other) = create_database_key(&RootKey::generate(None)).expect("a database key");
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let (_directory, mut lock) = T1TestStore::held_lock();

    let result = rewrap(
        &profile.wrapped,
        &other,
        RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
        &inputs(
            &password(),
            &store,
            &ProcessState::new(),
            &clock_at_millis(START_MILLIS),
            &environment,
        ),
    );

    assert_eq!(
        result.err(),
        Some(LocalProtectionError::DatabaseKeyOfAnotherRootKey)
    );
    assert_eq!(calls(&store), (0, 0, 0));
}

/// C7, mutant m6: a current wrap that is not password only (T1, T0 with a
/// password, T0 without one) is refused before the KDF: the memory probe is
/// never read and the store is asked nothing.
#[test]
fn a_current_wrap_that_is_not_password_only_is_refused_before_the_kdf() {
    for (mode, kind) in [
        (Mode::PasswordAndFactor, 0x10),
        (Mode::PasswordAndFactor, 0x01),
        (Mode::NoPassword, 0x01),
    ] {
        let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
        let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
        let store = T1TestStore::new(StoreBehaviour::Keep);
        let (_directory, mut lock) = T1TestStore::held_lock();
        let (_, database_key) =
            create_database_key(&RootKey::generate(None)).expect("a database key");

        let result = rewrap(
            &wrap_of(mode, kind),
            &database_key,
            RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
            &inputs(
                &password(),
                &store,
                &ProcessState::new(),
                &clock_at_millis(START_MILLIS),
                &environment,
            ),
        );

        assert_eq!(
            result.err(),
            Some(LocalProtectionError::InputsDoNotMatchMode),
            "{mode:?} {kind:#04x}"
        );
        assert_eq!(probe.reads(), 0, "{mode:?} {kind:#04x}: no KDF");
        assert_eq!(calls(&store), (0, 0, 0), "{mode:?} {kind:#04x}");
    }
}

/// C8: a password not built for a new wrap is refused first: no KDF, and the
/// store is asked nothing.
#[test]
fn a_rewrap_password_not_built_for_set_stores_nothing() {
    let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
    let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let (_directory, mut lock) = T1TestStore::held_lock();
    let typed = Password::for_unlock(TYPED).expect("a valid test password");
    let (_, database_key) = create_database_key(&RootKey::generate(None)).expect("a database key");

    let result = rewrap(
        &wrap_of(Mode::PasswordOnly, 0x20),
        &database_key,
        RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
        &inputs(
            &typed,
            &store,
            &ProcessState::new(),
            &clock_at_millis(START_MILLIS),
            &environment,
        ),
    );

    assert_eq!(result.err(), Some(LocalProtectionError::PasswordNotForSet));
    assert_eq!(probe.reads(), 0);
    assert_eq!(calls(&store), (0, 0, 0));
}

/// C9: an adapter of another kind (ADR 0008 section 2.7 rule 4) is never
/// asked to create, nor for a presence report or a value.
#[test]
fn a_rewrap_never_asks_an_adapter_of_another_kind_to_create() {
    let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
    let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
    let source = TestSource::new(
        FactorKind::MacosSe,
        Presence::Enforced,
        Behaviour::Fixed(vec![0x11; 32]),
    );
    let (_directory, mut lock) = T1TestStore::held_lock();
    let (_, database_key) = create_database_key(&RootKey::generate(None)).expect("a database key");

    let result = rewrap(
        &wrap_of(Mode::PasswordOnly, 0x20),
        &database_key,
        RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
        &inputs(
            &password(),
            &source,
            &ProcessState::new(),
            &clock_at_millis(START_MILLIS),
            &environment,
        ),
    );

    assert_eq!(
        result.err(),
        Some(LocalProtectionError::Factor(FactorError::Temporary(
            TemporaryReason::WrongAdapter
        )))
    );
    assert_eq!((source.create_calls(), source.remove_calls()), (0, 0));
    assert_eq!((source.presence_calls(), source.raw_calls()), (0, 0));
    assert_eq!(probe.reads(), 0);
}

/// C10: an attempt whose locator is empty names no item: an adapter fault,
/// and the store is asked nothing.
#[test]
fn a_rewrap_attempt_that_names_no_item_asks_the_store_nothing() {
    let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
    let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let (_directory, mut lock) = T1TestStore::held_lock();
    let (_, database_key) = create_database_key(&RootKey::generate(None)).expect("a database key");

    let result = rewrap(
        &wrap_of(Mode::PasswordOnly, 0x20),
        &database_key,
        RecordedAttempt::for_tests(&mut lock, KeyLocator::default()),
        &inputs(
            &password(),
            &store,
            &ProcessState::new(),
            &clock_at_millis(START_MILLIS),
            &environment,
        ),
    );

    assert_eq!(result.err(), Some(ADAPTER_FAULT));
    assert_eq!(probe.reads(), 0);
    assert_eq!(calls(&store), (0, 0, 0));
}

/// C11, mutant m3 (holder finding F2, ADR 0002 sections 2.5 and 2.7): the new
/// wrap carries the `m` of the current header and its authenticated `pinned`
/// flag: a wrap pinned above the floor stays pinned at that `m`, and an
/// unpinned one at the floor stays unpinned at the floor.
#[test]
fn the_rewrap_carries_the_current_memory_and_pinned_flag() {
    let _memory = exclusive_memory_lock();
    for (memory_kib, pinned) in [(FLOOR_KIB + STEP_KIB, true), (FLOOR_KIB, false)] {
        let (gate, probe) = (UpgradeGate::new(), CountingProbe::unknown());
        let environment = environment(&gate, &probe, &*STOPPED_CLOCK);
        let profile = t2_profile_at(memory_kib, pinned);
        let store = T1TestStore::new(StoreBehaviour::Keep);
        let (_directory, mut lock) = T1TestStore::held_lock();

        let token = rewrap_profile(
            &profile,
            &store,
            RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
            &environment,
        )
        .expect("the re-wrap");

        assert_eq!(
            memory_and_pinned(token.wrap()),
            (memory_kib, pinned),
            "m {memory_kib} KiB, pinned {pinned}"
        );
    }
}

/// C11, mutant m11: the re-wrap never takes the raise path of an unlock: on a
/// machine where a raise is possible (64 GiB free, a fast clock) the upgrade
/// gate stays free and the new wrap keeps the current `m`.
#[test]
fn a_rewrap_never_takes_the_upgrade_gate() {
    let _memory = exclusive_memory_lock();
    let profile = t2_profile();
    let gate = UpgradeGate::new();
    let probe = CountingProbe::answering(Some(PLENTY), Some(PLENTY));
    let clock = ManualMonotonicClock::stepping(Duration::from_millis(1));
    let environment = environment(&gate, &probe, &clock);
    let store = T1TestStore::new(StoreBehaviour::Keep);
    let (_directory, mut lock) = T1TestStore::held_lock();

    let token = rewrap_profile(
        &profile,
        &store,
        RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
        &environment,
    )
    .expect("the re-wrap");

    assert!(!gate.is_taken(), "the upgrade gate stays free");
    assert_eq!(memory_and_pinned(token.wrap()), (FLOOR_KIB, false));
}

/// One row of C12: the store behaviour, whether its removal fails, the memory
/// readings, then the expected error and load count.
struct UndoCase {
    behaviour: StoreBehaviour,
    failing_remove: bool,
    probe: CountingProbe,
    error: fn(&LocalProtectionError) -> bool,
    loads: usize,
    removes: usize,
}

/// C12, mutant m7: every failure after `create` is undone as the set-up undoes
/// it: a `create` error removes nothing (the record finds a late item); a
/// hardware answer, a failed load, another value, two read-backs that differ
/// and a wrap that fails (1 MiB free at the write, after the proving open)
/// each remove the item of the recorded name once; a removal that fails keeps
/// the call's own error. A store answering an attempt of another name takes
/// the same branch as the hardware answer (card PS-979: the double mints it on
/// a leaked lock of its own).
#[test]
fn the_rewrap_undoes_every_failure_after_create_as_the_set_up_does() {
    let _memory = exclusive_memory_lock();
    let profile = t2_profile();
    let cases = [
        UndoCase {
            behaviour: StoreBehaviour::FailCreate(LOCKED),
            failing_remove: false,
            probe: CountingProbe::unknown(),
            error: |error| *error == LocalProtectionError::Factor(FactorError::from(LOCKED)),
            loads: 0,
            removes: 0,
        },
        UndoCase {
            behaviour: StoreBehaviour::AnswerHardware,
            failing_remove: false,
            probe: CountingProbe::unknown(),
            error: |error| *error == ADAPTER_FAULT,
            loads: 0,
            removes: 1,
        },
        UndoCase {
            behaviour: StoreBehaviour::AnswerAnotherName,
            failing_remove: false,
            probe: CountingProbe::unknown(),
            error: |error| *error == ADAPTER_FAULT,
            loads: 0,
            removes: 1,
        },
        UndoCase {
            behaviour: StoreBehaviour::FailLoad(LOCKED),
            failing_remove: false,
            probe: CountingProbe::unknown(),
            error: |error| *error == LocalProtectionError::Factor(FactorError::from(LOCKED)),
            loads: 1,
            removes: 1,
        },
        UndoCase {
            behaviour: StoreBehaviour::ReturnAnother,
            failing_remove: false,
            probe: CountingProbe::unknown(),
            error: |error| *error == ADAPTER_FAULT,
            loads: 2,
            removes: 1,
        },
        UndoCase {
            behaviour: StoreBehaviour::ChangeOnSecondLoad,
            failing_remove: false,
            probe: CountingProbe::unknown(),
            error: |error| *error == ADAPTER_FAULT,
            loads: 2,
            removes: 1,
        },
        UndoCase {
            behaviour: StoreBehaviour::Keep,
            failing_remove: false,
            probe: CountingProbe::answering(None, Some(ONE_MEBIBYTE)),
            error: |error| {
                matches!(
                    error,
                    LocalProtectionError::Kdf(KdfError::NotEnoughMemory { .. })
                )
            },
            loads: 2,
            removes: 1,
        },
        UndoCase {
            behaviour: StoreBehaviour::ReturnAnother,
            failing_remove: true,
            probe: CountingProbe::unknown(),
            error: |error| *error == ADAPTER_FAULT,
            loads: 2,
            removes: 1,
        },
    ];
    for (row, case) in cases.into_iter().enumerate() {
        let gate = UpgradeGate::new();
        let environment = environment(&gate, &case.probe, &*STOPPED_CLOCK);
        let store = T1TestStore::new(case.behaviour);
        let store = if case.failing_remove {
            store.with_failing_remove()
        } else {
            store
        };
        let (_directory, mut lock) = T1TestStore::held_lock();

        let result = rewrap_profile(
            &profile,
            &store,
            RecordedAttempt::for_tests(&mut lock, T1TestStore::recorded_name()),
            &environment,
        );

        let error = result.err().expect("the re-wrap fails");
        assert!((case.error)(&error), "row {row}: {error:?}");
        assert_eq!(calls(&store), (1, case.loads, case.removes), "row {row}");
        assert_eq!(
            store.stored().is_some(),
            case.failing_remove,
            "row {row}: only a failed removal leaves the item"
        );
    }
}

/// C13: the new error says what failed in constant text, with no byte of a
/// key or a wrap.
#[test]
fn the_new_errors_display_constant_text_and_no_bytes() {
    let error = LocalProtectionError::DatabaseKeyOfAnotherRootKey;
    assert_eq!(
        error.to_string(),
        "the database key belongs to another root key"
    );
    assert_eq!(format!("{error:?}"), "DatabaseKeyOfAnotherRootKey");
}
