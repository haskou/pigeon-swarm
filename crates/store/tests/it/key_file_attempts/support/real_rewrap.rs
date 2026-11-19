// SPDX-License-Identifier: AGPL-3.0-only
//! The fixtures of the moves onto T1: a real password-only key file and the re-wrap through an in-memory T1 store.

use super::fixtures::{Profile, name};
use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::database_key::create_database_key;
use pigeon_crypto::local_protection::factor_modes::os_keychain::{
    ExistingRootKeyT1Wrap, rewrap_onto_os_keychain,
};
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::password::Password;
use pigeon_platform::capability::Presence;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::key_files::RecordedAttempt;
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, T1Value,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_store::key_files::{KeyFile, PlatformFiles};
use std::sync::Mutex;

/// The password of the real key files below.
pub(crate) const TYPED: &str = "store test password";

pub(crate) fn password() -> Password {
    Password::for_set(TYPED).unwrap()
}

/// Unknown memory: no advisory check and never a raise.
pub(crate) struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

pub(crate) fn with_environment<R>(run: impl FnOnce(&UnlockEnvironment<'_>) -> R) -> R {
    let (memory, clock, gate) = (
        UnknownMemory,
        ManualMonotonicClock::stopped(),
        UpgradeGate::new(),
    );
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &memory,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: test_cost::policy(),
    };
    run(&environment)
}

/// A password-only key file from the real chain: `create_password_only`, then
/// `create_database_key`. Not written anywhere.
pub(crate) fn real_t2_key_file() -> KeyFile {
    let (root_key, wrapped) =
        with_environment(|environment| create_password_only(&password(), environment).unwrap());
    let (_, database_key) = create_database_key(&root_key).unwrap();
    KeyFile {
        root_key: wrapped,
        database_key,
    }
}

/// A T1 store kept in memory (card PS-973), as in `tests/it/database.rs`: it stands
/// in for the OS credential store, not for cryptography. `pigeon-crypto` makes the
/// T1 value and the wrap; this only stores the value under the recorded name and
/// hands it back.
pub(crate) struct MemoryKeychain {
    pub(crate) name: Vec<u8>,
    pub(crate) item: Mutex<Option<zeroize::Zeroizing<[u8; T1Value::LEN]>>>,
}

impl MemoryKeychain {
    /// The store of the item that attempt `byte` names.
    pub(crate) fn for_attempt(byte: u8) -> Self {
        Self {
            name: name(byte).bytes().to_vec(),
            item: Mutex::new(None),
        }
    }
}

impl OpenedForTests for MemoryKeychain {}

impl FactorSource for MemoryKeychain {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Ok(PreparedLocator::for_tests(KeyLocator::new(
            self.name.clone(),
        )))
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        let NewKey::Stored { attempt, value } = key else {
            panic!("a T1 store is given a recorded attempt and the value");
        };
        assert_eq!(attempt.locator().bytes(), self.name, "the recorded name");
        *self.item.lock().unwrap() = Some(zeroize::Zeroizing::new(*value.bytes()));
        Ok(Created::Stored(attempt))
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        if locator.bytes() == self.name {
            self.item.lock().unwrap().take();
        }
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        assert!(matches!(input, HardwareInput::Stored), "T1 has no input");
        assert_eq!(locator.bytes(), self.name, "the locator names the item");
        let item = self.item.lock().unwrap();
        let value = item
            .as_ref()
            .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))?;
        out.buffer_mut().copy_from_slice(&value[..]);
        Ok(T1Value::LEN)
    }
}

/// The token of the real re-wrap of `checked` (its wrapped root key and database
/// key, opened with [`TYPED`]) under `attempt`, through `keychain`: the only way to
/// make one (no test mint, holder SL-HOLD-PS973 H7).
pub(crate) fn rewrap_token<'lock>(
    checked: &KeyFile,
    keychain: &MemoryKeychain,
    attempt: RecordedAttempt<'lock>,
) -> ExistingRootKeyT1Wrap<'lock> {
    with_environment(|environment| {
        rewrap_onto_os_keychain(
            &checked.root_key,
            &checked.database_key,
            &password(),
            keychain,
            attempt,
            &SystemClock,
            environment,
        )
        .unwrap()
    })
}

impl Profile {
    /// A T2 profile whose key file is `key_file`, with no list.
    pub(crate) fn t2_profile_with(&self, key_file: &KeyFile) {
        let mut lock = self.lock();
        self.files(&PlatformFiles)
            .create(&mut lock, key_file, None)
            .unwrap();
    }

    /// The key file as an unlock reads it.
    pub(crate) fn key_file(&self) -> KeyFile {
        self.files(&PlatformFiles).read_for_unlock().unwrap().0
    }
}
