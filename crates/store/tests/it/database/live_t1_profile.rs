// SPDX-License-Identifier: AGPL-3.0-only
//! A live T1 profile keeps its locator; the unusable and stale cases of a stray T1 locator.

use super::support::hardware_profile::{hardware_key_file, unlocked_kind_of};
use super::support::keys::{locator_path, real_keys};
use super::support::stray_fixtures::{
    SUPERSEDED, T2Profile, list_path, listed, plant_t1_locator, t1_name,
};
use crate::file_doubles::CountingFiles;
use crate::shared::with_environment;
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::change_password;
use pigeon_crypto::local_protection::database_key::create_database_key;
use pigeon_crypto::local_protection::factor_modes::os_keychain::create_with_os_keychain;
use pigeon_crypto::local_protection::factor_modes::{FactorAccess, unlock_with_factor_for_tests};
use pigeon_crypto::password::Password;
use pigeon_crypto::seed::Seed;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::capability::Presence;
use pigeon_platform::clock::SystemClock;
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, T1Value,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFile, KeyFiles, Locator, PlatformFiles};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// A T1 store kept in memory for the tests: it stands in for the
/// OS credential store, not for cryptography. `pigeon-crypto` makes the T1
/// value, the root key and the wrap; this only stores the value under the
/// recorded name, hands it back, and counts every removal with its name.
struct MemoryKeychain {
    name: Vec<u8>,
    item: Mutex<Option<zeroize::Zeroizing<[u8; T1Value::LEN]>>>,
    removed: Mutex<Vec<Vec<u8>>>,
}

impl MemoryKeychain {
    fn new(name: Vec<u8>) -> Self {
        Self {
            name,
            item: Mutex::new(None),
            removed: Mutex::new(Vec::new()),
        }
    }

    fn removed(&self) -> Vec<Vec<u8>> {
        self.removed.lock().unwrap().clone()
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
        self.removed.lock().unwrap().push(locator.bytes().to_vec());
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

/// The seed of the T1 profile of D7 (a canonical provisioning payload).
const T1_SEED: &[u8; 64] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

/// D7: a live T1 profile, made through the attempt chain (record, the
/// real set-up of `pigeon-crypto`, `create_t1`) and unlocked for real, keeps its
/// locator of kind `0x10` byte-identical, lists nothing, and asks the store
/// nothing; the stray hardware locator goes.
#[test]
fn a_live_t1_profile_keeps_its_locator_and_lists_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy()).unwrap();
    let keychain = MemoryKeychain::new(t1_name(3));
    let password = Password::for_set("store test password").unwrap();
    let seed = Seed::from_provisioning(T1_SEED).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    let wrapped = {
        let attempt = files
            .record_attempt(
                &mut lock,
                keychain.prepare_locator().unwrap(),
                &KeyProtectionCharter::mint(),
            )
            .unwrap();
        let (root_key, wrapped, _protection, attempt) = with_environment(|environment| {
            create_with_os_keychain(
                &password,
                &keychain,
                attempt,
                &seed,
                &SystemClock,
                environment,
                &KeyProtectionCharter::mint(),
            )
            .unwrap()
        });
        let (_, database_key) = create_database_key(&root_key).unwrap();
        let key_file = KeyFile {
            root_key: wrapped.clone(),
            database_key,
        };
        files
            .create_t1(attempt, &key_file, &KeyProtectionCharter::mint())
            .unwrap();
        wrapped
    };
    assert!(
        !list_path(&database).exists(),
        "the set-up dropped its entry"
    );
    let token = {
        let name = KeyLocator::new(t1_name(3));
        let unlocked = with_environment(|environment| {
            unlock_with_factor_for_tests(
                &wrapped,
                Some(&Password::for_unlock("store test password").unwrap()),
                FactorAccess::new(&keychain, &name),
                RamPolicy::Checked,
                environment,
            )
            .unwrap()
        });
        unlocked.kind()
    };
    assert_eq!(token.id(), 0x10);
    let live_locator = std::fs::read(locator_path(&database, 0x10)).unwrap();
    pigeon_test_support::files::write(locator_path(&database, 0x02), b"left by a crash").unwrap();

    files.remove_other_locators(&mut lock, token).unwrap();

    assert_eq!(
        std::fs::read(locator_path(&database, 0x10)).unwrap(),
        live_locator
    );
    assert!(!locator_path(&database, 0x02).exists());
    assert!(!list_path(&database).exists(), "nothing listed");
    assert!(keychain.removed().is_empty(), "the store is asked nothing");
}

/// D8: an unusable stray of kind `0x10` is not listed and stays byte
/// for byte, with exactly `LocatorUnusable`.
#[test]
fn an_unusable_stray_t1_locator_is_not_listed_and_stays() {
    let profile = T2Profile::new();
    let mut too_long = vec![1, 0x10];
    too_long.resize(4097, 7);
    let unusable: [Vec<u8>; 8] = [
        b"left by a crash".to_vec(),
        Vec::new(),
        vec![1],
        vec![1, 0x10],
        [vec![0, 0x10], t1_name(1)].concat(),
        [vec![2, 0x10], t1_name(1)].concat(),
        [vec![1, 0x02], t1_name(1)].concat(),
        too_long,
    ];
    for bytes in unusable {
        pigeon_test_support::files::write(locator_path(&profile.database, 0x10), &bytes).unwrap();

        assert_eq!(
            profile.remove_strays(&PlatformFiles),
            Err(StoreError::KeyFile(KeyFileError::LocatorUnusable)),
            "{:?}",
            &bytes[..bytes.len().min(4)]
        );

        assert_eq!(
            std::fs::read(locator_path(&profile.database, 0x10)).unwrap(),
            bytes
        );
        assert!(!list_path(&profile.database).exists(), "nothing listed");
    }
}

/// D9: a stray of 4095 and of 4096 bytes is listed whole, its payload exactly.
#[test]
fn a_stray_t1_locator_at_the_size_cap_is_listed_whole() {
    let profile = T2Profile::new();
    for (file_len, byte) in [(4095_usize, 5_u8), (4096, 6)] {
        let name = vec![byte; file_len - 2];
        plant_t1_locator(&profile.database, &name);

        profile.remove_strays(&PlatformFiles).unwrap();

        assert_eq!(listed(&profile.database).last(), Some(&(SUPERSEDED, name)));
        assert!(!locator_path(&profile.database, 0x10).exists());
    }
}

/// D10: a token from before a re-wrap lists nothing.
#[test]
fn a_stale_token_lists_nothing() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    let locator_before = std::fs::read(locator_path(&profile.database, 0x10)).unwrap();
    let old = Password::for_unlock("store test password").unwrap();
    let new = Password::for_set("a new store password").unwrap();
    let rewrapped = {
        with_environment(|environment| {
            change_password(
                &profile.key_file.root_key,
                &old,
                &new,
                environment,
                &KeyProtectionCharter::mint(),
            )
            .unwrap()
        })
    };
    let mut lock = ProfileLock::acquire(&profile.database).unwrap();
    KeyFiles::with_kdf_cost(&profile.database, &PlatformFiles, test_cost::policy())
        .unwrap()
        .replace_root_key(&mut lock, &rewrapped, &KeyProtectionCharter::mint())
        .unwrap();
    drop(lock);

    assert_eq!(
        profile.remove_strays(&PlatformFiles),
        Err(StoreError::KeyFile(KeyFileError::UnlockTokenMismatch))
    );

    assert!(!list_path(&profile.database).exists());
    assert_eq!(
        std::fs::read(locator_path(&profile.database, 0x10)).unwrap(),
        locator_before
    );
}

/// D11: a token of another kind (a real unlock of a T2 key file, for a
/// `windows-tpm` profile) lists nothing.
#[test]
fn a_token_of_another_kind_lists_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let files = KeyFiles::with_kdf_cost(&database, &PlatformFiles, test_cost::policy()).unwrap();
    let mut lock = ProfileLock::acquire(&database).unwrap();
    files
        .create(
            &mut lock,
            &hardware_key_file(),
            Some(&Locator::new(0x02, vec![0x01; 284]).unwrap()),
            &KeyProtectionCharter::mint(),
        )
        .unwrap();
    plant_t1_locator(&database, &t1_name(1));
    let locator_before = std::fs::read(locator_path(&database, 0x10)).unwrap();
    let (_, _, other_profile) = real_keys();

    assert_eq!(
        files.remove_other_locators(&mut lock, unlocked_kind_of(&other_profile)),
        Err(StoreError::KeyFile(KeyFileError::UnlockTokenMismatch))
    );

    assert!(!list_path(&database).exists());
    assert_eq!(
        std::fs::read(locator_path(&database, 0x10)).unwrap(),
        locator_before
    );
}

/// D12: the lock of another database lists nothing and does no file operation.
#[test]
fn a_lock_of_another_database_lists_nothing() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    let locator_before = std::fs::read(locator_path(&profile.database, 0x10)).unwrap();
    let other = profile.database.with_file_name("other.db");
    let mut lock_of_other = ProfileLock::acquire(&other).unwrap();
    let counting = CountingFiles::default();

    assert_eq!(
        KeyFiles::with_kdf_cost(&profile.database, &counting, test_cost::policy())
            .unwrap()
            .remove_other_locators(&mut lock_of_other, profile.token),
        Err(StoreError::KeyFile(KeyFileError::LockOfAnotherDatabase))
    );

    assert_eq!(counting.calls.get(), 0);
    assert!(!list_path(&profile.database).exists());
    assert_eq!(
        std::fs::read(locator_path(&profile.database, 0x10)).unwrap(),
        locator_before
    );
}

/// D13, the counting-source test of criterion 2: the listed stray is removed by
/// the next clean-up, the source asked once with the exact name, and the
/// `Deleted` answer retires the entry, so the list goes.
#[test]
fn the_listed_stray_is_removed_by_the_next_clean_up() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    profile.remove_strays(&PlatformFiles).unwrap();
    let keychain = MemoryKeychain::new(t1_name(9));

    let mut lock = ProfileLock::acquire(&profile.database).unwrap();
    let report = KeyFiles::with_kdf_cost(&profile.database, &PlatformFiles, test_cost::policy())
        .unwrap()
        .clean_up_attempts(&mut lock, &keychain, &KeyProtectionCharter::mint())
        .unwrap();

    assert_eq!(keychain.removed(), [t1_name(1)]);
    assert_eq!(report.retired, 1);
    assert!(!list_path(&profile.database).exists());
}

/// D14: a profile whose stray name is listed and not yet removed is not removed
/// (`KeyStoreNotReady`), so the name keeps its record.
#[test]
fn a_profile_with_a_listed_stray_is_not_removed() {
    let profile = T2Profile::new();
    plant_t1_locator(&profile.database, &t1_name(1));
    profile.remove_strays(&PlatformFiles).unwrap();

    let mut lock = ProfileLock::acquire(&profile.database).unwrap();
    assert_eq!(
        KeyFiles::with_kdf_cost(&profile.database, &PlatformFiles, test_cost::policy())
            .unwrap()
            .remove_profile(&mut lock, &MemoryKeychain::new(t1_name(1))),
        Err(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))
    );

    assert_eq!(listed(&profile.database), [(SUPERSEDED, t1_name(1))]);
    assert!(key_file_exists(&profile.database));
}

fn key_file_exists(database: &Path) -> bool {
    let mut name = database.as_os_str().to_owned();
    name.push(".rootkey");
    PathBuf::from(name).exists()
}
