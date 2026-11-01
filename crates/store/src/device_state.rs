// SPDX-License-Identifier: AGPL-3.0-only
//! What one device keeps about itself inside the database (spec §3.2): its
//! `registration_id`, created once and reused by every bundle and session, and
//! its device authentication key.
//!
//! One record, `device.state.v1`, holds both, so they are written together or
//! not at all (a single statement is atomic):
//!
//! ```text
//! wrapped device authentication key (61)   see `DeviceAuthKey::wrap`
//! registration_id (4, big endian)           in 1..=0x3FFC
//! ```
//!
//! The key goes in sealed under the root key, on top of the page encryption of
//! `SQLCipher`, and it is the only form in which it leaves the crypto type: there
//! is no plaintext exit. The registration id is public (it travels in every
//! bundle), so it is stored as is, and it is also part of the key's AAD: an
//! edited id makes the key fail to open instead of changing the device's
//! identity silently.
//!
//! [`DeviceState::load_or_create`] never replaces a record it cannot read: a
//! malformed or foreign record is an error, not a reason to draw a new
//! identity. The record is created with [`Database::put_if_absent`] and then
//! read back, so two processes or handles that both find the device without a
//! state still end with one identity: the first insert wins and the other
//! caller returns that stored state, not the one it drew (PS-389).
//!
//! [`DeviceState::store_new`] writes the same record for a key made elsewhere
//! (the permanent device key a new device offered in its linking reply,
//! PS-719), through the same sealing and insert path, and refuses to return a
//! stored state that is not the one it was given.

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_platform::clock::SystemClock;

use crate::database::Database;
use crate::error::StoreError;

/// The name of the record in the database.
const RECORD_NAME: &str = "device.state.v1";
/// Length of the registration id field.
const REGISTRATION_ID_LEN: usize = 4;

/// The state of this device: its registration id and its authentication key.
///
/// Holds a secret, so it has no `Debug`, `Clone` or `Serialize`; the key
/// zeroizes on drop.
pub struct DeviceState {
    registration_id: RegistrationId,
    auth_key: DeviceAuthKey,
}

impl DeviceState {
    /// The state of this device: read from the database, or created and
    /// written when the device has none yet.
    ///
    /// # Errors
    ///
    /// [`StoreError::DeviceStateMalformed`] for a record that does not parse,
    /// [`StoreError::DeviceStateVanished`] when a record inserted by a
    /// concurrent creator is gone again at the read-back,
    /// [`StoreError::Protection`] when the key does not open under
    /// `root_key` (another profile's root key, an edited record, a format
    /// version this build does not read), and [`StoreError::Sqlite`].
    pub fn load_or_create(database: &Database, root_key: &RootKey) -> Result<Self, StoreError> {
        match Self::load(database, root_key)? {
            Some(state) => Ok(state),
            None => Self::create(database, root_key),
        }
    }

    /// The state stored in the database, or `None` when the device has none.
    ///
    /// # Errors
    ///
    /// As [`DeviceState::load_or_create`].
    pub fn load(database: &Database, root_key: &RootKey) -> Result<Option<Self>, StoreError> {
        let Some(record) = database.get(RECORD_NAME)? else {
            return Ok(None);
        };
        // Version first, then length: a record of another version gets the
        // version error whatever its length (ADR 0012 AG3 and AG4).
        let (wrapped, registration_id) = record
            .split_at_checked(WrappedDeviceAuthKey::LEN)
            .unwrap_or((record.as_slice(), &[]));
        let wrapped = WrappedDeviceAuthKey::from_bytes(wrapped)?;
        let registration_id = <[u8; REGISTRATION_ID_LEN]>::try_from(registration_id)
            .map_err(|_| StoreError::DeviceStateMalformed)?;
        let registration_id = RegistrationId::new(u32::from_be_bytes(registration_id))
            .map_err(|_| StoreError::DeviceStateMalformed)?;
        let auth_key = DeviceAuthKey::open_sealed(root_key, &wrapped, registration_id)?;
        Ok(Some(Self {
            registration_id,
            auth_key,
        }))
    }

    /// Stores the state of a device whose key was made before the profile
    /// existed: the permanent device authentication key that the linking reply
    /// of a new device offered (ADR 0025 section 2.8.5, PS-711), with its
    /// `registration_id`. Returns the state read back from the database.
    ///
    /// The record has the layout of the one [`DeviceState::load_or_create`]
    /// writes and is written the same way: sealed by `DeviceAuthKey::wrap`,
    /// whose nonce is hedged with the client hedge key of `root_key` (ADR 0013
    /// row 23), and inserted with [`Database::put_if_absent`]. A stored state
    /// is never replaced: when the device already has the same key and id, the
    /// call returns it (a retried activation); when it has another, the call
    /// fails and the stored state stays, because the device must use exactly
    /// the key the reply offered.
    ///
    /// # Errors
    ///
    /// [`StoreError::DeviceStateMismatch`] when the device already has a state
    /// with another key or another registration id (nothing is written), and
    /// the errors of [`DeviceState::load_or_create`].
    pub fn store_new(
        database: &Database,
        root_key: &RootKey,
        auth_key: &DeviceAuthKey,
        registration_id: RegistrationId,
    ) -> Result<Self, StoreError> {
        let offered_key = auth_key.public_key()?;
        let stored = Self::insert_and_load(database, root_key, auth_key, registration_id)?;
        if stored.registration_id != registration_id || stored.auth_key.public_key()? != offered_key
        {
            return Err(StoreError::DeviceStateMismatch);
        }
        Ok(stored)
    }

    /// Draws a state and inserts it only if the record is still missing, then
    /// returns what is stored: the drawn state when this call won the insert,
    /// the winner's state otherwise (the drawn key is dropped and zeroized).
    fn create(database: &Database, root_key: &RootKey) -> Result<Self, StoreError> {
        let registration_id = RegistrationId::generate();
        // The profile is unlocked here, so the key is hedged with its `HK`
        // and the process context (ADR 0013 row 9; the wall clock only gives
        // the process start time, read once).
        let auth_key = DeviceAuthKey::generate_hedged(root_key, &SystemClock)?;
        Self::insert_and_load(database, root_key, &auth_key, registration_id)
    }

    /// Seals `auth_key` under `root_key` (the nonce hedged, ADR 0013 row 23),
    /// inserts the record only if it is still missing, and returns what is
    /// stored, which is another state when the record already existed.
    fn insert_and_load(
        database: &Database,
        root_key: &RootKey,
        auth_key: &DeviceAuthKey,
        registration_id: RegistrationId,
    ) -> Result<Self, StoreError> {
        let wrapped = auth_key.wrap(root_key, registration_id)?;
        let mut record = Vec::with_capacity(WrappedDeviceAuthKey::LEN + REGISTRATION_ID_LEN);
        record.extend_from_slice(&wrapped.to_bytes());
        record.extend_from_slice(&registration_id.get().to_be_bytes());
        database.put_if_absent(RECORD_NAME, &record)?;
        Self::load(database, root_key)?.ok_or(StoreError::DeviceStateVanished)
    }

    /// The registration id of this device: the same value for every bundle
    /// and every session.
    #[must_use]
    pub const fn registration_id(&self) -> RegistrationId {
        self.registration_id
    }

    /// The device authentication key.
    #[must_use]
    pub const fn auth_key(&self) -> &DeviceAuthKey {
        &self.auth_key
    }
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use pigeon_crypto::kdf::UnlockBudget;
    use pigeon_crypto::local_protection::database_key::{create_database_key, open_database_key};
    use pigeon_crypto::local_protection::{
        MonotonicClock, PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only,
    };
    use pigeon_crypto::password::Password;
    use pigeon_platform::memory::{MemInfo, MemoryProbe};

    use super::*;

    struct UnknownMemory;

    impl MemoryProbe for UnknownMemory {
        fn read(&self) -> Option<MemInfo> {
            None
        }
    }

    struct CountingClock(AtomicU64);

    impl MonotonicClock for CountingClock {
        fn now(&self) -> Duration {
            Duration::from_millis(self.0.fetch_add(1, Ordering::SeqCst))
        }
    }

    /// A real Argon2id root key (256 MiB), serialized across test processes
    /// with the lock file `pigeon-crypto`'s tests use (handbook "Toolchain").
    fn real_root_key() -> RootKey {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
            .expect("lock file");
        lock.lock().expect("lock");
        let password = Password::for_set("device state unit test password").expect("password");
        let (memory, clock, gate) = (
            UnknownMemory,
            CountingClock(AtomicU64::new(0)),
            UpgradeGate::new(),
        );
        let environment = UnlockEnvironment {
            password_rule: PasswordRule::Optional,
            memory: &memory,
            clock: &clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &gate,
        };
        create_password_only(&password, &environment)
            .expect("root key")
            .0
    }

    /// The lost-insert branch of `create`: another handle inserted the record
    /// after this caller found none. `create` must return the stored state
    /// and leave the record untouched, never the state it drew itself. The
    /// public tests cannot reach this branch, because their first `load`
    /// already finds the record (PS-389, PS-403).
    #[test]
    fn create_returns_the_stored_state_when_another_handle_inserted_first() {
        let root_key = real_root_key();
        let (database_key, wrapped) = create_database_key(&root_key).expect("database key");
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db");
        let first = Database::create(&path, &database_key).expect("create database");
        let second = Database::open(
            &path,
            &open_database_key(&root_key, &wrapped).expect("open database key"),
        )
        .expect("second handle");

        let winner = DeviceState::create(&first, &root_key).expect("winner");
        let stored_before = second.get(RECORD_NAME).expect("get").expect("record");

        // The loser skipped `load` (it saw no record) and goes straight to
        // `create`, which draws a fresh id and key and loses the insert.
        let loser = DeviceState::create(&second, &root_key).expect("loser");

        assert_eq!(loser.registration_id(), winner.registration_id());
        assert_eq!(
            loser.auth_key().public_key().expect("public key"),
            winner.auth_key().public_key().expect("public key")
        );
        let stored_after = first.get(RECORD_NAME).expect("get").expect("record");
        assert_eq!(*stored_after, *stored_before, "record not rewritten");
    }
}
