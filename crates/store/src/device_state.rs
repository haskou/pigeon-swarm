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
//! identity. One process owns a profile at a time (the profile lock of the
//! client), so reading and then writing needs no further lock.

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use pigeon_crypto::registration_id::RegistrationId;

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
        let auth_key = DeviceAuthKey::open(root_key, &wrapped, registration_id)?;
        Ok(Some(Self {
            registration_id,
            auth_key,
        }))
    }

    fn create(database: &Database, root_key: &RootKey) -> Result<Self, StoreError> {
        let registration_id = RegistrationId::generate();
        let auth_key = DeviceAuthKey::generate()?;
        let wrapped = auth_key.wrap(root_key, registration_id)?;
        let mut record = Vec::with_capacity(WrappedDeviceAuthKey::LEN + REGISTRATION_ID_LEN);
        record.extend_from_slice(&wrapped.to_bytes());
        record.extend_from_slice(&registration_id.get().to_be_bytes());
        database.put(RECORD_NAME, &record)?;
        Ok(Self {
            registration_id,
            auth_key,
        })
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
