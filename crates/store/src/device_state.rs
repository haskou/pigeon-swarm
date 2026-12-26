// SPDX-License-Identifier: AGPL-3.0-only
//! What one device keeps about itself inside the database (spec §3.2): its `registration_id`,
//! created once and reused by every bundle and session, and its device authentication key.
//!
//! One record, `device.state.v1`, holds both so they are written together or not at all: the
//! wrapped device key (61 bytes, `DeviceAuthKey::wrap`) and the `registration_id` (4 bytes big
//! endian, in `1..=0x3FFC`). The key goes in sealed under the root key and that is the only form in
//! which it leaves the crypto type. The registration id is public, so it is stored as is, and it is
//! part of the key's AAD: an edited id makes the key fail to open.
//! [`DeviceState::load_or_create`] never replaces a record it cannot read: a malformed or foreign
//! record is an error, not a reason to draw a new identity. The record is created with
//! [`Database::put_if_absent`] and read back, so two handles that race end with one identity: the
//! first insert wins. [`DeviceState::store_new`] writes the same record for a key made elsewhere
//! and refuses to return a stored state that is not the one it was given. Notes: ADR 0001 section
//! 2.7.3, `device_state.rs`.
//!
//! The key never leaves this module: a caller gets its public half and the typed signatures below,
//! each over the statement of one purpose, never over bytes of its choice (ADR 0028 section
//! 2.5.5). The refusals of a removed device and of another account stay with the caller that
//! holds the profile.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_core::account::{Account, BatchSigner, SigningDevice};
use pigeon_core::error::CoreError;
use pigeon_core::frame::FrameError;
use pigeon_core::outbound::SendingDevice;
use pigeon_core::registration::{FirstRecords, first_records};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::creation::CreationWitness;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::device_bundle::sign_device_bundle;
use pigeon_crypto::error::{CryptoError, DirectoryError};
use pigeon_crypto::identity_records::{AccountKeys, device_list::VerifiedDeviceList};
use pigeon_crypto::intro_confirm_proof::IntroConfirmProof;
use pigeon_crypto::intro_notify_proof::IntroNotifySubscribe;
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::device_key_wrap::WrappedDeviceAuthKey;
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_crypto::network_access_proof::{AccessConnection, NetworkAccessProofError};
use pigeon_crypto::prekeys::PublicBundle;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::linking::error::ProvisioningError;
use pigeon_crypto::session::linking::initiator::{PendingProvisioning, ProvisioningSession};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_proto::directory::{DeviceBundle, ProveAccess};
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_v1::IntroBlobNames;

use crate::database::Database;
use crate::error::{IdentityError, StoreError};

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
    /// [`IdentityError::DeviceStateMalformed`] for a record that does not parse,
    /// [`IdentityError::DeviceStateVanished`] when a record inserted by a
    /// concurrent creator is gone again at the read-back,
    /// [`StoreError::Protection`] when the key does not open under
    /// `root_key` (another profile's root key, an edited record, a format
    /// version this build does not read), and [`StoreError::BackendFault`].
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
            .map_err(|_| StoreError::Identity(IdentityError::DeviceStateMalformed))?;
        let registration_id = RegistrationId::new(u32::from_be_bytes(registration_id))
            .map_err(|_| StoreError::Identity(IdentityError::DeviceStateMalformed))?;
        let auth_key = DeviceAuthKey::open_sealed(root_key, &wrapped, registration_id)?;
        Ok(Some(Self {
            registration_id,
            auth_key,
        }))
    }

    /// Stores the state of a device whose key was made before the profile
    /// existed: the permanent device authentication key that the linking reply
    /// of a new device offered (ADR 0025 section 2.8.5), with its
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
    /// [`IdentityError::DeviceStateMismatch`] when the device already has a state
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
            return Err(StoreError::Identity(IdentityError::DeviceStateMismatch));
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
        Self::load(database, root_key)?
            .ok_or(StoreError::Identity(IdentityError::DeviceStateVanished))
    }

    /// The registration id of this device: the same value for every bundle
    /// and every session.
    #[must_use]
    pub const fn registration_id(&self) -> RegistrationId {
        self.registration_id
    }

    /// The device authentication key: read only inside this crate.
    pub(crate) const fn auth_key(&self) -> &DeviceAuthKey {
        &self.auth_key
    }

    /// The device authentication key, for the tests that play this device
    /// with its own key; with `test-support`, which a product never enables
    /// (ADR 0004 section 9, ADR 0028 section 2.5.5).
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn auth_key_for_tests(&self) -> &DeviceAuthKey {
        self.auth_key()
    }

    /// The public half of the authentication key: a public datum.
    ///
    /// # Errors
    /// [`CryptoError`] when the derived key is not canonical.
    pub fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> {
        self.auth_key().public_key()
    }

    /// The device bundle `public` signed at `version` for the account of
    /// `keys`, as `sign_device_bundle` does.
    ///
    /// # Errors
    /// The errors of `sign_device_bundle`.
    pub fn device_bundle(
        &self,
        keys: &AccountKeys,
        version: u64,
        public: &PublicBundle,
    ) -> Result<DeviceBundle, DirectoryError> {
        sign_device_bundle(self.auth_key(), keys, version, public)
    }

    /// The first records of `account`, spending `creation`, as `first_records`
    /// of `pigeon-core` makes them.
    ///
    /// # Errors
    /// The errors of `first_records`.
    pub fn first_records(
        &self,
        account: &Account,
        networks: Vec<NetworkId>,
        clock: &dyn Clock,
        creation: CreationWitness,
    ) -> Result<FirstRecords, CoreError> {
        first_records(account, self.auth_key(), networks, clock, creation)
    }

    /// The signing device of `account` with this key, for the bundle of a
    /// recovered account.
    ///
    /// # Errors
    /// The errors of `Account::signing_device`.
    pub fn account_signing_device<'a>(
        &'a self,
        account: &'a Account,
    ) -> Result<SigningDevice<'a>, CoreError> {
        account.signing_device(self.auth_key())
    }

    /// The signing device `device_id` of the account of `seed` with this key
    /// and registration id, for the bundle of a device being linked.
    ///
    /// # Errors
    /// The errors of `SigningDevice::new`.
    pub fn seed_signing_device<'a>(
        &'a self,
        seed: &'a Seed,
        device_id: DeviceId,
    ) -> Result<SigningDevice<'a>, CoreError> {
        SigningDevice::new(seed, self.auth_key(), device_id, self.registration_id)
    }

    /// The signer of the prekey batches of the device `device_id` of
    /// `account_id` with this key.
    #[must_use]
    pub const fn batch_signer<'a>(
        &'a self,
        account_id: &'a AccountId,
        device_id: DeviceId,
    ) -> BatchSigner<'a> {
        BatchSigner::new(account_id, self.auth_key(), device_id)
    }

    /// This device as the sender of a conversation, with the own records it
    /// hands out: `own_devices` is the verified form of `device_list`.
    ///
    /// # Errors
    /// The errors of `SendingDevice::new`.
    pub fn sending_device<'a>(
        &'a self,
        own_devices: &'a VerifiedDeviceList,
        identity_doc: &'a [u8],
        device_list: &'a [u8],
    ) -> Result<SendingDevice<'a>, FrameError> {
        SendingDevice::new(self.auth_key(), own_devices, identity_doc, device_list)
    }

    /// Binds the provisioning of `session` with this key, which `own_devices`
    /// must list as active.
    ///
    /// # Errors
    /// The errors of `ProvisioningSession::bind`.
    pub fn bind_provisioning<'session>(
        &self,
        session: &'session mut ProvisioningSession,
        own_devices: &VerifiedDeviceList,
    ) -> Result<PendingProvisioning<'session>, ProvisioningError> {
        session.bind(self.auth_key(), own_devices)
    }

    /// The proof of a read of the own intro queue of `account_id` and
    /// `device_id`, over the peer id of the node and its nonce.
    ///
    /// # Errors
    /// The errors of `IntroReadProof::sign`.
    pub fn intro_read_proof(
        &self,
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<IntroReadProof, MailboxProofError> {
        IntroReadProof::sign(self.auth_key(), node_peer_id, account_id, device_id, nonce)
    }

    /// The proof of `account_id` and `device_id` on `connection`, over the nonce of the
    /// node (ADR 0039 section 2.1).
    ///
    /// # Errors
    /// The errors of `AccessConnection::sign`.
    pub fn network_access_proof(
        &self,
        connection: &AccessConnection<'_>,
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<ProveAccess, NetworkAccessProofError> {
        connection.sign(self.auth_key(), account_id, device_id, nonce)
    }

    /// The subscribe of the notify stream of the own intro queue of
    /// `account_id` and `device_id`, over the peer id of the node and its
    /// nonce.
    ///
    /// # Errors
    /// The errors of `IntroNotifySubscribe::sign`.
    pub fn intro_notify_subscribe(
        &self,
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
    ) -> Result<IntroNotifySubscribe, MailboxProofError> {
        IntroNotifySubscribe::sign(self.auth_key(), node_peer_id, account_id, device_id, nonce)
    }

    /// The proof of a confirm of `names` of the own intro queue of
    /// `account_id` and `device_id`, over the peer id of the node and its
    /// nonce.
    ///
    /// # Errors
    /// The errors of `IntroConfirmProof::sign`.
    pub fn intro_confirm_proof(
        &self,
        node_peer_id: &[u8],
        account_id: &AccountId,
        device_id: DeviceId,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
    ) -> Result<IntroConfirmProof, MailboxProofError> {
        IntroConfirmProof::sign(
            self.auth_key(),
            node_peer_id,
            account_id,
            device_id,
            nonce,
            names,
        )
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::local_protection::database_key::open_database_key;

    use super::*;
    use crate::test_fixture::real_keys;

    /// The two fields of the state are the registration id and the key: a
    /// field added, or another type for the key, fails to build here (holder
    /// H2 of ADR 0028 section 2.5.5).
    const _: fn(DeviceState) -> (RegistrationId, DeviceAuthKey) =
        |DeviceState {
             registration_id,
             auth_key,
         }| (registration_id, auth_key);

    /// The lost-insert branch of `create`: another handle inserted the record
    /// after this caller found none. `create` must return the stored state
    /// and leave the record untouched, never the state it drew itself. The
    /// public tests cannot reach this branch, because their first `load`
    /// already finds the record.
    #[test]
    fn create_returns_the_stored_state_when_another_handle_inserted_first() {
        let (root_key, database_key, wrapped) = real_keys("device state unit test password");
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
