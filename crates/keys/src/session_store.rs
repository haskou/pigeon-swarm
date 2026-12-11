// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal stores of one session behind private fields (ADR 0001 section
//! 2.9): the device address, the session store that writes only records that
//! meet the session floor, and the three prekey stores.
//!
//! Each public store wraps a private type that implements libsignal's trait
//! for the calls libsignal makes, so no public type names a libsignal trait;
//! the public methods take and return Pigeon types. The floor is fixed here
//! ([`crate::session_record`]): there is no store that skips it and no gate a
//! caller supplies. The name form of an address (account part, separator,
//! device part) and the account rule over it live here too; which name a
//! device gets is `pigeon-crypto`'s choice.

use async_trait::async_trait;
use libsignal_protocol::{
    InMemKyberPreKeyStore, InMemPreKeyStore, InMemSessionStore, InMemSignedPreKeyStore,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore,
    ProtocolAddress, PublicKey, SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore,
};
use pigeon_crypto_base::device::DeviceId;
use rand09::CryptoRng;

use crate::curve::{CurvePrivateKey, CurvePublicKey, SIGNATURE_LEN};
use crate::error::{KeysError, internal};
#[cfg(any(test, feature = "test-support"))]
use crate::ids::KyberPrekeyId;
use crate::ids::{OneTimePrekeyId, PrekeyTimestamp, SignedPrekeyId, libsignal_device_id};
#[cfg(any(test, feature = "test-support"))]
use crate::kem::{KemPublicKey, KemSecretKey};
use crate::ready::run_ready;
#[cfg(any(test, feature = "test-support"))]
use crate::records::kyber_pre_key_record;
use crate::records::{pre_key_record, signed_pre_key_record};
use crate::session_record::{SignalSessionRecord, meets_floor};
use crate::signal_error::{map_protocol_error, session_below_floor};
use crate::store::LocalIdentityStore;

type Signal<T> = Result<T, SignalProtocolError>;

/// Separator between the parts of an address name (account part, device key
/// hash) and of a session record address; never a hex or decimal digit, so
/// each part ends exactly there (ADR 0011 section 2.6, S2).
pub const NAME_SEPARATOR: char = '.';

/// Length of the hex of a SHA-256 output: the account part and the device part
/// of an address name.
pub const SHA256_HEX_LEN: usize = 64;

/// Whether `text` is exactly 64 lower-case hex digits.
#[must_use]
pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == SHA256_HEX_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The libsignal address of one device: its name and device id. Public data,
/// but no `Debug`: it names a contact's device.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SignalAddress(ProtocolAddress);

impl SignalAddress {
    /// The address named `name` of device `device`.
    ///
    /// # Errors
    ///
    /// [`KeysError::InvalidDeviceId`] if libsignal refuses the device id.
    pub fn new(name: String, device: DeviceId) -> Result<Self, KeysError> {
        Ok(Self(ProtocolAddress::new(
            name,
            libsignal_device_id(device)?,
        )))
    }

    /// The name part of the address.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.name()
    }

    /// The device id part of the address.
    #[must_use]
    pub fn device_id(&self) -> u8 {
        u8::from(self.0.device_id())
    }

    /// Whether `self` and `other` are two well-formed addresses of one account
    /// (or of one linking temporary identity): the account parts of both
    /// names are equal. The identity store moves a verified key only between
    /// such addresses. Structure only: it says nothing about which key may be
    /// trusted there.
    #[must_use]
    pub fn same_account_as(&self, other: &Self) -> bool {
        account_part(self.name()).is_some_and(|account| account_part(other.name()) == Some(account))
    }

    /// libsignal's address, for the libsignal calls of the adapter.
    pub(crate) const fn as_libsignal(&self) -> &ProtocolAddress {
        &self.0
    }
}

/// The account part of `name` when it has one of the two forms: the 64-digit
/// lower-case hex of an id, alone or followed by the separator and a 64-digit
/// lower-case hex device part.
fn account_part(name: &str) -> Option<&str> {
    let (account, device_part) = match name.split_once(NAME_SEPARATOR) {
        Some((account, device_part)) => (account, Some(device_part)),
        None => (name, None),
    };
    let well_formed = is_sha256_hex(account) && device_part.is_none_or(is_sha256_hex);
    well_formed.then_some(account)
}

/// libsignal's in-memory session store that writes only the records that meet
/// the session floor, whoever asks. No `Clone`: a store belongs to one
/// session.
pub struct GuardedSessionStore(FloorGated);

/// The libsignal side of [`GuardedSessionStore`].
struct FloorGated(InMemSessionStore);

impl GuardedSessionStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self(FloorGated(InMemSessionStore::new()))
    }

    /// The record stored for `address`, if any.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if the store fails.
    pub fn load_record(
        &self,
        address: &SignalAddress,
    ) -> Result<Option<SignalSessionRecord>, KeysError> {
        run_ready(self.0.load_session(address.as_libsignal()))?
            .map(|record| record.map(SignalSessionRecord))
            .map_err(internal)
    }

    /// Stores `record` for `address` through the floor.
    ///
    /// # Errors
    ///
    /// [`KeysError::SessionBelowFloor`] if the floor refuses the record,
    /// [`KeysError::Internal`] if the store fails; nothing is written then.
    pub fn store_record(
        &mut self,
        address: &SignalAddress,
        record: &SignalSessionRecord,
    ) -> Result<(), KeysError> {
        run_ready(self.0.store_session(address.as_libsignal(), &record.0))?
            .map_err(|error| map_protocol_error(&error))
    }

    /// libsignal's store, for the libsignal calls of the adapter.
    pub(crate) fn as_libsignal(&mut self) -> &mut dyn SessionStore {
        &mut self.0
    }
}

impl Default for GuardedSessionStore {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait(?Send)]
impl SessionStore for FloorGated {
    async fn load_session(&self, address: &ProtocolAddress) -> Signal<Option<SessionRecord>> {
        self.0.load_session(address).await
    }

    /// Writes `record`, unless it is below the floor: then nothing is written
    /// and the error is the one `map_protocol_error` reads as
    /// `KeysError::SessionBelowFloor`.
    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Signal<()> {
        if !meets_floor(record) {
            return Err(session_below_floor());
        }
        self.0.store_session(address, record).await
    }
}

/// The one-time prekeys a session answers a first message with.
#[derive(Default)]
pub struct SessionPreKeys(OneTimeRecords);

/// The libsignal side of [`SessionPreKeys`].
#[derive(Default)]
struct OneTimeRecords(InMemPreKeyStore);

impl SessionPreKeys {
    /// Holds the one-time prekey `id` with the pair `public`/`private`. The
    /// record is built here and never leaves the adapter: it keeps the private
    /// key in a plain `Vec<u8>`.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal refuses a key or the store fails.
    pub fn save(
        &mut self,
        id: OneTimePrekeyId,
        public: &CurvePublicKey,
        private: &CurvePrivateKey,
    ) -> Result<(), KeysError> {
        let record = pre_key_record(id, public, private)?;
        run_ready(self.0.save_pre_key(id.to_libsignal(), &record))?.map_err(internal)
    }

    /// Whether the store still holds the one-time prekey `id`: libsignal
    /// removes it when a first message spends it.
    ///
    /// # Errors
    ///
    /// The mapped libsignal error of any other failure.
    pub fn holds(&self, id: u32) -> Result<bool, KeysError> {
        match run_ready(self.0.get_pre_key(id.into()))? {
            Ok(_) => Ok(true),
            Err(SignalProtocolError::InvalidPreKeyId) => Ok(false),
            Err(other) => Err(map_protocol_error(&other)),
        }
    }

    /// The record held under `id`, for tests.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record(&self, id: u32) -> Option<PreKeyRecord> {
        run_ready(self.0.get_pre_key(id.into())).ok()?.ok()
    }

    /// libsignal's store, for the libsignal calls of the adapter.
    pub(crate) fn as_libsignal(&mut self) -> &mut dyn PreKeyStore {
        &mut self.0
    }
}

#[async_trait(?Send)]
impl PreKeyStore for OneTimeRecords {
    async fn get_pre_key(&self, id: PreKeyId) -> Signal<PreKeyRecord> {
        self.0.get_pre_key(id).await
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> Signal<()> {
        self.0.save_pre_key(id, record).await
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> Signal<()> {
        self.0.remove_pre_key(id).await
    }
}

/// The signed prekeys a session answers a first message with.
#[derive(Default)]
pub struct SessionSignedPreKeys(SignedRecords);

/// The libsignal side of [`SessionSignedPreKeys`].
#[derive(Default)]
struct SignedRecords(InMemSignedPreKeyStore);

impl SessionSignedPreKeys {
    /// Holds the signed prekey `id`, created at `created`, with the pair
    /// `public`/`private` and the identity key's `signature` over `public`. The
    /// record is built here and never leaves the adapter.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal refuses a key or the store fails.
    pub fn save(
        &mut self,
        id: SignedPrekeyId,
        created: PrekeyTimestamp,
        public: &CurvePublicKey,
        private: &CurvePrivateKey,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), KeysError> {
        let record = signed_pre_key_record(id, created, public, private, signature)?;
        run_ready(self.0.save_signed_pre_key(id.to_libsignal(), &record))?.map_err(internal)
    }

    /// The record held under `id`, for tests.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record(&self, id: u32) -> Option<SignedPreKeyRecord> {
        run_ready(self.0.get_signed_pre_key(id.into())).ok()?.ok()
    }

    /// libsignal's store, for the libsignal calls of the adapter.
    pub(crate) fn as_libsignal(&self) -> &dyn SignedPreKeyStore {
        &self.0
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for SignedRecords {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Signal<SignedPreKeyRecord> {
        self.0.get_signed_pre_key(id).await
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Signal<()> {
        self.0.save_signed_pre_key(id, record).await
    }
}

/// The Kyber prekey store of a session's own decrypt. Empty in every product
/// session: a first message opens only through the checked store of
/// [`crate::kyber_store`].
#[derive(Default)]
pub struct SessionKyberPreKeys(KyberRecords);

/// The libsignal side of [`SessionKyberPreKeys`].
#[derive(Default)]
struct KyberRecords(InMemKyberPreKeyStore);

impl SessionKyberPreKeys {
    /// Holds the Kyber prekey `id` with its halves, for the test sessions that
    /// open a first message without the checked store.
    ///
    /// # Errors
    ///
    /// [`KeysError::Internal`] if libsignal refuses a key or the store fails.
    #[cfg(any(test, feature = "test-support"))]
    pub fn save(
        &mut self,
        id: KyberPrekeyId,
        created: PrekeyTimestamp,
        public: &KemPublicKey,
        secret: &KemSecretKey,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), KeysError> {
        let record = kyber_pre_key_record(id, created, public, secret, signature)?;
        run_ready(self.0.save_kyber_pre_key(id.to_libsignal(), &record))?.map_err(internal)
    }

    /// libsignal's store, for the libsignal calls of the adapter.
    pub(crate) fn as_libsignal(&mut self) -> &mut dyn KyberPreKeyStore {
        &mut self.0
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for KyberRecords {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Signal<KyberPreKeyRecord> {
        self.0.get_kyber_pre_key(id).await
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Signal<()> {
        self.0.save_kyber_pre_key(id, record).await
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        signed: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Signal<()> {
        self.0.mark_kyber_pre_key_used(id, signed, base_key).await
    }
}

/// The stores of one session, borrowed for one libsignal call: both
/// addresses, the floor-gated session store, the identity store, the prekey
/// stores and the caller's draw path (ADR 0013 section 3.5). Built by the session of `pigeon-crypto` from its own fields;
/// its session store is always a [`GuardedSessionStore`], so every call that
/// takes it writes only records that meet the floor.
pub struct SessionStores<'a> {
    /// This device's address.
    pub local: &'a SignalAddress,
    /// The remote device's address.
    pub remote: &'a SignalAddress,
    /// The floor-gated session store.
    pub sessions: &'a mut GuardedSessionStore,
    /// The identity store with the expected remote key.
    pub identity: &'a mut LocalIdentityStore,
    /// The one-time prekeys.
    pub pre_keys: &'a mut SessionPreKeys,
    /// The signed prekeys.
    pub signed_pre_keys: &'a SessionSignedPreKeys,
    /// The session's own Kyber prekeys.
    pub kyber_pre_keys: &'a mut SessionKyberPreKeys,
    /// The caller's one draw path; the adapter draws nothing itself.
    pub rng: &'a mut dyn CryptoRng,
}
