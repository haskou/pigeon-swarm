// SPDX-License-Identifier: AGPL-3.0-only
//! The libsignal stores of one session behind private fields (ADR 0001 section
//! 2.9): the device address, the session store that writes only what the
//! session module's gate admits, and the three prekey stores.
//!
//! Each store implements libsignal's trait for the calls libsignal makes, and
//! offers the session module one-call methods that take and return Pigeon
//! types. The gate is the session module's rule (`session::floor`); this file
//! only applies it.

use std::borrow::Borrow;
use std::marker::PhantomData;
use std::ops::Deref;

use async_trait::async_trait;
use libsignal_protocol::{
    InMemKyberPreKeyStore, InMemPreKeyStore, InMemSessionStore, InMemSignedPreKeyStore,
    KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore,
    ProtocolAddress, PublicKey, SessionRecord, SessionStore, SignalProtocolError, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore,
};
use pigeon_crypto_base::device::DeviceId;

use super::ids::{OneTimePrekeyId, PrekeyTimestamp, SignedPrekeyId, libsignal_device_id};
use super::records::{pre_key_record, signed_pre_key_record};
use super::session_record::{SenderChain, SignalSessionRecord};
use super::signal_error::{map_protocol_error, session_below_floor};
use super::{CurvePrivateKey, CurvePublicKey, SIGNATURE_LEN};
#[cfg(test)]
use super::{KemPublicKey, KemSecretKey, ids::KyberPrekeyId, records::kyber_pre_key_record};
use crate::error::{CryptoError, internal};
use crate::ready::run_ready;

type Signal<T> = Result<T, SignalProtocolError>;

/// The libsignal address of one device: its name and device id. Public data,
/// but no `Debug`: it names a contact's device. Which name a device gets is
/// the address module's rule (`crate::address`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct SignalAddress(ProtocolAddress);

impl SignalAddress {
    /// The address named `name` of device `device`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidDeviceId`] if libsignal refuses the device id.
    pub(crate) fn new(name: String, device: DeviceId) -> Result<Self, CryptoError> {
        Ok(Self(ProtocolAddress::new(
            name,
            libsignal_device_id(device)?,
        )))
    }

    /// The name part of the address.
    pub(crate) fn name(&self) -> &str {
        self.0.name()
    }

    /// The device id part of the address.
    pub(crate) fn device_id(&self) -> u8 {
        u8::from(self.0.device_id())
    }
}

/// libsignal's address, for the libsignal calls of the adapter and for the
/// decrypt call of the session module (`session/decrypt.rs`), which names
/// libsignal itself. An address reaches no key.
impl Deref for SignalAddress {
    type Target = ProtocolAddress;

    fn deref(&self) -> &ProtocolAddress {
        &self.0
    }
}

/// Lets a map keyed by addresses answer the address a libsignal callback names.
impl Borrow<ProtocolAddress> for SignalAddress {
    fn borrow(&self) -> &ProtocolAddress {
        &self.0
    }
}

/// The rule a guarded session store applies before it writes a record.
pub(crate) trait RecordGate {
    /// Whether `record` may be written.
    fn admits(record: &impl SenderChain) -> bool;
}

/// libsignal's in-memory session store that writes only the records `G`
/// admits, whoever asks. No `Clone`: a store belongs to one session.
pub(crate) struct GuardedSessionStore<G>(InMemSessionStore, PhantomData<fn() -> G>);

impl<G: RecordGate> GuardedSessionStore<G> {
    /// An empty store.
    pub(crate) fn new() -> Self {
        Self(InMemSessionStore::new(), PhantomData)
    }

    /// The record stored for `address`, if any.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the store fails.
    pub(crate) fn load_record(
        &self,
        address: &SignalAddress,
    ) -> Result<Option<SignalSessionRecord>, CryptoError> {
        run_ready(self.load_session(address))?
            .map(|record| record.map(SignalSessionRecord))
            .map_err(internal)
    }

    /// Stores `record` for `address` through the gate.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if the gate refuses the record or the store
    /// fails; nothing is written then.
    pub(crate) fn store_record(
        &mut self,
        address: &SignalAddress,
        record: &SignalSessionRecord,
    ) -> Result<(), CryptoError> {
        run_ready(self.store_session(address, &record.0))?.map_err(internal)
    }
}

#[async_trait(?Send)]
impl<G: RecordGate> SessionStore for GuardedSessionStore<G> {
    async fn load_session(&self, address: &ProtocolAddress) -> Signal<Option<SessionRecord>> {
        self.0.load_session(address).await
    }

    /// Writes `record`, unless the gate refuses it: then nothing is written
    /// and the error is the one `map_protocol_error` reads as
    /// `CryptoError::SessionBelowFloor`.
    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Signal<()> {
        if !G::admits(record) {
            return Err(session_below_floor());
        }
        self.0.store_session(address, record).await
    }
}

/// The one-time prekeys a session answers a first message with.
#[derive(Default)]
pub(crate) struct SessionPreKeys(InMemPreKeyStore);

impl SessionPreKeys {
    /// Holds the one-time prekey `id` with the pair `public`/`private`. The
    /// record is built here and never leaves the adapter: it keeps the private
    /// key in a plain `Vec<u8>`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses a key or the store fails.
    pub(crate) fn save(
        &mut self,
        id: OneTimePrekeyId,
        public: &CurvePublicKey,
        private: &CurvePrivateKey,
    ) -> Result<(), CryptoError> {
        let record = pre_key_record(id, public, private)?;
        run_ready(self.save_pre_key(id.to_libsignal(), &record))?.map_err(internal)
    }

    /// Whether the store still holds the one-time prekey `id`: libsignal
    /// removes it when a first message spends it.
    ///
    /// # Errors
    ///
    /// The mapped libsignal error of any other failure.
    pub(crate) fn holds(&self, id: u32) -> Result<bool, CryptoError> {
        match run_ready(self.get_pre_key(id.into()))? {
            Ok(_) => Ok(true),
            Err(SignalProtocolError::InvalidPreKeyId) => Ok(false),
            Err(other) => Err(map_protocol_error(&other)),
        }
    }
}

#[async_trait(?Send)]
impl PreKeyStore for SessionPreKeys {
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
pub(crate) struct SessionSignedPreKeys(InMemSignedPreKeyStore);

impl SessionSignedPreKeys {
    /// Holds the signed prekey `id`, created at `created`, with the pair
    /// `public`/`private` and the identity key's `signature` over `public`. The
    /// record is built here and never leaves the adapter.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if libsignal refuses a key or the store fails.
    pub(crate) fn save(
        &mut self,
        id: SignedPrekeyId,
        created: PrekeyTimestamp,
        public: &CurvePublicKey,
        private: &CurvePrivateKey,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), CryptoError> {
        let record = signed_pre_key_record(id, created, public, private, signature)?;
        run_ready(self.save_signed_pre_key(id.to_libsignal(), &record))?.map_err(internal)
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for SessionSignedPreKeys {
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
/// `session::seen_base_key`.
#[derive(Default)]
pub(crate) struct SessionKyberPreKeys(InMemKyberPreKeyStore);

impl SessionKyberPreKeys {
    /// Holds the Kyber prekey `id` with its halves, for the test sessions that
    /// open a first message without the checked store.
    #[cfg(test)]
    pub(crate) fn save(
        &mut self,
        id: KyberPrekeyId,
        created: PrekeyTimestamp,
        public: &KemPublicKey,
        secret: &KemSecretKey,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), CryptoError> {
        let record = kyber_pre_key_record(id, created, public, secret, signature)?;
        run_ready(self.save_kyber_pre_key(id.to_libsignal(), &record))?.map_err(internal)
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for SessionKyberPreKeys {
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
