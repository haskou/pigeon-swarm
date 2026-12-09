// SPDX-License-Identifier: AGPL-3.0-only
//! [`HeldSessions`] over the sessions table (ADR 0011 section 2.6, R2): the
//! lookup a store-backed receiver hands to `UnboundFirstMessage::open`.
//!
//! Each device's row is read and imported once, so the open and the bind see the
//! same snapshot, and a lookup can return a reference: the imported sessions sit
//! in an append-only chain that only grows while this value lives (no `unsafe`,
//! no arena).

use std::cell::OnceCell;
use std::sync::Arc;

use super::Session;
use super::first_message::HeldSessions;
use super::peer::SessionPeer;
use super::record::{SessionRecordAddress, SessionRecordError, SessionRecordStore};
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::error::CryptoError;
use crate::identity::IdentityPrivateKey;
use crate::identity_records::AccountKeys;
use crate::keys::session_store::SignalAddress;
use crate::registration_id::RegistrationId;

/// One imported row and the rest of the chain.
#[derive(Default)]
struct LoadedRows {
    row: OnceCell<(SignalAddress, Option<Session>)>,
    rest: OnceCell<Box<Self>>,
}

/// The sessions a store holds for this device, for one open and bind of a first
/// message. No `Debug`, `Clone` or `Serialize`: it holds sessions.
pub struct StoredSessions<'a> {
    own: &'a IdentityPrivateKey,
    own_keys: &'a AccountKeys,
    own_device_id: DeviceId,
    registration_id: RegistrationId,
    store: &'a dyn SessionRecordStore,
    clock: Arc<dyn Clock>,
    loaded: LoadedRows,
}

impl<'a> StoredSessions<'a> {
    /// The sessions of `store`, imported under this device's keys on first use
    /// (`own_keys` are this account's keys, as `Session::import_record` takes
    /// them).
    #[must_use]
    pub fn new(
        own: &'a IdentityPrivateKey,
        own_keys: &'a AccountKeys,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        store: &'a dyn SessionRecordStore,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            own,
            own_keys,
            own_device_id,
            registration_id,
            store,
            clock,
            loaded: LoadedRows::default(),
        }
    }

    /// Reads and imports the row of the device of `peer`: `Ok(None)` when no row is stored
    /// or the import refuses it, and `Err` for everything else.
    fn load(&self, peer: &SessionPeer) -> Result<Option<Session>, CryptoError> {
        let Some(record) = self
            .store
            .read_record(&SessionRecordAddress::of(peer.device())?)
            .map_err(|_| CryptoError::SessionStoreFailed)?
        else {
            return Ok(None);
        };
        match Session::import_record(
            self.own,
            self.own_keys,
            self.own_device_id,
            self.registration_id,
            peer,
            record,
            Arc::clone(&self.clock),
        ) {
            Ok(session) => Ok(Some(session)),
            Err(SessionRecordError::Refused) => Ok(None),
            Err(SessionRecordError::Crypto(error)) => Err(error),
            Err(_) => Err(CryptoError::Internal),
        }
    }
}

impl HeldSessions for StoredSessions<'_> {
    fn held_session(&self, peer: &SessionPeer) -> Result<Option<&Session>, CryptoError> {
        let address = peer.address()?;
        let mut rows = &self.loaded;
        loop {
            match rows.row.get() {
                Some((held, session)) if *held == address => return Ok(session.as_ref()),
                Some(_) => rows = rows.rest.get_or_init(Box::default),
                None => {
                    let session = self.load(peer)?;
                    let (_, session) = rows.row.get_or_init(|| (address, session));
                    return Ok(session.as_ref());
                }
            }
        }
    }
}
