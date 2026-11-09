// SPDX-License-Identifier: AGPL-3.0-only
//! The stored form of a session (ADR 0011 section 2.6, R1 and R2; session
//! persistence): one opaque record per device address, its provenance byte, and
//! the commit that never loses an update (PS-481 security review).
//!
//! # Layout of a record
//!
//! ```text
//! provenance (1) || device id (1) || device address name (129) || libsignal record
//! ```
//!
//! The provenance byte is the closed list of R2. The device id and the name are
//! the libsignal address (decision S2), held in the record because a label that
//! only the caller supplies cannot tell two devices apart (provenance rule of
//! the ADR): a record of the revoked holder of an id is refused under the new
//! holder. The rest is what libsignal's `SessionRecord::serialize` wrote, and
//! it must parse and serialize back to the same bytes, so one record has one
//! encoding.
//!
//! The record comes from the local `SQLCipher` database, not from the network,
//! so there is no size limit to check; every field has an exact length or is
//! re-encoded.
//!
//! # What counts as no record
//!
//! Import refuses ([`SessionRecordError::Refused`]) a record that is empty, has a
//! byte off the closed list, is too short for the address, names another address,
//! does not parse, is not canonical, has no current state, is below the session
//! floor (`floor`), or holds an identity key that is not the account's its addresses
//! name. All of these count as no record (R2). A store that cannot be read is a
//! different thing and is never turned into an empty answer ([`SessionStoreFailure`]).

use std::fmt::Write as _;
use std::sync::Arc;

use libsignal_protocol::{ProtocolAddress, SessionRecord, SessionStore};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::Session;
use super::binding::Initiation;
use super::provenance::{Provenance, SessionProvenance};
use crate::account::AccountId;
use crate::address::{device_address, device_key_hash, names_identity, protocol_address};
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::{CryptoError, internal};
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_records::device_list::RemoteDevice;
use crate::ready::run_ready;
use crate::registration_id::RegistrationId;

/// Length of the name of a device address: the hex of an `AccountId`, the
/// separator, the hex of the device part (`crate::address`).
const ADDRESS_NAME_BYTES: usize = 64 + 1 + 64;

/// What ends each part of a [`SessionRecordAddress`]: never a digit of a part, so
/// a part ends exactly there (`crate::address` uses the same one inside the name).
const ADDRESS_SEPARATOR: char = '.';

/// Length of the address field of a record: the device id and the name.
const ADDRESS_FIELD_BYTES: usize = 1 + ADDRESS_NAME_BYTES;

/// Why a record was not exported, imported, committed or confirmed. Carries no
/// record byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SessionRecordError {
    /// The import is refused, and the record counts as no record (ADR 0011
    /// section 2.6, R2; the list is in the documentation of this module).
    #[error("the session record is refused")]
    Refused,
    /// An account-only session has no provenance byte and is never exported
    /// (ADR 0011 section 2.6), and a session with no state has nothing to export.
    #[error("this session cannot be exported")]
    NotExportable,
    /// The verified `DeviceList` entry is not this session's remote device.
    #[error("the device is not the remote device of this session")]
    DeviceMismatch,
    /// The session has no state to confirm.
    #[error("the session has no state")]
    NoSessionState,
    /// The stored record is not the one this session was read from: something
    /// updated it. Nothing is written; the caller reads again and repeats.
    #[error("the stored session record changed")]
    CommitConflict,
    /// The store could not be read or written.
    #[error("the session store failed")]
    StoreFailed,
    /// A failure of the session itself.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// A session's record in its stored form: opaque, wiped on drop, with no way to
/// read it back here. No `Debug`, `Display`, `Clone`, `Serialize` or bytes
/// getter. The bytes leave only through [`Session::commit_record`] into
/// [`SessionRecordStore::write_record`].
pub struct ExportedSessionRecord {
    bytes: Zeroizing<Vec<u8>>,
}

impl ZeroizeOnDrop for ExportedSessionRecord {}

impl ExportedSessionRecord {
    /// The bytes a store read back, not checked yet:
    /// [`Session::import_record`] checks them.
    #[must_use]
    pub const fn from_stored_bytes(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self { bytes }
    }
}

/// The key of the one record of a device (ADR 0011 section 2.6, R1): a new key
/// under the same device id is a new address (decision S2). No `Debug`: it names
/// a contact's device.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionRecordAddress(String);

impl SessionRecordAddress {
    /// The address of the record of `device`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidDeviceId`] for a device id libsignal refuses.
    pub fn of(device: &RemoteDevice) -> Result<Self, CryptoError> {
        let address = device_address(device.account_id(), device.key(), device.device_id())?;
        Ok(Self::of_protocol_address(&address))
    }

    /// The text a store keeps as the primary key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn of_protocol_address(address: &ProtocolAddress) -> Self {
        Self(format!(
            "{}{ADDRESS_SEPARATOR}{}",
            address.name(),
            address.device_id()
        ))
    }
}

/// What every [`SessionRecordAddress`] of one device key starts with, under any
/// device id: the account and the key hash, in hex, and the separator (ADR 0011
/// section 2.6, merge list, point 6.5). The join of two lists keeps the lowest id per key, so
/// a key can hold rows under two ids, and a delete of one address misses a row.
///
/// It ends where the key part ends, so no part of a device id is in it (the
/// address of id 1 is a text prefix of the address of id 12). It only names rows:
/// nothing that opens or reads a session takes it, because a key read from a
/// revoked set must never become a session. No `Debug`: it names a contact's device.
pub struct SessionRecordKeyPrefix(String);

impl SessionRecordKeyPrefix {
    /// The prefix of the rows of `device_key` of `account`, through the one
    /// derivation of the device part of an address (`device_key_hash`).
    #[must_use]
    pub fn of(account: &AccountId, device_key: &DeviceAuthPublicKey) -> Self {
        let mut prefix = String::with_capacity(ADDRESS_NAME_BYTES + 1);
        for part in [account.as_bytes(), &device_key_hash(device_key)] {
            for byte in part {
                // Writing to a `String` cannot fail.
                let _ = write!(prefix, "{byte:02x}");
            }
            prefix.push(ADDRESS_SEPARATOR);
        }
        Self(prefix)
    }

    /// The text a store's range over its primary key starts at.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A read or a write of the session store failed; it says nothing else, so no
/// row or path can reach an error message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the session store failed")]
pub struct SessionStoreFailure;

/// The port of the sessions table: one row per [`SessionRecordAddress`].
///
/// A value that holds the open transaction of the store implements it, so the
/// read and the write of [`Session::commit_record`] run in one transaction with
/// whatever else the caller commits (ADR 0011 section 2.6, decrypt-then-bind list, step 6).
pub trait SessionRecordStore {
    /// The row of `address`. `Ok(None)` only when no row is stored; a failure to
    /// read (I/O, a busy or locked database, a decryption failure) is `Err`.
    ///
    /// # Errors
    ///
    /// [`SessionStoreFailure`] if the store cannot be read.
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure>;

    /// Replaces the row of `address` with `record`, which goes to `SQLCipher`
    /// and nowhere else.
    ///
    /// # Errors
    ///
    /// [`SessionStoreFailure`] if the store cannot be written.
    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure>;
}

/// The stored record a session descends from, read when it was imported or
/// written when it was last committed; `None` when no record was stored then.
/// The compare of [`Session::commit_record`] is against this.
///
/// The exact bytes, not a hash of them: a hash would be a new construction, and
/// the buffer is wiped on drop.
pub(super) struct StoredSnapshot(Option<Zeroizing<Vec<u8>>>);

impl StoredSnapshot {
    /// No record was stored.
    pub(super) const fn none() -> Self {
        Self(None)
    }

    /// A copy for a session opened on a copy of the record.
    pub(super) fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

/// A record that passed every check of the import.
struct ParsedRecord {
    provenance: Provenance,
    state: SessionRecord,
}

/// The address field of a record for `remote`, `None` for an address that is not
/// a device address (an account-only session).
fn address_field(remote: &ProtocolAddress) -> Option<[u8; ADDRESS_FIELD_BYTES]> {
    let name = remote.name().as_bytes();
    if name.len() != ADDRESS_NAME_BYTES {
        return None;
    }
    let mut field = [0_u8; ADDRESS_FIELD_BYTES];
    field[0] = u8::from(remote.device_id());
    field[1..].copy_from_slice(name);
    Some(field)
}

/// Every check of the import (the list is in the documentation of this module).
fn parse(
    bytes: &[u8],
    local: &ProtocolAddress,
    remote: &ProtocolAddress,
) -> Result<ParsedRecord, SessionRecordError> {
    let (byte, rest) = bytes.split_first().ok_or(SessionRecordError::Refused)?;
    let provenance = Provenance::from_record_byte(*byte).ok_or(SessionRecordError::Refused)?;
    let (address, serialized) = rest
        .split_at_checked(ADDRESS_FIELD_BYTES)
        .ok_or(SessionRecordError::Refused)?;
    if address_field(remote).is_none_or(|expected| expected != address) {
        return Err(SessionRecordError::Refused);
    }
    let state = SessionRecord::deserialize(serialized).map_err(|_| SessionRecordError::Refused)?;
    let again = Zeroizing::new(state.serialize().map_err(|_| SessionRecordError::Refused)?);
    if again.as_slice() != serialized {
        return Err(SessionRecordError::Refused);
    }
    check_identities(&state, local, remote).and_then(|()| super::floor::require(&state))?;
    Ok(ParsedRecord { provenance, state })
}

/// The record has a current state, and its two identity keys are canonical and
/// are the ones the two addresses name.
fn check_identities(
    state: &SessionRecord,
    local: &ProtocolAddress,
    remote: &ProtocolAddress,
) -> Result<(), SessionRecordError> {
    let local_key = state
        .local_identity_key_bytes()
        .map_err(|_| SessionRecordError::Refused)?;
    let remote_key = state
        .remote_identity_key_bytes()
        .map_err(|_| SessionRecordError::Refused)?
        .ok_or(SessionRecordError::Refused)?;
    for (address, key) in [(local, &local_key), (remote, &remote_key)] {
        let key =
            IdentityPublicKey::from_serialized(key).map_err(|_| SessionRecordError::Refused)?;
        if !names_identity(address, &key) {
            return Err(SessionRecordError::Refused);
        }
    }
    Ok(())
}

impl Session {
    /// This session's record, with its provenance byte, in its stored form.
    ///
    /// # Errors
    ///
    /// [`SessionRecordError::NotExportable`] for an account-only session (ADR
    /// 0011 section 2.6) or one with no state;
    /// [`SessionRecordError::Crypto`] if libsignal fails.
    pub fn export_record(&self) -> Result<ExportedSessionRecord, SessionRecordError> {
        // An account-only session has no provenance byte and is never exported
        // (ADR 0011 section 2.6, "Bypass paths"): its address has no device part,
        // so it stops here, and this is the only check that decides it.
        let address = address_field(&self.remote).ok_or(SessionRecordError::NotExportable)?;
        let record = run_ready(self.sessions.load_session(&self.remote))
            .map_err(SessionRecordError::Crypto)?
            .map_err(internal)?
            .ok_or(SessionRecordError::NotExportable)?;
        let serialized = Zeroizing::new(record.serialize().map_err(internal)?);
        // Allocated once at its final size, so no unwiped copy is left behind.
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            1 + ADDRESS_FIELD_BYTES + serialized.len(),
        ));
        bytes.push(self.provenance().byte());
        bytes.extend_from_slice(&address);
        bytes.extend_from_slice(&serialized);
        Ok(ExportedSessionRecord { bytes })
    }

    /// The session a stored record holds, for `remote`, the device whose row it
    /// was read from. It takes the record's provenance byte and can send and
    /// decrypt on its states. It never opens a `PreKeySignalMessage`: those go
    /// through `first_message::UnboundFirstMessage`, with this session as the
    /// held one.
    ///
    /// The identity of the remote device is not pinned here: the checks of the
    /// import held it against the address, and the identity store takes it again
    /// at the first use, under the same rule (`keys::store`).
    ///
    /// A `0x02` record may hold a state started here that was not answered yet,
    /// so it remembers `remote` as the responder of the binding (I1, I2); the
    /// current state is judged at every `session_binding`.
    ///
    /// # Errors
    ///
    /// [`SessionRecordError::Refused`] for a record that counts as no record;
    /// [`SessionRecordError::Crypto`] otherwise.
    pub fn import_record(
        own: &IdentityPrivateKey,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        remote: &RemoteDevice,
        record: ExportedSessionRecord,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SessionRecordError> {
        let own_account = AccountId::of(&own.public_key()?);
        let local = protocol_address(&own_account, own_device_id)?;
        let address = device_address(remote.account_id(), remote.key(), remote.device_id())?;
        let bytes = record.bytes;
        let parsed = parse(&bytes, &local, &address)?;
        let mut session = Self::empty(own, registration_id.get(), local, address, clock);
        run_ready(
            session
                .sessions
                .store_session(&session.remote, &parsed.state),
        )
        .map_err(SessionRecordError::Crypto)?
        .map_err(internal)?;
        if parsed.provenance.current() == SessionProvenance::SendReady {
            session.initiation = Some(Initiation {
                responder: remote.into(),
                own_account,
                own_device: own_device_id,
            });
        }
        session.provenance = parsed.provenance;
        session.stored_snapshot = StoredSnapshot(Some(bytes));
        Ok(session)
    }

    /// Writes this session's record to `store` if the stored record is still the
    /// one this session descends from (the compare-and-swap of ADR 0011 section
    /// 2.6 R1, PS-481 security review): the record read when the first message
    /// was opened, or none, when `bind` returned the session.
    ///
    /// A stored record that the import refuses counts as no record (R2), so a
    /// commit that expects none replaces it. A commit that finds anything else
    /// writes nothing, and the update that came first stays; the caller drops
    /// this session and opens the message again on what is stored now. `store`
    /// holds the caller's open transaction, so both steps are atomic there.
    ///
    /// # Errors
    ///
    /// [`SessionRecordError::CommitConflict`] when the stored record moved;
    /// [`SessionRecordError::StoreFailed`] if the store fails;
    /// [`SessionRecordError::NotExportable`] for a session
    /// [`Session::export_record`] refuses. The session is unchanged in each.
    pub fn commit_record(
        &mut self,
        store: &mut dyn SessionRecordStore,
    ) -> Result<(), SessionRecordError> {
        let replacement = self.export_record()?;
        let address = SessionRecordAddress::of_protocol_address(&self.remote);
        let stored = store
            .read_record(&address)
            .map_err(|_| SessionRecordError::StoreFailed)?;
        if !self.descends_from(stored.as_ref()) {
            return Err(SessionRecordError::CommitConflict);
        }
        store
            .write_record(&address, &replacement.bytes)
            .map_err(|_| SessionRecordError::StoreFailed)?;
        self.stored_snapshot = StoredSnapshot(Some(replacement.bytes));
        Ok(())
    }

    /// Whether `stored`, as the store holds it now, is the record this session
    /// descends from. A record the import refuses counts as no record (R2).
    fn descends_from(&self, stored: Option<&ExportedSessionRecord>) -> bool {
        let importable =
            stored.filter(|record| parse(&record.bytes, &self.local, &self.remote).is_ok());
        match (&self.stored_snapshot.0, importable) {
            (None, None) => true,
            (Some(snapshot), Some(record)) => {
                bool::from(snapshot.as_slice().ct_eq(record.bytes.as_slice()))
            }
            (None, Some(_)) | (Some(_), None) => false,
        }
    }
}

#[cfg(test)]
mod tests;
