// SPDX-License-Identifier: AGPL-3.0-only
//! The stored form of a session (ADR 0011 section 2.6, R1 and R2): one opaque
//! record per device address, its provenance byte, and the commit that never
//! loses an update. Layout: provenance (1), device id (1), device address name
//! (129), libsignal record.
//!
//! The device id and the name are held in the record (decision S2), so a record
//! of the revoked holder of an id is refused under the new holder. The
//! libsignal part must parse and serialize back to the same bytes, so one
//! record has one encoding. Import refuses ([`SessionRecordError::Refused`]) an
//! empty, off-list, short, misaddressed, unparsable, non-canonical or stateless
//! record, one below the session `floor`, and one whose local or remote
//! identity key is not the verified one (byte equality, never a hash against an
//! address); all count as no record (R2). A store that cannot be read is never
//! an empty answer ([`SessionStoreFailure`]). Notes: ADR 0011 section 2.6.8,
//! `session/record.rs`.

use std::sync::Arc;

use libsignal_protocol::{ProtocolAddress, SessionStore};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use self::import::{ExpectedIdentities, parse};
use super::Session;
use super::binding::Initiation;
use super::peer::{SessionPeer, own_account};
use super::provenance::SessionProvenance;
use crate::account::AccountId;
use crate::address::{
    NAME_SEPARATOR, SHA256_HEX_LEN, device_address, device_address_name, is_sha256_hex,
    protocol_address,
};
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::{CryptoError, internal};
use crate::hex;
use crate::identity::IdentityPrivateKey;
use crate::identity_records::AccountKeys;
use crate::identity_records::device_list::RemoteDevice;
use crate::ready::run_ready;
use crate::registration_id::RegistrationId;

/// Length of the name of a device address: the hex of an `AccountId`, the
/// separator, the hex of the device part (`crate::address`).
const ADDRESS_NAME_BYTES: usize = SHA256_HEX_LEN + 1 + SHA256_HEX_LEN;

/// Length of a [`SessionRecordKeyPrefix`]: the name of a device address and the
/// separator that ends the key part.
const KEY_PREFIX_BYTES: usize = ADDRESS_NAME_BYTES + 1;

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
            "{}{NAME_SEPARATOR}{}",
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
    /// derivation of the name of a device address (`device_address_name`).
    #[must_use]
    pub fn of(account: &AccountId, device_key: &DeviceAuthPublicKey) -> Self {
        Self(format!(
            "{}{NAME_SEPARATOR}",
            device_address_name(account.as_bytes(), device_key)
        ))
    }

    /// The text a store's range over its primary key starts at.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The key part of the stored address of a session row, read from the text of
/// the address: the account part and the key prefix, both as text.
///
/// It is not a [`SessionRecordKeyPrefix`] and aims no delete: it only tells a
/// store which accounts and keys its rows name, in the format this module
/// writes (`<account hex>.<key hash hex>.<device id>`). The device id is not
/// read, so the answer is the same for every row a [`SessionRecordKeyPrefix`]
/// range reaches.
pub struct StoredAddressKey<'address> {
    key_prefix: &'address str,
}

impl<'address> StoredAddressKey<'address> {
    /// The key part of `address`, the text after the table's own name prefix, or
    /// `None` when it does not start with two canonical 64-digit lower-case hex
    /// parts, each ended by the separator. Whatever follows is the device id.
    #[must_use]
    pub fn parse(address: &'address str) -> Option<Self> {
        let key_prefix = address.get(..KEY_PREFIX_BYTES)?;
        let (account, key_hash) = key_prefix
            .strip_suffix(NAME_SEPARATOR)?
            .split_once(NAME_SEPARATOR)?;
        (is_sha256_hex(account) && is_sha256_hex(key_hash)).then_some(Self { key_prefix })
    }

    /// The account part of this address.
    #[must_use]
    pub fn account_part(&self) -> &'address str {
        self.key_prefix.get(..SHA256_HEX_LEN).unwrap_or_default()
    }

    /// The text of the [`SessionRecordKeyPrefix`] of this address's account and
    /// key, with its ending separator.
    #[must_use]
    pub const fn key_prefix(&self) -> &'address str {
        self.key_prefix
    }
}

impl StoredAddressKey<'_> {
    /// The account part of every address of `account`: its identifier in hex.
    #[must_use]
    pub fn account_part_of(account: &AccountId) -> String {
        hex::encode(account.as_bytes())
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
    /// was read from, with its account's verified identity key. It takes the
    /// record's provenance byte and can send and decrypt on its states. It never
    /// opens a `PreKeySignalMessage`: those go through
    /// `first_message::UnboundFirstMessage`, with this session as the held one.
    ///
    /// `own_keys` are this account's keys (`RecordSigner::new` over the own seed
    /// pair). The record's local identity must be their classical key and its
    /// remote identity the key of `remote`; the identity store then trusts that
    /// key alone at the device's address (`keys::store`).
    ///
    /// A `0x02` record may hold a state started here that was not answered yet,
    /// so it remembers `remote` as the responder of the binding (I1, I2); the
    /// current state is judged at every `session_binding`.
    ///
    /// # Errors
    ///
    /// [`SessionRecordError::Refused`] for a record that counts as no record;
    /// [`SessionRecordError::Crypto`] with [`CryptoError::UnpairedIdentityKeys`]
    /// if `own_keys` are not the keys of `own`, and otherwise.
    pub fn import_record(
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        remote: &SessionPeer,
        record: ExportedSessionRecord,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SessionRecordError> {
        let own_account = own_account(own, own_keys)?;
        let local = protocol_address(&own_account, own_device_id)?;
        let address = remote.address()?;
        let bytes = record.bytes;
        let expected = ExpectedIdentities {
            local: own_keys.identity_public_key(),
            remote: remote.identity_key(),
        };
        let parsed = parse(&bytes, &address, expected)?;
        let mut session = Self::empty(
            own,
            registration_id.get(),
            local,
            address,
            *remote.identity_key(),
            clock,
        );
        run_ready(
            session
                .sessions
                .store_session(&session.remote, &parsed.state),
        )
        .map_err(SessionRecordError::Crypto)?
        .map_err(internal)?;
        if parsed.provenance.current() == SessionProvenance::SendReady {
            session.initiation = Some(Initiation {
                responder: remote.device().into(),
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
    /// 2.6 R1): the record read when the first message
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
    /// descends from. A record the import refuses counts as no record (R2),
    /// under the identity keys this session holds.
    fn descends_from(&self, stored: Option<&ExportedSessionRecord>) -> bool {
        let local = self.identity.local_public_key();
        let expected = match (&local, self.identity.expected_key(&self.remote)) {
            (Ok(local), Some(remote)) => Some(ExpectedIdentities { local, remote }),
            _ => None,
        };
        let importable = stored.filter(|record| {
            expected.is_some_and(|expected| parse(&record.bytes, &self.remote, expected).is_ok())
        });
        match (&self.stored_snapshot.0, importable) {
            (None, None) => true,
            (Some(snapshot), Some(record)) => {
                bool::from(snapshot.as_slice().ct_eq(record.bytes.as_slice()))
            }
            (None, Some(_)) | (Some(_), None) => false,
        }
    }
}

mod import;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod stored_address_key_tests {
    use super::*;
    use crate::mothers;

    /// The account of test mother A: oracle row `vector1.account_id` of
    /// `tests/vectors/account_id_v2.txt`.
    const ACCOUNT_A_HEX: &str = "6db3fbae3505b94f3bdf3b918903b22553dc7a04de2e8daa9273a18de667aaef";

    fn account() -> AccountId {
        *mothers::account_keys_a()
            .expect("account keys")
            .account_id()
    }

    /// The 64 digits of the key part of a real key, from the prefix that the
    /// account and the key make.
    fn key_part() -> String {
        let prefix = SessionRecordKeyPrefix::of(&account(), &mothers::device_auth_public_key());
        let (_, rest) = prefix.as_str().split_once('.').expect("two parts");
        rest.strip_suffix('.')
            .expect("ends in the separator")
            .into()
    }

    fn address(account_part: &str, key_part: &str, rest: &str) -> String {
        format!("{account_part}.{key_part}.{rest}")
    }

    #[test]
    fn the_account_part_of_an_account_is_its_id_in_hex() {
        assert_eq!(StoredAddressKey::account_part_of(&account()), ACCOUNT_A_HEX);
    }

    #[test]
    fn the_key_of_an_address_is_the_prefix_the_account_and_key_make_under_any_id() {
        let key = mothers::device_auth_public_key();
        let prefix = SessionRecordKeyPrefix::of(&account(), &key);
        for id in ["1", "12", "127"] {
            let text = format!("{}{id}", prefix.as_str());
            let parsed = StoredAddressKey::parse(&text).expect("a canonical address");
            assert_eq!(parsed.key_prefix(), prefix.as_str(), "id {id}");
            assert_eq!(parsed.account_part(), ACCOUNT_A_HEX, "id {id}");
        }
    }

    /// A name that a range of the prefix reaches holds the key, whatever
    /// follows the key part, so the held view and the delete never disagree.
    #[test]
    fn an_address_that_ends_after_the_key_part_still_holds_the_key() {
        let text = address(ACCOUNT_A_HEX, &key_part(), "");
        let parsed = StoredAddressKey::parse(&text).expect("the key part is canonical");
        assert_eq!(parsed.key_prefix(), text);
    }

    #[test]
    fn an_address_without_two_canonical_parts_holds_no_key() {
        let (account_part, key_part) = (ACCOUNT_A_HEX.to_owned(), key_part());
        let cases = [
            ("empty", String::new()),
            ("the account part alone", account_part.clone()),
            (
                "the account part and its separator",
                format!("{account_part}."),
            ),
            ("one separator only", format!("{account_part}.{key_part}")),
            (
                "another byte ends the key part",
                format!("{account_part}.{key_part}x"),
            ),
            (
                "an upper case account part",
                address(&account_part.to_ascii_uppercase(), &key_part, "1"),
            ),
            (
                "an upper case key part",
                address(&account_part, &key_part.to_ascii_uppercase(), "1"),
            ),
            (
                "a non-hex digit in the account part",
                address(&format!("g{}", &account_part[1..]), &key_part, "1"),
            ),
            (
                "a non-hex digit in the key part",
                address(&account_part, &format!("g{}", &key_part[1..]), "1"),
            ),
            (
                "an account part of 63 digits",
                address(&account_part[1..], &key_part, "1"),
            ),
            (
                "an account part of 65 digits",
                address(&format!("0{account_part}"), &key_part, "1"),
            ),
            (
                "a key part of 63 digits",
                address(&account_part, &key_part[1..], "1"),
            ),
            (
                "a key part of 65 digits",
                address(&account_part, &format!("{key_part}0"), "1"),
            ),
            (
                "a separator inside the key part",
                address(
                    &account_part,
                    &format!("{}.{}", &key_part[..32], &key_part[33..]),
                    "1",
                ),
            ),
            (
                "a character that crosses the end of the key part",
                format!("{account_part}.{}\u{20ac}", &key_part[..63]),
            ),
        ];
        for (name, text) in cases {
            assert!(StoredAddressKey::parse(&text).is_none(), "{name}");
        }
    }
}
