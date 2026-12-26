// SPDX-License-Identifier: AGPL-3.0-only
//! The members of a private network as its owner changes them, in a process of its own
//! beside the node or without one (ADR 0038 section 2.2, ADR 0039 section 2.3).
//!
//! An account enters by [`MemberRegister::add`] alone: its place, its `IdentityDoc`, its
//! `DeviceList` and the row for the running node are one transaction, so no half member
//! stays after a crash. The records go through the publications of the two stores, so
//! they are checked as a publish checks them.

use std::{path::Path, sync::Arc};

use pigeon_crypto::{error::RecordError, identity_records::AccountKeys, signature_gate::Slot};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, IdentityDoc, NetworkId, Signed};
use rusqlite::{Connection, Transaction, TransactionBehavior};

use super::{
    RecordPublishOutcome, RecordStoreError,
    bundle::BundlePurge,
    database::RecordDatabase,
    delete_guard,
    device_list::{
        self, DeviceListPublication, ListHeader, PendingList, PublishOutcome,
        SqliteDeviceListStore, StoredList, active_devices_in,
    },
    identity_doc::{self, PendingDocument, SqliteIdentityDocStore, admitted, stored_document},
    member_changes,
    members::reader::{accounts, lists_network},
    versioned::{Header, StoredRecord},
    write_path::{self, Decided, Publication},
};
use crate::directory::NodeGate;

/// Why a member was not added or removed. Nothing was stored, but for
/// [`Self::RevocationsTaken`] and [`Self::ListTaken`].
#[derive(Debug, thiserror::Error)]
pub enum MemberError {
    /// The two records name two accounts.
    #[error("the identity document and the device list are of two accounts")]
    TwoAccounts,
    /// The document does not list the network.
    #[error("the identity document does not list the network")]
    NetworkNotListed,
    /// Every place is taken.
    #[error("the network is full: it holds {most} accounts")]
    Full {
        /// The most accounts of a network.
        most: u64,
    },
    /// The document fails a check of a publish.
    #[error("the identity document is not valid")]
    Document(#[source] RecordError),
    /// The list fails a check of a publish.
    #[error("the device list is not valid")]
    DeviceList(#[source] RecordError),
    /// The network has a later document, or another one with this version.
    #[error("the network has version {current} of the identity document, and this one is older")]
    StaleDocument {
        /// The version that is stored.
        current: u64,
    },
    /// The network has a later list, or another one with this version.
    #[error("the network has version {current} of the device list, and this one is older")]
    StaleDeviceList {
        /// The version that is stored.
        current: u64,
    },
    /// The list brings a revoked device back.
    #[error("the device list has a device that was revoked")]
    RevokedDevice,
    /// A record is in a format below the one that is stored.
    #[error("a record is in an older format than the one in the network")]
    OlderFormat,
    /// The device list of a member is refused, and what it revokes was stored: a publish
    /// takes the revocations of a refused list too.
    #[error("only the revocations of its device list were stored")]
    RevocationsTaken(#[source] Box<Self>),
    /// The document of a member is older, and its device list was stored: a publish judges
    /// a list by the document that is stored.
    #[error("only its device list was stored")]
    ListTaken(#[source] Box<Self>),
    /// The account to remove holds no place and has no record.
    #[error("the network does not have this account")]
    UnknownAccount,
    /// The file failed.
    #[error("cannot use the directory records of the network")]
    Store(#[from] RecordStoreError),
}

/// An account that holds a place in the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    /// The account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// Whether its document still lists the network. One that does not has left: it keeps
    /// its place until it is removed.
    pub lists_network: bool,
    /// How many devices are active in its list.
    pub active_devices: usize,
}

/// The members of one private network, in its file.
pub struct MemberRegister {
    database: RecordDatabase,
    docs: Arc<SqliteIdentityDocStore>,
    lists: SqliteDeviceListStore,
    gate: NodeGate,
    network: NetworkId,
    most: u64,
}

impl std::fmt::Debug for MemberRegister {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemberRegister")
            .finish_non_exhaustive()
    }
}

impl MemberRegister {
    /// Opens the members of `network` in the file at `path`, which takes at most `most`
    /// accounts. `gate` is the one verification gate of this process.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened.
    pub fn open(
        path: &Path,
        network: NetworkId,
        most: usize,
        gate: NodeGate,
    ) -> Result<Self, RecordStoreError> {
        let docs = Arc::new(SqliteIdentityDocStore::open(path, gate.clone())?);
        // The intro queue of a revoked device is in another file, which the running node
        // counts in memory: the node deletes it when it looks for the change.
        let purge = Arc::new(BundlePurge);
        let lists = SqliteDeviceListStore::open(path, docs.clone(), purge, gate.clone())?;
        Ok(Self {
            database: RecordDatabase::open(path)?,
            docs,
            lists,
            gate,
            network,
            most: u64::try_from(most).unwrap_or(u64::MAX),
        })
    }

    /// Brings the account of `identity_doc` and `device_list` into the network, or gives a
    /// member these later records, and returns the account.
    ///
    /// # Errors
    /// [`MemberError`] naming what is refused. Nothing was stored, but for
    /// [`MemberError::RevocationsTaken`] and [`MemberError::ListTaken`].
    pub fn add(
        &self,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<[u8; ACCOUNT_ID_BYTES], MemberError> {
        let document = Signed::<IdentityDoc>::decode(identity_doc)
            .map_err(|error| MemberError::Document(error.into()))?;
        let list_header = device_list::peek_list(device_list).map_err(MemberError::DeviceList)?;
        let account_id = document.fields.account_id;
        if account_id != list_header.account_id {
            return Err(MemberError::TwoAccounts);
        }
        if !document.fields.network_ids.contains(&self.network) {
            return Err(MemberError::NetworkNotListed);
        }
        let entry = Entry {
            register: self,
            account_id,
            identity_doc,
            doc_header: identity_doc::peek(identity_doc).map_err(MemberError::Document)?,
            device_list,
            list_header,
        };
        write_path::publish(&self.database, &entry, &mut self.gate.slot())??;
        Ok(account_id)
    }

    /// Takes the account out of the network with every record it has there, and frees its
    /// place.
    ///
    /// # Errors
    /// [`MemberError::UnknownAccount`], or [`MemberError::Store`] when the file fails.
    pub fn remove(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Result<(), MemberError> {
        let mut writer = self.database.writer();
        let transaction = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(RecordStoreError::from)?;
        let held_a_place = admitted::is_counted(&transaction, account_id)?;
        let had_a_document = identity_doc::delete_records(&transaction, account_id)?;
        if !held_a_place && !had_a_document {
            return Err(MemberError::UnknownAccount);
        }
        delete_guard::with_deletes(&transaction, || admitted::free(&transaction, account_id))?;
        member_changes::record(&transaction, account_id)?;
        write_path::commit(transaction, None)?;
        Ok(())
    }

    /// Every account that holds a place, in ascending order, in one state of the file.
    ///
    /// # Errors
    /// [`MemberError::Store`] when the file fails or a row is not valid.
    pub fn list(&self) -> Result<Vec<Member>, MemberError> {
        let reader = self.database.reader();
        let transaction = reader
            .unchecked_transaction()
            .map_err(RecordStoreError::from)?;
        accounts(&transaction, usize::MAX)?
            .into_iter()
            .map(|account_id| {
                Ok(Member {
                    account_id,
                    lists_network: lists_network(&transaction, &account_id, &self.network)?,
                    active_devices: active_devices_in(&transaction, &account_id)?.len(),
                })
            })
            .collect()
    }
}

/// The two records of one account, as one write.
struct Entry<'received> {
    register: &'received MemberRegister,
    account_id: [u8; ACCOUNT_ID_BYTES],
    identity_doc: &'received [u8],
    doc_header: Header,
    device_list: &'received [u8],
    list_header: ListHeader,
}

/// What an entry stores.
enum Change {
    /// The account with its place; `None` for a record that the network has already.
    Records {
        keys: AccountKeys,
        document: Option<PendingDocument>,
        list: Option<PendingList>,
    },
    /// The list alone, or what it revokes, when the account holds a place: the list is
    /// refused, or the document is, as older than the version `stale_document`.
    ListAlone {
        keys: AccountKeys,
        list: PendingList,
        stale_document: Option<u64>,
    },
}

impl Entry<'_> {
    fn list<'keys>(&'keys self, keys: &'keys AccountKeys) -> DeviceListPublication<'keys> {
        DeviceListPublication::new(
            &self.register.lists,
            self.device_list,
            self.list_header,
            keys,
        )
    }
}

/// The refusal that a publish of the document would answer.
const fn document_refusal(outcome: RecordPublishOutcome) -> MemberError {
    match outcome {
        RecordPublishOutcome::Stale { current } => MemberError::StaleDocument { current },
        RecordPublishOutcome::FormatRefused => MemberError::OlderFormat,
        RecordPublishOutcome::Invalid(error) => MemberError::Document(error),
        RecordPublishOutcome::Accepted { .. }
        | RecordPublishOutcome::Identical { .. }
        | RecordPublishOutcome::UnknownAccount
        | RecordPublishOutcome::Refused(_) => {
            MemberError::Store(RecordStoreError::ImpossibleVerdict)
        }
    }
}

/// The refusal that a publish of the list would answer.
const fn list_refusal(outcome: PublishOutcome) -> MemberError {
    match outcome {
        PublishOutcome::Stale { current } => MemberError::StaleDeviceList { current },
        PublishOutcome::Conflict => MemberError::RevokedDevice,
        PublishOutcome::FormatRefused => MemberError::OlderFormat,
        PublishOutcome::Invalid(error) => MemberError::DeviceList(error),
        PublishOutcome::Accepted { .. }
        | PublishOutcome::Identical { .. }
        | PublishOutcome::UnknownAccount => MemberError::Store(RecordStoreError::ImpossibleVerdict),
    }
}

impl Publication for Entry<'_> {
    type Row = (Option<StoredRecord>, Option<StoredList>);
    type Change = Change;
    type Answer = Result<(), MemberError>;

    fn read(&self, connection: &Connection) -> Result<Self::Row, RecordStoreError> {
        Ok((
            stored_document(connection, &self.account_id)?,
            device_list::read_row(connection, &self.account_id)?,
        ))
    }

    fn decide(
        &self,
        (document, list): &Self::Row,
        slot: &mut Slot<'_>,
    ) -> Result<Decided<Change, Self::Answer>, RecordStoreError> {
        let publication = self
            .register
            .docs
            .publication(self.identity_doc, self.doc_header);
        let decided = publication.decide(document, slot)?;
        let (keys, document, stale_document) = match (decided, document) {
            (Decided::Write(pending), _) => (pending.keys().clone(), Some(pending), None),
            (Decided::Answer(RecordPublishOutcome::Identical { .. }), Some(stored)) => {
                let keys = SqliteIdentityDocStore::verify_stored(stored, &self.account_id, slot)?;
                (keys, None, None)
            }
            (Decided::Answer(RecordPublishOutcome::Stale { current }), Some(stored)) => {
                let keys = SqliteIdentityDocStore::verify_stored(stored, &self.account_id, slot)?;
                (keys, None, Some(current))
            }
            (Decided::Answer(outcome), _) => {
                return Ok(Decided::Answer(Err(document_refusal(outcome))));
            }
        };
        let list = self.list(&keys).decide(list, slot)?;
        if let Some(current) = stale_document {
            return Ok(match list {
                Decided::Answer(_) => Decided::Answer(Err(MemberError::StaleDocument { current })),
                Decided::Write(list) => Decided::Write(Change::ListAlone {
                    keys,
                    list,
                    stale_document,
                }),
            });
        }
        let list = match list {
            Decided::Answer(PublishOutcome::Identical { .. }) => None,
            Decided::Answer(outcome) => return Ok(Decided::Answer(Err(list_refusal(outcome)))),
            Decided::Write(list) if matches!(list.outcome(), PublishOutcome::Accepted { .. }) => {
                Some(list)
            }
            Decided::Write(list) => {
                return Ok(Decided::Write(Change::ListAlone {
                    keys,
                    list,
                    stale_document,
                }));
            }
        };
        Ok(Decided::Write(Change::Records {
            keys,
            document,
            list,
        }))
    }

    /// The place is judged under the write lock alone, so two accounts cannot both take
    /// the last one. The rows the decision used are compared by the write path.
    fn guard(&self, connection: &Connection) -> Result<Option<Self::Answer>, RecordStoreError> {
        let most = self.register.most;
        let refused = !admitted::is_counted(connection, &self.account_id)?
            && admitted::count(connection)? >= most;
        Ok(refused.then_some(Err(MemberError::Full { most })))
    }

    fn store(
        &self,
        transaction: &Transaction<'_>,
        (document, list): &Self::Row,
        change: &Change,
    ) -> Result<Self::Answer, RecordStoreError> {
        let answer = match change {
            Change::Records {
                keys,
                document: new_document,
                list: new_list,
            } => {
                if let Some(pending) = new_document {
                    let publication = self
                        .register
                        .docs
                        .publication(self.identity_doc, self.doc_header);
                    let _ = publication.store(transaction, document, pending)?;
                }
                admitted::record(transaction, &self.account_id)?;
                if let Some(pending) = new_list {
                    let _ = self.list(keys).store(transaction, list, pending)?;
                }
                Ok(())
            }
            Change::ListAlone {
                keys,
                list: pending,
                stale_document,
            } => {
                let refusal = stale_document.map_or_else(
                    || list_refusal(pending.outcome()),
                    |current| MemberError::StaleDocument { current },
                );
                if !admitted::is_counted(transaction, &self.account_id)? {
                    return Ok(Err(refusal));
                }
                let refusal = Box::new(refusal);
                Err(match self.list(keys).store(transaction, list, pending)? {
                    PublishOutcome::Accepted { .. } => MemberError::ListTaken(refusal),
                    _ => MemberError::RevocationsTaken(refusal),
                })
            }
        };
        member_changes::record(transaction, &self.account_id)?;
        Ok(answer)
    }
}

#[cfg(test)]
mod tests;
