// SPDX-License-Identifier: AGPL-3.0-only
//! The write decision of the `IdentityDoc` store: one received document seen
//! through [`Publication`] (see [`write_path`](crate::records::write_path)).
//! It decides whether the document is accepted, refused or invalid, judges the
//! admission of a first document again under the write lock, its place and the
//! quota included, and names the row to store.

use std::num::NonZeroU64;

use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::identity_doc::{VerifiedIdentityDoc, account_of_doc};
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::{IdentityDoc, Signed};
use rusqlite::{Connection, Transaction};

use super::SqliteIdentityDocStore;
use crate::records::identity_doc::admission::is_full;
use crate::records::identity_doc::{
    AdmissionRefusal, NetworkAdmission, admitted, peek, refusal_before_a_signature,
};
use crate::records::members::Refresh;
use crate::records::verification_gate::refused_or_busy;
use crate::records::versioned::{
    self, FloorVerdict, Header, RecordPublishOutcome, RecordTable, StoredRecord, check_floor,
};
use crate::records::write_path::{Decided, Publication};
use crate::records::{RecordFormat, RecordStoreError};

/// A decision to store: the keys that were verified, the version and the format.
#[derive(Debug)]
pub(in crate::records) struct Pending {
    keys: AccountKeys,
    version: u64,
    format: RecordFormat,
}

impl Pending {
    /// The keys of the document that was verified.
    pub(in crate::records) const fn keys(&self) -> &AccountKeys {
        &self.keys
    }
}

/// One received document.
pub(in crate::records) struct IdentityDocPublication<'received> {
    pub(super) store: &'received SqliteIdentityDocStore,
    pub(super) record: &'received [u8],
    pub(super) header: Header,
    /// The policy for a first document, when a client submitted it; `None` for a
    /// record that was admitted elsewhere (replication, a bridge).
    pub(super) admission: Option<&'received NetworkAdmission>,
}

/// `QUOTA_EXCEEDED` when `admitted` identities already fill `max_identities`.
fn over_quota(admitted: u64, max_identities: NonZeroU64) -> Option<RecordPublishOutcome> {
    is_full(admitted, max_identities).then_some(RecordPublishOutcome::Refused(
        AdmissionRefusal::QuotaExceeded,
    ))
}

impl IdentityDocPublication<'_> {
    /// The cheap refusals of a first document that a client submitted, before
    /// any signature is checked: the admission policy, and the quota as the count
    /// stands on `connection`. [`Publication::decide`] asks it before the lock and
    /// [`Publication::guard`] under it. The place is the one of the account that
    /// the document claims; its keys are not checked yet.
    fn refusal_of_a_first_document(
        &self,
        connection: &Connection,
    ) -> Result<Option<RecordPublishOutcome>, RecordStoreError> {
        let Some(admission) = self.admission else {
            return Ok(None);
        };
        let listed = match Signed::<IdentityDoc>::decode(self.record) {
            Ok(signed) => signed.fields.network_ids,
            Err(error) => return Ok(Some(RecordPublishOutcome::Invalid(error.into()))),
        };
        let holds_a_place = admitted::is_counted(connection, &self.header.account_id)?;
        match admission.judge_document(holds_a_place, &listed) {
            Ok(Some(max_identities)) => {
                Ok(over_quota(admitted::count(connection)?, max_identities))
            }
            // A place already held (by a handle record) is not taken again.
            Ok(None) => Ok(None),
            Err(refusal) => Ok(Some(RecordPublishOutcome::Refused(refusal))),
        }
    }
}

/// The ML-DSA key pinned by the stored document, decoded from its bytes (not
/// verified: [`SqliteIdentityDocStore::verify_stored`] does that, after the
/// received document). A row that does not decode fails closed.
fn pinned_post_quantum_key(stored: &StoredRecord) -> Result<IdentityPqPublicKey, RecordStoreError> {
    let fields = Signed::<IdentityDoc>::decode(&stored.record)
        .map_err(|_| RecordStoreError::CorruptRecord)?
        .fields;
    IdentityPqPublicKey::from_bytes(fields.identity_pq_public_key.as_slice())
        .map_err(|_| RecordStoreError::CorruptRecord)
}

impl Publication for IdentityDocPublication<'_> {
    type Row = Option<StoredRecord>;
    type Change = Pending;
    type Answer = RecordPublishOutcome;

    fn read(&self, connection: &Connection) -> Result<Self::Row, RecordStoreError> {
        versioned::read(
            connection,
            RecordTable::IdentityDoc,
            &self.header.account_id,
            peek,
        )
    }

    fn decide(
        &self,
        row: &Self::Row,
        slot: &mut Slot<'_>,
    ) -> Result<Decided<Pending, RecordPublishOutcome>, RecordStoreError> {
        let format = match check_floor(row.as_ref(), self.record, self.header) {
            FloorVerdict::Settled(outcome) => return Ok(Decided::Answer(outcome)),
            FloorVerdict::Above(format) => format,
        };
        if row.is_none()
            && let Some(refusal) =
                self.refusal_of_a_first_document(&self.store.database.reader())?
        {
            return Ok(Decided::Answer(refusal));
        }
        // The account the document's two keys name: a lookup key, not a proof.
        // `refusal_before_a_signature` refuses a document that names another
        // one, and the verifier recomputes it before any signature (spec
        // section 3.13.7, ADR 0014 section 2.5).
        let account = match account_of_doc(self.record) {
            Ok(account) => account,
            Err(error) => return Ok(Decided::Answer(RecordPublishOutcome::Invalid(error))),
        };
        // What needs no signature is refused before any is spent, the one that
        // verifies the stored document included (see `refusal_before_a_signature`).
        let stored_record = row.as_ref().map(|stored| stored.record.as_slice());
        if let Some(error) = refusal_before_a_signature(self.record, &account, stored_record) {
            return Ok(Decided::Answer(RecordPublishOutcome::Invalid(error)));
        }
        // The received document is verified first, against the ML-DSA key that
        // the stored bytes pin (decoded from the row the decision is made on,
        // not from the cache, which a removal can empty at any time). A forged
        // classical signature therefore stops at the first check and never
        // costs the ML-DSA check of the stored document, which anyone could
        // otherwise make the node run under a permit on every request.
        let pinned_pq = match row {
            Some(stored) => Some(pinned_post_quantum_key(stored)?),
            None => None,
        };
        let verified = match VerifiedIdentityDoc::verify_gated(
            self.record,
            &account,
            pinned_pq.as_ref(),
            None,
            slot,
        ) {
            Ok(verified) => verified,
            Err(gated) => {
                let error = refused_or_busy(gated)?;
                return Ok(Decided::Answer(RecordPublishOutcome::Invalid(error)));
            }
        };
        // Then the stored document, so the write stays fail closed on a stored
        // row that does not verify. Both verifications of this request share
        // the one slot: one permit, never a second wait while the first is held.
        if let Some(stored) = row {
            let _ = SqliteIdentityDocStore::verify_stored(stored, &self.header.account_id, slot)?;
        }
        Ok(Decided::Write(Pending {
            keys: verified.keys().clone(),
            version: verified.version(),
            format,
        }))
    }

    fn guard(
        &self,
        connection: &Connection,
    ) -> Result<Option<RecordPublishOutcome>, RecordStoreError> {
        // The decision used the row, and the write path compares that row with
        // the one under the lock: there are no keys from elsewhere to re-check.
        // What it cannot know is the places: other first documents take them, and
        // the account can lose its own. A first document is judged again here,
        // under the write lock, so two of them cannot both take the last place
        // and none enters a closed node on a place that is gone.
        if admitted::has_document(connection, &self.header.account_id)? {
            return Ok(None);
        }
        self.refusal_of_a_first_document(connection)
    }

    fn store(
        &self,
        transaction: &Transaction<'_>,
        row: &Self::Row,
        pending: &Pending,
    ) -> Result<RecordPublishOutcome, RecordStoreError> {
        versioned::write(
            transaction,
            RecordTable::IdentityDoc,
            &self.header.account_id,
            self.record,
            pending.format,
        )?;
        // `row` is the row under the lock: none means this document is the first
        // of the account, and a client's first document takes a place.
        if row.is_none() && self.admission.is_some() {
            admitted::record(transaction, &self.header.account_id)?;
        }
        Ok(RecordPublishOutcome::Accepted {
            version: pending.version,
        })
    }

    fn member(&self) -> Option<Refresh<'_>> {
        let members = self.store.members.as_ref()?;
        Some(members.refresh(&self.header.account_id))
    }

    fn committed(&self, pending: &Pending) {
        self.store.remember(pending.keys.clone(), None);
    }
}
