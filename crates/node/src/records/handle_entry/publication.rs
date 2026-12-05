// SPDX-License-Identifier: AGPL-3.0-only
//! The decision of one published handle record, seen through [`Publication`]
//! (see [`write_path`](crate::records::write_path)): the checks that need no
//! signature, then both signatures behind the gate, then the store.
//!
//! The order is the one of spec 3.6.4 step 8 and after: the record is checked
//! without a signature when the publication is built; against what the node
//! holds, a byte-equal record, an older version and an older `published_at` (unless
//! the held one is later than the clock plus the skew) are settled with no
//! signature; a record under a key where the account holds
//! nothing must fit (the network, the slots of the key, the per-account bound,
//! the identity limit of an unknown account); only a record that passed all of
//! it is verified. [`Publication::guard`] decides the same rules again inside the
//! write transaction, so a count that other writers moved cannot be overrun.

use std::cell::Cell;
use std::slice;

use pigeon_crypto::handle::index_key::HandleIndexKey;
use pigeon_crypto::identity_records::handle_entry::{
    HandleEntryContext, HandleEntryError, PendingHandleEntry, VerifiedHandleEntry,
};
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::{Connection, Transaction};

use super::outcome::{not_admitted, refused};
use super::rows::{self, Held, SlotKey};
use super::write::{self, HandleChange};
use super::{HandlePublish, HandlePublishOutcome, SqliteHandleStore};
use crate::records::RecordStoreError;
use crate::records::identity_doc::admission::is_full;
use crate::records::identity_doc::admitted;
use crate::records::verification_gate::refused_or_busy;
use crate::records::write_path::{Decided, Publication};

/// What the store holds that a decision depends on, read together so that the
/// write path can tell whether it changed between the decision and the lock.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Standing {
    /// The live record of the account under the key.
    held: Option<Held>,
    /// Live accounts under the key.
    live_under_key: usize,
    /// Live records of the account in the network.
    live_for_account: usize,
    /// Encoded bytes of the handle records of the network, expired rows that are
    /// not purged yet included.
    network_bytes: u64,
    /// The number of identities that entered through this node, read only for
    /// an account the node does not know yet: such an account takes a place.
    admitted: Option<u64>,
}

/// One published record whose steps 1 to 8 without a store passed.
pub(super) struct HandlePublication<'received> {
    store: &'received SqliteHandleStore,
    request: &'received HandlePublish<'received>,
    now: u64,
    account_id: [u8; ACCOUNT_ID_BYTES],
    version: u64,
    published_at: u64,
    /// The checked entry, taken by the first decision that reaches the
    /// signatures. A decision made again under the write lock checks the bytes
    /// again.
    pending: Cell<Option<PendingHandleEntry>>,
}

impl<'received> HandlePublication<'received> {
    /// Checks `request` without a signature and keeps what the decision needs.
    ///
    /// # Errors
    /// The [`HandleEntryError`] of the first step that fails.
    pub(super) fn of(
        store: &'received SqliteHandleStore,
        request: &'received HandlePublish<'received>,
        now: u64,
    ) -> Result<Self, HandleEntryError> {
        let pending = check_entry(store, request, now)?;
        Ok(Self {
            store,
            request,
            now,
            account_id: *pending.account_id().as_bytes(),
            version: pending.version(),
            published_at: pending.published_at(),
            pending: Cell::new(Some(pending)),
        })
    }

    /// The entry checked without a signature: the one kept by [`Self::of`], or a
    /// new check of the same bytes.
    pub(super) fn pending(&self) -> Result<PendingHandleEntry, HandleEntryError> {
        match self.pending.take() {
            Some(pending) => Ok(pending),
            None => check_entry(self.store, self.request, self.now),
        }
    }

    fn slot(&self) -> SlotKey<'_> {
        SlotKey {
            network_id: self.request.network_id.as_bytes(),
            kind: self.request.index_kind,
            index_key: &self.request.index_key,
        }
    }

    fn slots_of_the_key(&self) -> usize {
        self.store
            .config
            .limits()
            .accounts_per_key(self.request.index_kind)
            .get()
    }

    /// The refusals and answers that need no signature, from `standing`. The one
    /// place these rules live: [`Publication::decide`] and
    /// [`Publication::guard`] both call it.
    fn settle_without_signature(&self, standing: &Standing) -> Option<HandlePublishOutcome> {
        let Some(held) = &standing.held else {
            return self.refusal_for_a_new_slot(standing);
        };
        if held.record == self.request.record {
            return Some(HandlePublishOutcome::AlreadyHeld {
                version: held.version,
            });
        }
        if self.version <= held.version {
            return Some(HandlePublishOutcome::Stale {
                current: held.version,
            });
        }
        // A held time later than this node's clock plus its skew was taken while a clock was
        // wrong and refuses no lower time; the higher version still has to win (spec 3.6.4
        // step 8). A replacement under the same key adds nothing to any count, so it is never
        // refused for room.
        let held_time = self
            .store
            .config
            .rules()
            .usable_published_at(held.published_at, self.now);
        (self.published_at < held_time).then_some(HandlePublishOutcome::Stale {
            current: held.version,
        })
    }

    /// A record under a key where the account holds nothing yet: the node must
    /// take the network and the account, and have room.
    fn refusal_for_a_new_slot(&self, standing: &Standing) -> Option<HandlePublishOutcome> {
        let max_identities = match self
            .store
            .admission
            .judge_document(slice::from_ref(self.request.network_id))
        {
            Ok(max_identities) => max_identities,
            Err(refusal) => return Some(not_admitted(refusal)),
        };
        if standing.live_under_key >= self.slots_of_the_key() {
            return Some(HandlePublishOutcome::KeyFull);
        }
        if standing.live_for_account >= self.store.config.limits().records_per_account().get() {
            return Some(HandlePublishOutcome::AccountCapReached);
        }
        let share = self.store.config.limits().share_bytes();
        if standing
            .network_bytes
            .saturating_add(self.request.record.len() as u64)
            > share
        {
            return Some(HandlePublishOutcome::ShareFull);
        }
        match standing.admitted {
            Some(admitted) if is_full(admitted, max_identities) => {
                Some(HandlePublishOutcome::IdentityLimitReached)
            }
            Some(_) | None => None,
        }
    }
}

/// Steps 1 to 8 of the refusal order that need no store and no signature.
fn check_entry(
    store: &SqliteHandleStore,
    request: &HandlePublish<'_>,
    now: u64,
) -> Result<PendingHandleEntry, HandleEntryError> {
    let key = HandleIndexKey::received(request.index_kind, request.index_key);
    let context = HandleEntryContext {
        network_id: request.network_id,
        received_under: &key,
        now,
    };
    PendingHandleEntry::check(request.record, store.config.rules(), &context)
}

impl Publication for HandlePublication<'_> {
    type Row = Standing;
    type Change = VerifiedHandleEntry;
    type Answer = HandlePublishOutcome;

    fn read(&self, connection: &Connection) -> Result<Standing, RecordStoreError> {
        let cutoff = rows::cutoff(self.now);
        let slot = self.slot();
        let known = admitted::is_counted(connection, &self.account_id)?
            || admitted::has_document(connection, &self.account_id)?;
        Ok(Standing {
            held: rows::held(connection, &slot, &self.account_id, cutoff)?,
            live_under_key: rows::live_under_key(connection, &slot, cutoff)?,
            live_for_account: rows::live_for_account(
                connection,
                slot.network_id,
                &self.account_id,
                cutoff,
            )?,
            network_bytes: rows::network_bytes(connection, slot.network_id)?,
            admitted: if known {
                None
            } else {
                Some(admitted::count(connection)?)
            },
        })
    }

    fn decide(
        &self,
        row: &Standing,
        slot: &mut Slot<'_>,
    ) -> Result<Decided<VerifiedHandleEntry, HandlePublishOutcome>, RecordStoreError> {
        if let Some(answer) = self.settle_without_signature(row) {
            return Ok(Decided::Answer(answer));
        }
        let pending = match self.pending() {
            Ok(pending) => pending,
            Err(error) => return Ok(Decided::Answer(refused(error))),
        };
        Ok(match pending.verify_signatures_gated(slot) {
            Ok(verified) => Decided::Write(verified),
            Err(gated) => Decided::Answer(refused(refused_or_busy(gated)?)),
        })
    }

    fn guard(
        &self,
        connection: &Connection,
    ) -> Result<Option<HandlePublishOutcome>, RecordStoreError> {
        Ok(self.settle_without_signature(&self.read(connection)?))
    }

    fn store(
        &self,
        transaction: &Transaction<'_>,
        row: &Standing,
        verified: &VerifiedHandleEntry,
    ) -> Result<HandlePublishOutcome, RecordStoreError> {
        write::apply(
            transaction,
            HandleChange::Put {
                entry: verified,
                cutoff: rows::cutoff(self.now),
            },
        )?;
        if row.admitted.is_some() {
            admitted::record(transaction, &self.account_id)?;
        }
        Ok(HandlePublishOutcome::Stored {
            version: verified.version(),
        })
    }
}
