// SPDX-License-Identifier: AGPL-3.0-only
//! The seen message ids on the receive path and the acknowledgements they owe (ADR 0021 section
//! 2.6.2, "Seen message ids (receiver)"). The rules are `pigeon_core::seen_messages`, the records
//! are `pigeon_store::seen_messages`; this module joins them to the profile (the sweep is
//! `seen_sweep.rs`).
//! - A text about to be shown adds its id and sender time for its sender account, in the
//!   transaction of its history row, or in one of its own when it has no row (a sender that is
//!   not confirmed). A text of a message request adds them in the transaction that keeps it with
//!   its request (`first_message/store/request_text.rs`). A text whose row did not commit adds no
//!   id. The entry is always owed, whoever the sender is: acceptance, not the carrier, decides
//!   whether an acknowledgement is ever sent. It turns shown when its acknowledgement is queued or
//!   a settle finds its device revoked or replaced. An id found present, or whose sender time the
//!   marks of its account cover, is a duplicate (`seen_verdict.rs`).
//! - An owed entry settles when the acknowledgement is queued (`delivery_ack.rs`), at the commit
//!   that stores a grant of its sender and at a drain: [`Profile::owed_acks`] lists, in name order,
//!   the entries of an accepted correspondent with a stored contact, one owed range read per
//!   account ([`Profile::grantees`] or the one named); strangers are never read. Any other entry
//!   stays owed until it expires or its account is accepted.

use pigeon_core::outbox::MessageId;
use pigeon_crypto::{account::AccountId, identity_records::device_list::RemoteDevice};
use pigeon_store::{
    database::Transaction,
    error::StoreError,
    seen_messages::{Insert, OwedAck, Seen, insert_owed_in, lookup_in, owe_in, owed_in, settle_in},
};

use super::delivery_ack::AckDue;
use crate::profile::{Profile, wall_clock::unix_seconds};

/// The id of a text about to be shown, with the sender time of the copy and the sender device it
/// came from.
pub(in crate::profile) struct ShownId<'a> {
    sender: &'a RemoteDevice,
    id: MessageId,
    sender_time_ms: u64,
}

impl<'a> ShownId<'a> {
    /// The id `id` of a text of `sender` that carried the sender time `sender_time_ms` (unix
    /// milliseconds). It is written owed: its acknowledgement is queued later, if at all.
    pub(in crate::profile) const fn new(
        sender: &'a RemoteDevice,
        id: MessageId,
        sender_time_ms: u64,
    ) -> Self {
        Self {
            sender,
            id,
            sender_time_ms,
        }
    }
}

/// What held the id of a text that was about to be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::profile) enum Found {
    /// The set holds the id, in this form.
    Entry(Seen),
    /// The set does not hold the id, and the marks of its sender cover its sender time.
    BelowWatermark,
}

impl Found {
    /// The entry that holds the id, `None` for a copy the marks refuse.
    pub(in crate::profile) const fn entry(&self) -> Option<&Seen> {
        match self {
            Self::Entry(seen) => Some(seen),
            Self::BelowWatermark => None,
        }
    }
}

/// How the id of a text that is about to be shown stands once its record was tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::profile) enum IdState {
    /// The text has no id: nothing was tried.
    Unnamed,
    /// The id was added.
    Recorded,
    /// The id was in the set already, or the marks of its sender cover its sender time: the text
    /// is a duplicate.
    Present(Found),
    /// The id was not added, because the history row of the text did not commit (the history
    /// refused it, or the store failed) or the id could not be written: the text is handed out
    /// all the same, and nothing is acknowledged for it, so the sender's second copy is stored.
    Unrecorded,
}

impl Profile {
    /// The unix seconds an entry is first seen at, `None` for a clock before 1970.
    pub(in crate::profile) fn first_seen_now(&self) -> Option<u64> {
        unix_seconds(self.wall_clock.as_ref()).ok()
    }

    /// Adds `entry` in `transaction` at `first_seen`: `None` when it was new, what held the id
    /// when it was not.
    ///
    /// # Errors
    /// [`StoreError::SeenMessage`] with `SeenMessageMalformed` for a stored record that does not
    /// read back, and the store errors of a write.
    pub(in crate::profile) fn add_shown_id_in(
        transaction: &Transaction<'_>,
        entry: &ShownId<'_>,
        first_seen: u64,
    ) -> Result<Option<Found>, StoreError> {
        let account = entry.sender.account_id();
        let owed = OwedAck::new(
            first_seen,
            entry.sender_time_ms,
            entry.sender.key().device_address_hash(),
            entry.sender.device_id(),
        );
        let inserted = insert_owed_in(transaction, account, &entry.id, &owed)?;
        match inserted {
            Insert::Added => Ok(None),
            Insert::AtOrBelowWatermark => Ok(Some(Found::BelowWatermark)),
            Insert::Present => Ok(lookup_in(transaction, account, &entry.id)?.map(Found::Entry)),
        }
    }

    /// Adds `entry` in a transaction of its own, for a text that has no history row. A store
    /// that fails is not a reason to withhold the text: it is [`IdState::Unrecorded`].
    pub(in crate::profile) fn record_shown_id(&self, entry: Option<&ShownId<'_>>) -> IdState {
        let Some(entry) = entry else {
            return IdState::Unnamed;
        };
        let Some(first_seen) = self.first_seen_now() else {
            return IdState::Unrecorded;
        };
        let added = self.transact_with::<_, StoreError>(|transaction| {
            Self::add_shown_id_in(transaction, entry, first_seen)
        });
        match added {
            Ok(None) => IdState::Recorded,
            Ok(Some(seen)) => IdState::Present(seen),
            Err(error) => {
                tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the id of a shown message could not be recorded"
                );
                IdState::Unrecorded
            }
        }
    }

    /// Turns the shown entry of (`sender`, `id`) into an owed one: its acknowledgement could not
    /// be queued. A store that fails leaves the entry shown, as it was.
    pub(super) fn owe_ack(&self, sender: &RemoteDevice, id: &MessageId) {
        let owed = self.transact_with::<_, StoreError>(|transaction| {
            owe_in(
                transaction,
                sender.account_id(),
                id,
                sender.key().device_address_hash(),
                sender.device_id(),
            )
        });
        if let Err(error) = owed {
            tracing::warn!(
                error = %pigeon_platform::error_chain::chain_text(&error),
                "an acknowledgement that could not be queued was not recorded as owed"
            );
        }
    }

    /// The acknowledgements that are owed and can be sent now, in the order of the names of their
    /// accounts and ids: of `only` when given, else of every accepted correspondent that holds a
    /// contact ([`Profile::grantees`]). One listing of the correspondent records and one owed range
    /// per account are read; neither the entries nor the contacts of strangers are. An entry whose
    /// sender device is no longer the holder of the key it was written for is settled here, with
    /// nothing sent. An account whose state cannot be read is skipped and its entries stay owed;
    /// the others go on.
    pub(crate) fn owed_acks(&self, only: Option<&AccountId>) -> Vec<AckDue> {
        let accounts = match only {
            Some(only) => vec![*only],
            None => self.accepted_accounts_for_acks(),
        };
        let mut due = Vec::new();
        for account in &accounts {
            match self.owed_acks_of(account) {
                Ok(owed) => due.extend(owed),
                Err(error) => tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the owed acknowledgements of one account could not be listed"
                ),
            }
        }
        due
    }

    /// The accepted correspondents that hold a contact, in the order of the one listing the grants
    /// use; a store that fails leaves the list empty and the entries stay owed.
    fn accepted_accounts_for_acks(&self) -> Vec<AccountId> {
        match self.grantees() {
            Ok(grantees) => grantees.accounts,
            Err(error) => {
                tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the accepted correspondents could not be listed for the owed acknowledgements"
                );
                Vec::new()
            }
        }
    }

    /// The owed acknowledgements of `account`: none for an account that is not an accepted
    /// correspondent with a stored contact. The owed range is read first: the contact, whose
    /// signatures and keys a read checks, is read only when something is owed.
    ///
    /// # Errors
    /// The store errors of a record that cannot be read, and a clock before 1970.
    fn owed_acks_of(&self, account: &AccountId) -> Result<Vec<AckDue>, crate::error::SdkError> {
        if !self.is_accepted_correspondent(account)? {
            return Ok(Vec::new());
        }
        let now_ms = self.clock_millis()?;
        let owed_ids = self
            .database
            .transaction(|transaction| owed_in(transaction, account, now_ms))?;
        if owed_ids.is_empty() {
            return Ok(Vec::new());
        }
        let Some(read) = self.read_contact(account)? else {
            return Ok(Vec::new());
        };
        let mut due = Vec::new();
        for (id, owed) in owed_ids {
            let holder = read
                .contact
                .holder_of(owed.device_id())
                .filter(|holder| holder.key().device_address_hash() == *owed.device_key_hash());
            match holder {
                Some(holder) => due.push(AckDue::owed(holder, id)),
                None => {
                    self.database
                        .transaction(|transaction| settle_in(transaction, account, &id))?;
                }
            }
        }
        Ok(due)
    }
}

#[cfg(test)]
impl Profile {
    /// Adds the shown entry (`account`, `id`) first seen at `first_seen` (unix seconds) whose
    /// copy carried the sender time `sender_time_ms`, bypassing the receive path, to give a sweep
    /// something to find.
    pub(crate) fn plant_shown_id_for_a_test(
        &self,
        account: &AccountId,
        id: &MessageId,
        (first_seen, sender_time_ms): (u64, u64),
    ) {
        self.database
            .transaction(|transaction| {
                pigeon_store::seen_messages::insert_shown_in(
                    transaction,
                    account,
                    id,
                    first_seen,
                    sender_time_ms,
                )
            })
            .unwrap();
    }

    /// Adds `count` shown entries of `account`, ids numbered from 1 000 000, all first seen at
    /// `first_seen` and carrying the sender time `sender_time_ms`, in one transaction, so a set
    /// reaches a cap without a receive for each entry.
    pub(crate) fn plant_shown_ids_for_a_test(
        &self,
        account: &AccountId,
        count: u32,
        (first_seen, sender_time_ms): (u64, u64),
    ) {
        self.database
            .transaction(|transaction| {
                for number in 0..count {
                    let mut bytes = [0xA5; 16];
                    bytes[..4].copy_from_slice(&(1_000_000 + number).to_be_bytes());
                    pigeon_store::seen_messages::insert_shown_in(
                        transaction,
                        account,
                        &MessageId::from_bytes(bytes),
                        first_seen,
                        sender_time_ms,
                    )?;
                }
                Ok::<_, StoreError>(())
            })
            .unwrap();
    }

    /// The watermark of `account` and the floor, as the verdict reads them.
    pub(crate) fn marks_for_a_test(
        &self,
        account: &AccountId,
    ) -> pigeon_store::seen_messages::Marks {
        self.database
            .transaction(|transaction| pigeon_store::seen_messages::marks_in(transaction, account))
            .unwrap()
    }

    /// Adds the owed entry (`account`, `id`) for the device `device_id` of a stored contact,
    /// first seen now, as the receive path writes it when an acknowledgement cannot be queued.
    pub(crate) fn plant_owed_id_for_a_test(
        &self,
        account: &AccountId,
        id: &MessageId,
        device_id: pigeon_crypto::device::DeviceId,
    ) {
        let read = self.read_contact(account).unwrap().unwrap();
        let holder = read.contact.holder_of(device_id).unwrap();
        let owed = OwedAck::new(
            self.first_seen_now().unwrap(),
            self.clock_millis().unwrap(),
            holder.key().device_address_hash(),
            device_id,
        );
        self.database
            .transaction(|transaction| insert_owed_in(transaction, account, id, &owed))
            .unwrap();
    }

    /// Whether the set holds the id (`account`, `id`) in either form.
    pub(crate) fn holds_seen_id_for_a_test(&self, account: &AccountId, id: &MessageId) -> bool {
        self.database
            .transaction(|transaction| lookup_in(transaction, account, id))
            .unwrap()
            .is_some()
    }
}
