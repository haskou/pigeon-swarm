// SPDX-License-Identifier: AGPL-3.0-only
//! The seen message ids on the receive path and the acknowledgements they owe (ADR 0021 section
//! 2.6.2, "Seen message ids (receiver)"). The rules are `pigeon_core::seen_messages`, the records
//! are `pigeon_store::seen_messages`; this module joins them to the profile (the sweep is
//! `seen_sweep.rs`).
//! - A text adds its id and sender time for its sender account only in the transaction that
//!   stores the text: the one of its history row, or the one that keeps it with its message
//!   request (`first_message/store/request_text.rs`). A text with no row (its sender is not
//!   confirmed, or its row did not commit) adds no id, so nobody is told that it arrived. The
//!   entry is always owed, whoever the sender is: acceptance, not the carrier, decides whether an
//!   acknowledgement is ever sent. It turns shown when its acknowledgement is queued or
//!   a settle finds its device revoked or replaced. An id found present, or whose sender time the
//!   marks of its account cover, is a duplicate (`seen_verdict.rs`).
//! - An owed entry settles when the acknowledgement is queued (`delivery_ack.rs`), at the commit
//!   that stores a grant of its sender and at a drain: [`Profile::owed_acks_of`] lists, in name
//!   order, the entries of one network of an accepted correspondent with a stored contact, one owed
//!   range read for each account of [`Profile::accounts_for_owed_acks`]; strangers are never read.
//!   Any other entry stays owed until it expires, its account is accepted or its network is
//!   drained.

use pigeon_core::outbox::MessageId;
use pigeon_crypto::{account::AccountId, identity_records::device_list::RemoteDevice};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    database::Transaction,
    error::StoreError,
    seen_messages::{
        Insert, OwedAck, Seen, insert_owed_in, insert_shown_in, lookup_in, owe_in, owed_in,
        settle_in,
    },
};

use super::delivery_ack::AckDue;
use crate::profile::{Profile, UseOfNetwork, wall_clock::unix_seconds};
#[cfg(test)]
use crate::test_network::network;

/// The id of a text about to be shown, with the sender time of the copy, the sender device it came
/// from and the use of the network whose mailbox it was read in.
pub(in crate::profile) struct ShownId<'a> {
    sender: &'a RemoteDevice,
    id: MessageId,
    sender_time_ms: u64,
    used: Option<&'a UseOfNetwork>,
}

impl<'a> ShownId<'a> {
    /// The id `id` of a text of `sender` that carried the sender time `sender_time_ms` (unix
    /// milliseconds). It is written owed: its acknowledgement is queued later, if at all, in
    /// the network of `used`. With no network it is written shown, for no mailbox is known to be the one where
    /// the sender waits for an acknowledgement.
    pub(in crate::profile) const fn new(
        sender: &'a RemoteDevice,
        id: MessageId,
        sender_time_ms: u64,
        used: Option<&'a UseOfNetwork>,
    ) -> Self {
        Self {
            sender,
            id,
            sender_time_ms,
            used,
        }
    }
}

/// What held the id of a text that was about to be added.
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::profile) enum IdState {
    /// The text has no id: nothing was tried.
    Unnamed,
    /// The id was added.
    Recorded,
    /// The id was in the set already, or the marks of its sender cover its sender time: the text
    /// is a duplicate.
    Present(Found),
    /// The id was not added, because the text has no history row: no list confirmed its sender, or
    /// the row did not commit (the history refused it, or the store failed). The text is handed out
    /// all the same, and nothing is acknowledged for it, so the sender seals a second copy.
    Unrecorded,
}

impl Profile {
    /// The unix seconds an entry is first seen at, `None` for a clock before 1970.
    pub(in crate::profile) fn first_seen_now(&self) -> Option<u64> {
        unix_seconds(self.wall_clock.as_ref()).ok()
    }

    /// Adds `entry` in `transaction` at `first_seen`: `None` when it was new, what held the id
    /// when it was not. Once the use of its network is over the entry is written shown, as the end
    /// of that use left every other one: no acknowledgement goes out there any more.
    ///
    /// # Errors
    /// [`StoreError::SeenMessage`] with `SeenMessageMalformed` for a stored record that does not
    /// read back, and the store errors of a write.
    pub(in crate::profile) fn add_shown_id_in(
        &self,
        transaction: &Transaction<'_>,
        entry: &ShownId<'_>,
        first_seen: u64,
    ) -> Result<Option<Found>, StoreError> {
        let account = entry.sender.account_id();
        let owed_there = match entry.used {
            Some(used) if self.use_lasts_in(transaction, used)? => Some(used.as_proto()),
            _ => None,
        };
        let inserted = match owed_there {
            Some(network) => {
                let owed = OwedAck::new(
                    first_seen,
                    entry.sender_time_ms,
                    entry.sender.key().device_address_hash(),
                    entry.sender.device_id(),
                    network.as_bytes().to_vec(),
                );
                insert_owed_in(transaction, account, &entry.id, &owed)?
            }
            None => insert_shown_in(
                transaction,
                account,
                &entry.id,
                first_seen,
                entry.sender_time_ms,
            )?,
        };
        match inserted {
            Insert::Added => Ok(None),
            Insert::AtOrBelowWatermark => Ok(Some(Found::BelowWatermark)),
            Insert::Present => Ok(lookup_in(transaction, account, &entry.id)?.map(Found::Entry)),
        }
    }

    /// Turns the shown entry of (`sender`, `id`) into an owed one of the network of `used`: its
    /// acknowledgement could not be queued. A use that is over and a store that fails leave the
    /// entry shown, as it was.
    pub(super) fn owe_ack(&self, sender: &RemoteDevice, id: &MessageId, used: &UseOfNetwork) {
        let owed = self.transact_with::<_, StoreError>(|transaction| {
            self.in_use_in(transaction, used)?;
            owe_in(
                transaction,
                sender.account_id(),
                id,
                sender.key().device_address_hash(),
                sender.device_id(),
                used.as_proto().as_bytes(),
            )
        });
        if let Err(error) = owed {
            tracing::warn!(
                error = %pigeon_platform::error_chain::chain_text(&error),
                "an acknowledgement that could not be queued was not recorded as owed"
            );
        }
    }

    /// The accounts whose owed acknowledgements a settle lists, one after the other
    /// ([`Profile::owed_acks_of`]): `only` when given, else every accepted correspondent that holds
    /// a contact, in the order of the one listing the grants use ([`Profile::grantees`]); the
    /// contacts of strangers are never read. A store that fails leaves the list empty and the
    /// entries stay owed.
    pub(crate) fn accounts_for_owed_acks(&self, only: Option<&AccountId>) -> Vec<AccountId> {
        if let Some(only) = only {
            return vec![*only];
        }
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

    /// The acknowledgements owed to `account` for its texts in `network` that can be sent now, in
    /// the order of their ids. An entry of any network whose sender device is no longer the holder
    /// of the key it was written for is settled here, with nothing sent. An account whose state
    /// cannot be read gives none and its entries stay owed.
    pub(crate) fn owed_acks_of(&self, account: &AccountId, network: &NetworkId) -> Vec<AckDue> {
        self.list_owed_acks_of(account, network)
            .unwrap_or_else(|error| {
                tracing::warn!(
                    error = %pigeon_platform::error_chain::chain_text(&error),
                    "the owed acknowledgements of one account could not be listed"
                );
                Vec::new()
            })
    }

    /// [`Profile::owed_acks_of`]: none for an account that is not an accepted correspondent with a
    /// stored contact. The owed range is read first: the contact, whose signatures and keys a read
    /// checks, is read only when something is owed. The entries of a replaced device are settled in
    /// one transaction: a contact can leave as many of them as the set holds for one account.
    ///
    /// # Errors
    /// The store errors of a record that cannot be read, and a clock before 1970.
    fn list_owed_acks_of(
        &self,
        account: &AccountId,
        network: &NetworkId,
    ) -> Result<Vec<AckDue>, crate::error::SdkError> {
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
        let due = self.database.transaction(|transaction| {
            let mut due = Vec::new();
            for (id, owed) in owed_ids {
                let holder = read
                    .contact
                    .holder_of(owed.device_id())
                    .filter(|holder| holder.key().device_address_hash() == *owed.device_key_hash());
                match holder {
                    Some(holder) if owed.network() == network.as_bytes() => {
                        due.push(AckDue::owed(holder, id));
                    }
                    Some(_) => {}
                    None => {
                        settle_in(transaction, account, &id, owed.network())?;
                    }
                }
            }
            Ok::<_, StoreError>(due)
        })?;
        Ok(due)
    }
}

#[cfg(test)]
impl Profile {
    /// Everything a settle would try in the network `public`: the owed acknowledgements of `only`,
    /// or of each account.
    pub(crate) fn owed_acks(&self, only: Option<&AccountId>) -> Vec<AckDue> {
        self.accounts_for_owed_acks(only)
            .iter()
            .flat_map(|account| self.owed_acks_of(account, &network(b"public")))
            .collect()
    }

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
                insert_shown_in(transaction, account, id, first_seen, sender_time_ms)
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
                    insert_shown_in(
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

    /// Adds `count` owed entries of `account`, ids numbered from 2 000 000, for the device
    /// `device_id`, first seen now, in one transaction. The device holds the key of
    /// `device_key_hash` or, when `None`, the one of the stored contact.
    pub(crate) fn plant_owed_ids_for_a_test(
        &self,
        account: &AccountId,
        count: usize,
        device_id: pigeon_crypto::device::DeviceId,
        device_key_hash: Option<[u8; pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN]>,
    ) {
        let read = self.read_contact(account).unwrap().unwrap();
        let holder = read.contact.holder_of(device_id).unwrap();
        let owed = OwedAck::new(
            self.first_seen_now().unwrap(),
            self.clock_millis().unwrap(),
            device_key_hash.unwrap_or_else(|| holder.key().device_address_hash()),
            device_id,
            b"public".to_vec(),
        );
        self.database
            .transaction(|transaction| {
                for number in 0..count {
                    let mut bytes = [0x5A; 16];
                    bytes[..8].copy_from_slice(&(2_000_000 + number as u64).to_be_bytes());
                    insert_owed_in(transaction, account, &MessageId::from_bytes(bytes), &owed)?;
                }
                Ok::<_, StoreError>(())
            })
            .unwrap();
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
            b"public".to_vec(),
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
